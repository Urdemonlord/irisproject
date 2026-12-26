//! Gmail-style remote-image proxy for HTML mail.
//!
//! Why this exists: the mail body renders in a sandboxed srcdoc
//! iframe. A srcdoc frame inherits the parent page's CSP, and CSP
//! policies intersect, so the app shell's `img-src 'self' data:`
//! (see `CSP_HEADER_VALUE` in main.rs) blocks every remote image no
//! matter what the frame's own meta CSP allows. Loosening the shell
//! policy to `img-src https:` would let any image host see the
//! reader's IP and set tracking pixels loose on the app origin.
//! Instead the web rewrites remote `<img src>` values to this
//! same-origin endpoint when the reader allows remote images, and
//! the server fetches the bytes. The sender sees the server, never
//! the reader; no cookie, referer or auth header is forwarded.
//!
//! SSRF rules mirror the IMAP import guard (`iris_mail::imap`):
//! https on port 443 only, no credentials in the URL, the host is
//! resolved once and every answer must be a public address, and
//! the connection is pinned to that validated answer set via
//! reqwest's `resolve_to_addrs`, so DNS cannot rebind between the
//! check and the connect. TLS still verifies against the URL host
//! name (SNI + certificate), not the pinned address. Redirects are
//! followed manually, at most three, and each hop goes through the
//! same validation and pinning. The body is capped at 5 MiB while
//! streaming and must arrive as `image/*`.
//!
//! Resource bounds: one total deadline covers queueing for a
//! fetch slot, DNS resolution, every redirect hop, and the
//! body stream, and a semaphore caps concurrent fetches, so
//! a slow or hostile image host cannot hold unbounded
//! connections and buffered bodies. The client never uses an
//! environment proxy: a proxy would resolve and connect on
//! our behalf and silently bypass the address pinning.
//!
//! Fairness bounds: fetches are rate limited per user and at most
//! two run concurrently per user (extra images queue inside the
//! deadline), so one reader cannot occupy the whole fetch pool or
//! use the proxy as an unbounded fetch service. The separate
//! mail-content origin has no session, so its frame uses the
//! grant-bound route under the message instead: the grant (see
//! `html_body`) binds the exact image URLs of one claimed body to
//! the minting user, and that user pays the same rate and
//! concurrency budget. Without a live grant the route is a 404,
//! never a public proxy.

use crate::{
    charge_user_rate_limit, refund_user_rate_limit, valid_message_id, ApiError, ApiResult,
    AppState, CurrentUser, S,
};
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use iris_config::limits::{MAX_IMG_PROXY_CONCURRENT_PER_USER, MAX_IMG_PROXY_FETCHES_PER_MINUTE};
use iris_mail::imap::{is_public_ip, resolve_public, validate_host};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;
/// Per-hop client timeout; the total deadline below is the
/// real bound across hops.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole-request budget: semaphore queue, DNS, redirects,
/// and body. Without it three 10s hops plus resolution
/// could hold a request for about 40 seconds.
const TOTAL_DEADLINE: Duration = Duration::from_secs(15);
/// Concurrent upstream fetches. Each buffers up to 5 MiB,
/// so this also bounds proxy body memory at about 40 MiB.
const MAX_CONCURRENT_FETCHES: usize = 8;
static FETCH_SEMAPHORE: Semaphore = Semaphore::const_new(MAX_CONCURRENT_FETCHES);
/// Per-user fetch semaphores, created on first use. Idle entries
/// are pruned once the map grows past `MAX_TRACKED_USER_SEMAPHORES`,
/// so a long-lived process does not keep one semaphore per user id
/// that ever loaded a remote image. Pruning only drops entries no
/// request holds: a held clone (a running fetch's permit or a
/// queued waiter, both of which own an `Arc`) keeps the strong
/// count above one, and clones are only made under this same lock,
/// so a pruned user can never be split across two live semaphores
/// and break the cap. The next fetch for a pruned user simply
/// creates a fresh entry.
static USER_SEMAPHORES: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
const MAX_TRACKED_USER_SEMAPHORES: usize = 512;

fn prune_idle_user_semaphores(map: &mut HashMap<String, Arc<Semaphore>>, keep: &str) {
    map.retain(|user_id, sem| user_id == keep || Arc::strong_count(sem) > 1);
}

fn user_semaphore(user_id: &str) -> Arc<Semaphore> {
    let map = USER_SEMAPHORES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().expect("img proxy user semaphore lock");
    let sem = guard
        .entry(user_id.to_string())
        .or_insert_with(|| Arc::new(Semaphore::new(MAX_IMG_PROXY_CONCURRENT_PER_USER)))
        .clone();
    if guard.len() > MAX_TRACKED_USER_SEMAPHORES {
        prune_idle_user_semaphores(&mut guard, user_id);
    }
    sem
}

/// Wait for one of this user's fetch slots. Queueing (instead of
/// refusing) keeps a mail with many images loading: the browser
/// asks for more than two at once, and the rest start as slots
/// free, inside the total deadline.
async fn acquire_user_permit(user_id: &str) -> Result<OwnedSemaphorePermit, ProxyError> {
    user_semaphore(user_id)
        .acquire_owned()
        .await
        .map_err(|_| ProxyError::Upstream)
}
/// Inert even if navigated to directly (an SVG must not run
/// script on the app origin). Success and error responses
/// both carry it; csp_headers in main.rs leaves this route's
/// policy alone.
const CSP_SANDBOX: &str = "default-src 'none'; sandbox";

#[derive(Deserialize)]
pub(crate) struct ImgProxyQuery {
    u: String,
}

#[derive(Debug, PartialEq, Eq)]
enum ProxyError {
    /// Not a fetchable image URL at all (scheme, port, shape).
    Invalid,
    /// Host is, or resolves to, a non-public address.
    Blocked,
    TooLarge,
    NotImage,
    TooManyRedirects,
    Upstream,
    RateLimited,
}

impl From<ProxyError> for ApiError {
    fn from(e: ProxyError) -> Self {
        match e {
            ProxyError::Invalid => ApiError(StatusCode::BAD_REQUEST, "invalid_image_url"),
            ProxyError::Blocked => ApiError(StatusCode::FORBIDDEN, "image_blocked"),
            ProxyError::TooLarge => ApiError(StatusCode::PAYLOAD_TOO_LARGE, "image_too_large"),
            ProxyError::NotImage => ApiError(StatusCode::UNSUPPORTED_MEDIA_TYPE, "image_not_image"),
            ProxyError::TooManyRedirects => {
                ApiError(StatusCode::BAD_GATEWAY, "image_too_many_redirects")
            }
            ProxyError::Upstream => ApiError(StatusCode::BAD_GATEWAY, "image_fetch_failed"),
            ProxyError::RateLimited => {
                ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_image_requests")
            }
        }
    }
}

/// Parse and shape-check one hop's URL. Resolution is separate
/// (`resolve_target`) so redirect targets get both checks too.
fn validate_url(raw: &str) -> Result<reqwest::Url, ProxyError> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(ProxyError::Invalid);
    }
    let url = reqwest::Url::parse(raw).map_err(|_| ProxyError::Invalid)?;
    if url.scheme() != "https" {
        return Err(ProxyError::Invalid);
    }
    // Port 443 only, like the IMAP import port rule: the proxy must
    // not be aimable at another service on a public host.
    if url.port().is_some_and(|p| p != 443) {
        return Err(ProxyError::Invalid);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProxyError::Invalid);
    }
    // host_str keeps the brackets on IPv6 literals; strip them so
    // the address checks below see the bare address.
    let host = url
        .host_str()
        .ok_or(ProxyError::Invalid)?
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(ProxyError::Blocked);
        }
    } else {
        // Same name rules as IMAP import: no localhost/.local/
        // .internal, no bare labels, no inet_aton number forms.
        validate_host(host).map_err(|_| ProxyError::Blocked)?;
    }
    Ok(url)
}

/// Resolve the host once and require every answer to be public.
/// The returned addresses are pinned into the HTTP client, so the
/// connect step cannot resolve again (no DNS-rebinding window).
async fn resolve_target(url: &reqwest::Url) -> Result<Vec<SocketAddr>, ProxyError> {
    let host = url
        .host_str()
        .ok_or(ProxyError::Invalid)?
        .trim_start_matches('[')
        .trim_end_matches(']');
    resolve_public(host, 443)
        .await
        .map_err(|_| ProxyError::Blocked)
}

/// The next hop for a redirect response, fully shape-checked.
/// Resolution of the new host happens in the fetch loop.
fn redirect_target(
    current: &reqwest::Url,
    location: &str,
    hops_done: usize,
) -> Result<reqwest::Url, ProxyError> {
    if hops_done >= MAX_REDIRECTS {
        return Err(ProxyError::TooManyRedirects);
    }
    let next = current.join(location).map_err(|_| ProxyError::Invalid)?;
    validate_url(next.as_str())
}

/// Accept only `image/<token>` (parameters such as charset are
/// dropped). The returned value is what we serve back, so an
/// upstream cannot smuggle header content through it.
fn image_content_type(raw: Option<&str>) -> Result<String, ProxyError> {
    let raw = raw.ok_or(ProxyError::NotImage)?;
    let essence = raw.split(';').next().unwrap_or_default().trim();
    let essence = essence.to_ascii_lowercase();
    let subtype = essence.strip_prefix("image/").ok_or(ProxyError::NotImage)?;
    if subtype.is_empty()
        || !subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    {
        return Err(ProxyError::NotImage);
    }
    Ok(essence)
}

fn check_content_length(len: Option<u64>) -> Result<(), ProxyError> {
    if len.is_some_and(|n| n > MAX_IMAGE_BYTES as u64) {
        return Err(ProxyError::TooLarge);
    }
    Ok(())
}

/// Append one streamed chunk, aborting past the cap. The caller
/// drops the response on error, which closes the connection.
fn push_capped(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<(), ProxyError> {
    if buf.len() + chunk.len() > MAX_IMAGE_BYTES {
        return Err(ProxyError::TooLarge);
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Fetch under the total deadline and both concurrency caps.
/// The per-user slot is taken before the global slot, so a user
/// queueing many images holds no global capacity while waiting,
/// and at most two of their fetches compete for the global pool.
/// The deadline covers waiting for both slots too: a queue that
/// never drains answers 502 in bounded time instead of piling up
/// requests, each holding a buffered body.
async fn fetch_image(user_id: &str, raw: &str) -> Result<(String, Vec<u8>), ProxyError> {
    fetch_with_deadline(TOTAL_DEADLINE, async {
        let _user_permit = acquire_user_permit(user_id).await?;
        let _permit = FETCH_SEMAPHORE
            .acquire()
            .await
            .map_err(|_| ProxyError::Upstream)?;
        fetch_image_inner(raw).await
    })
    .await
}

/// Charge one fetch to a user's per-minute budget, returning the
/// charged event id so a pre-fetch refusal (the grant cap) can
/// refund it through `refund_charge`. Every refusal answers with
/// the proxy error shape, sandbox headers included: a bookkeeping
/// (database) failure keeps its status and code but must not be
/// the one response on this route without the inert headers.
async fn charge_user(s: &AppState, user_id: &str) -> Result<String, axum::response::Response> {
    match charge_user_rate_limit(
        s,
        "img_proxy",
        user_id,
        MAX_IMG_PROXY_FETCHES_PER_MINUTE,
        1,
        "too_many_image_requests",
    )
    .await
    {
        Ok(event_id) => Ok(event_id),
        Err(ApiError(StatusCode::TOO_MANY_REQUESTS, _)) => {
            Err(proxy_error_response(ProxyError::RateLimited))
        }
        Err(ApiError(status, code)) => Err(proxy_status_response(status, code)),
    }
}

/// Give a charge back when the request is refused before any
/// fetch ran. Best effort: a failed refund only leaves the slot
/// spent for the rest of the minute.
async fn refund_charge(s: &AppState, event_id: &str) {
    if let Err(e) = refund_user_rate_limit(s, "img_proxy", event_id).await {
        tracing::warn!("img proxy rate-limit refund failed: {}", e.1);
    }
}

/// Run one fetch future under a hard deadline. Dropping the
/// future on expiry closes the upstream connection and
/// releases the semaphore permit.
async fn fetch_with_deadline<F>(
    deadline: Duration,
    fetch: F,
) -> Result<(String, Vec<u8>), ProxyError>
where
    F: std::future::Future<Output = Result<(String, Vec<u8>), ProxyError>>,
{
    tokio::time::timeout(deadline, fetch)
        .await
        .map_err(|_| ProxyError::Upstream)?
}

async fn fetch_image_inner(raw: &str) -> Result<(String, Vec<u8>), ProxyError> {
    let mut url = validate_url(raw)?;
    let mut hops = 0usize;
    loop {
        let addrs = resolve_target(&url).await?;
        let host = url
            .host_str()
            .ok_or(ProxyError::Invalid)?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            // Never an environment proxy (HTTP_PROXY and
            // friends): the proxy would do its own DNS and
            // connect, bypassing the validated-address pinning
            // below and reopening the rebinding hole.
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(FETCH_TIMEOUT);
        // Pin the validated answers. An IP-literal host needs no
        // override: reqwest dials the literal, already checked.
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
        let client = builder.build().map_err(|_| ProxyError::Upstream)?;
        // No cookies (fresh client, no cookie store), no referer,
        // no forwarded auth: the sender learns only that the IRIS
        // server fetched the image.
        let mut resp = client
            .get(url.clone())
            .header(header::ACCEPT, "image/*")
            .header(header::USER_AGENT, "IRIS image proxy")
            .send()
            .await
            .map_err(|_| ProxyError::Upstream)?;
        let status = resp.status();
        if status.is_redirection() {
            let location = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(ProxyError::Upstream)?;
            url = redirect_target(&url, location, hops)?;
            hops += 1;
            continue;
        }
        if !status.is_success() {
            return Err(ProxyError::Upstream);
        }
        let content_type = image_content_type(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        )?;
        check_content_length(resp.content_length())?;
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| ProxyError::Upstream)? {
            push_capped(&mut buf, &chunk)?;
        }
        return Ok((content_type, buf));
    }
}

/// Success answer shared by both proxy routes.
fn proxy_success_response(content_type: String, bytes: Vec<u8>) -> axum::response::Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            // Private: a shared cache must not serve one
            // reader's proxied image (and its tracking
            // token) to another. Short max-age: the
            // session or grant is only checked when the
            // browser actually asks us, so a cached copy
            // keeps displaying after sign-out or after
            // remote images are switched off, for up to
            // max-age. Five minutes bounds that window
            // while still deduping repeat opens inside one
            // reading session; no-store would refetch (and
            // re-notify the sender's host) on every open.
            (header::CACHE_CONTROL, "private, max-age=300".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CONTENT_SECURITY_POLICY, CSP_SANDBOX.to_string()),
        ],
        bytes,
    )
        .into_response()
}

/// `GET /api/v1/img-proxy?u=<encoded https url>`. Registered on the
/// protected router, so `require_session` has already authenticated
/// the reader. The URL shape is checked before charging, so a
/// malformed or blocked URL burns no quota; the fetch itself is
/// charged to that reader's per-minute budget and concurrency
/// slots before any upstream request, and that charge stands when
/// the upstream fetch fails: the work ran, and refunding it would
/// let fast-failing URLs fetch without bound.
pub(crate) async fn img_proxy(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Query(q): Query<ImgProxyQuery>,
) -> ApiResult {
    if let Err(e) = validate_url(&q.u) {
        return Ok(proxy_error_response(e));
    }
    if let Err(response) = charge_user(&s, &u.user_id).await {
        return Ok(response);
    }
    Ok(match fetch_image(&u.user_id, &q.u).await {
        Ok((content_type, bytes)) => proxy_success_response(content_type, bytes),
        Err(e) => proxy_error_response(e),
    })
}

#[derive(Deserialize)]
pub(crate) struct HtmlBodyImgProxyQuery {
    #[serde(default)]
    g: Option<String>,
    u: String,
}

/// `GET .../messages/:message_id/html-body/img-proxy?g=<grant>&u=<url>`
/// on the mail-content origin. No session reaches that origin, so
/// the image grant is the whole credential: it was minted with one
/// body, activated when that body was claimed, carries only that
/// body's exact image URLs, expires minutes later, and each URL
/// fetches a bounded number of times. Unknown, expired, or
/// mismatched grants answer 404, indistinguishable from a missing
/// route, and never fetch. A valid grant charges the minting
/// user's rate and concurrency budget, the same as the session
/// route, so the grant cannot be used as a public proxy either.
///
/// The grant travels in the query string because the reader is an
/// `<img src>` inside the mail frame: it cannot set a header, and
/// no cookie reaches the content origin. Query strings can land
/// in proxy and server logs, so the exposure is bounded instead:
/// the grant is random, bound to one body's exact URLs, each URL
/// fetches a bounded number of times, every fetch still charges
/// the minting user's rate budget, and the grant expires minutes
/// after the claim (`HTML_BODY_IMAGE_GRANT_TTL_SECS`). A leaked
/// grant is a short-lived ticket to re-fetch that one body's
/// images, never a session or a general proxy credential. Log
/// pipelines for the content origin should still redact `g=`.
pub(crate) async fn html_body_img_proxy(
    State(s): S,
    Path((mailbox_id, message_id)): Path<(String, String)>,
    Query(q): Query<HtmlBodyImgProxyQuery>,
) -> ApiResult {
    let grant = q.g.as_deref().unwrap_or_default();
    if grant.is_empty() || !valid_message_id(&message_id) {
        return Ok(not_found_response());
    }
    let Some(user_id) = s
        .html_bodies
        .image_grant_user(grant, &mailbox_id, &message_id, &q.u)
    else {
        return Ok(not_found_response());
    };
    // Shape-check before charging or consuming, like the session
    // route: a blocked URL burns neither budget.
    if let Err(e) = validate_url(&q.u) {
        return Ok(proxy_error_response(e));
    }
    let charge_id = match charge_user(&s, &user_id).await {
        Ok(event_id) => event_id,
        Err(response) => return Ok(response),
    };
    // Consume after charging: a rate-limited request must not burn
    // one of the grant's bounded fetches. The consume rechecks the
    // grant under its lock, so parallel requests cannot pass the
    // per-URL cap together. A spent cap refunds the charge: no
    // fetch ran, so the request must not eat the user's budget.
    if !s
        .html_bodies
        .consume_image_grant(grant, &mailbox_id, &message_id, &q.u)
    {
        refund_charge(&s, &charge_id).await;
        return Ok(proxy_error_response(ProxyError::RateLimited));
    }
    Ok(match fetch_image(&user_id, &q.u).await {
        Ok((content_type, bytes)) => proxy_success_response(content_type, bytes),
        Err(e) => {
            // The fetch ran, so the rate charge stands (refunding
            // it would unbound fast-failing fetches), but the
            // grant fetch is given back: a transient upstream
            // failure must not eat one of the URL's bounded
            // fetches. Retries stay rate-charged and the grant
            // still expires, so this cannot loop without bound.
            s.html_bodies
                .refund_image_grant(grant, &mailbox_id, &message_id, &q.u);
            proxy_error_response(e)
        }
    })
}

/// 404 with the proxy error shape, for grant failures.
fn not_found_response() -> axum::response::Response {
    proxy_status_response(StatusCode::NOT_FOUND, "not_found")
}

fn proxy_error_response(e: ProxyError) -> axum::response::Response {
    let ApiError(status, code) = ApiError::from(e);
    proxy_status_response(status, code)
}

/// Error answer with the same inert headers as a success:
/// this route is exempt from the shell CSP in main.rs, so an
/// error that skipped these headers would be the one
/// response on the app origin with no sandbox policy at
/// all. That includes bookkeeping failures from the rate-limit
/// charge path, which keep their own status and code here.
/// Errors are never cached: a transient upstream failure or a
/// blocked host must be re-decided next open, not replayed from
/// the browser cache.
fn proxy_status_response(status: StatusCode, code: &str) -> axum::response::Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CONTENT_SECURITY_POLICY, CSP_SANDBOX.to_string()),
        ],
        Json(json!({ "error": code })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{html_body, Creds};
    use iris_config::Config;
    use iris_mail::JmapClient;

    #[test]
    fn only_https_on_443_without_credentials() {
        assert!(validate_url("https://cdn.example.com/a.png").is_ok());
        assert!(validate_url("https://cdn.example.com:443/a.png").is_ok());
        assert_eq!(
            validate_url("http://cdn.example.com/a.png"),
            Err(ProxyError::Invalid)
        );
        assert_eq!(
            validate_url("https://cdn.example.com:8443/a.png"),
            Err(ProxyError::Invalid)
        );
        assert_eq!(
            validate_url("https://user:pass@cdn.example.com/a.png"),
            Err(ProxyError::Invalid)
        );
        assert_eq!(
            validate_url("data:image/png;base64,AAAA"),
            Err(ProxyError::Invalid)
        );
        assert_eq!(validate_url("not a url"), Err(ProxyError::Invalid));
    }

    #[test]
    fn private_and_local_hosts_are_blocked() {
        for raw in [
            "https://127.0.0.1/a.png",
            "https://10.0.0.5/a.png",
            "https://192.168.1.1/a.png",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/a.png",
            "https://[fe80::1]/a.png",
            "https://[::ffff:127.0.0.1]/a.png",
            "https://localhost/a.png",
            "https://printer.local/a.png",
            "https://2130706433/a.png",
        ] {
            assert_eq!(validate_url(raw), Err(ProxyError::Blocked), "{raw}");
        }
        assert!(validate_url("https://8.8.8.8/a.png").is_ok());
        assert!(validate_url("https://[2606:4700:4700::1111]/a.png").is_ok());
    }

    #[tokio::test]
    async fn resolving_a_private_literal_is_blocked_without_network() {
        // IP literals never touch DNS in resolve_public, so this
        // proves the resolve step refuses them on its own.
        let url = reqwest::Url::parse("https://127.0.0.1/a.png").unwrap();
        assert_eq!(resolve_target(&url).await, Err(ProxyError::Blocked));
    }

    #[test]
    fn redirect_to_private_or_http_is_refused_and_hops_are_capped() {
        let cur = validate_url("https://cdn.example.com/a.png").unwrap();
        assert_eq!(
            redirect_target(&cur, "https://127.0.0.1/secret", 0),
            Err(ProxyError::Blocked)
        );
        assert_eq!(
            redirect_target(&cur, "http://cdn.example.com/a.png", 0),
            Err(ProxyError::Invalid)
        );
        assert_eq!(
            redirect_target(&cur, "/b.png", MAX_REDIRECTS),
            Err(ProxyError::TooManyRedirects)
        );
        let next = redirect_target(&cur, "/b.png", 0).unwrap();
        assert_eq!(next.as_str(), "https://cdn.example.com/b.png");
    }

    #[test]
    fn non_image_content_types_are_refused() {
        assert_eq!(image_content_type(Some("image/png")).unwrap(), "image/png");
        assert_eq!(
            image_content_type(Some("Image/JPEG; charset=binary")).unwrap(),
            "image/jpeg"
        );
        for raw in [
            Some("text/html"),
            Some("application/json"),
            Some("image/"),
            Some("image/png\r\nX-Evil: 1"),
            None,
        ] {
            assert_eq!(
                image_content_type(raw),
                Err(ProxyError::NotImage),
                "{raw:?}"
            );
        }
    }

    #[tokio::test]
    async fn total_deadline_bounds_a_stuck_fetch() {
        // A fetch that never answers (stuck DNS, slow hop,
        // trickling body) is cut by the total deadline, not
        // by the per-hop client timeout.
        let stuck = fetch_with_deadline(Duration::from_millis(20), async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(("image/png".to_string(), Vec::new()))
        })
        .await;
        assert_eq!(stuck, Err(ProxyError::Upstream));
        assert_eq!(TOTAL_DEADLINE, Duration::from_secs(15));
    }

    #[test]
    fn concurrent_fetches_are_capped() {
        // The semaphore is the concurrency bound; each fetch
        // buffers up to MAX_IMAGE_BYTES, so the cap also
        // bounds buffered body memory.
        assert_eq!(MAX_CONCURRENT_FETCHES, 8);
        let sem = Semaphore::const_new(MAX_CONCURRENT_FETCHES);
        let permits = sem.try_acquire_many(MAX_CONCURRENT_FETCHES as u32).unwrap();
        assert!(sem.try_acquire().is_err(), "cap must refuse a ninth fetch");
        drop(permits);
        assert!(sem.try_acquire().is_ok());
    }

    #[test]
    fn error_responses_carry_sandbox_headers_and_no_store() {
        let resp = proxy_error_response(ProxyError::Blocked);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let headers = resp.headers();
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; sandbox"
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    }

    #[test]
    fn oversize_is_refused_by_length_and_by_streaming_cap() {
        assert!(check_content_length(Some(MAX_IMAGE_BYTES as u64)).is_ok());
        assert_eq!(
            check_content_length(Some(MAX_IMAGE_BYTES as u64 + 1)),
            Err(ProxyError::TooLarge)
        );
        let mut buf = vec![0u8; MAX_IMAGE_BYTES - 2];
        assert!(push_capped(&mut buf, b"ab").is_ok());
        assert_eq!(push_capped(&mut buf, b"c"), Err(ProxyError::TooLarge));
        assert_eq!(buf.len(), MAX_IMAGE_BYTES);
    }

    async fn test_state() -> Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: Config {
                env: "test".into(),
                admin_emails: Vec::new(),
                host: "127.0.0.1".into(),
                port: 8000,
                database_url: "sqlite::memory:".into(),
                session_secret: "test-secret".into(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: "http://127.0.0.1:9".into(),
                stalwart_management_url: "http://127.0.0.1:9".into(),
                stalwart_admin_user: String::new(),
                stalwart_admin_password: String::new(),
                heartbeat_mailbox_user: String::new(),
                heartbeat_mailbox_password: String::new(),
                heartbeat_token: String::new(),
                temp_inbox_domain: "example.test".into(),
                temp_inbox_default_expiry_hours: 1,
                temp_inbox_mail_user: String::new(),
                temp_inbox_mail_password: String::new(),
                send_local_domains: vec![],
                send_external: false,
                resend_api_key: String::new(),
                brevo_api_key: String::new(),
                integration_email_from: "no-reply@example.com".into(),
                integration_email_enabled: false,
                password_reset_service_token: String::new(),
                password_reset_email_from: String::new(),
                password_reset_email_to: String::new(),
                password_reset_public_origin: String::new(),
                resend_api_url: String::new(),
                brevo_api_url: String::new(),
                mail_content_origin: String::new(),
            },
        })
    }

    fn user(id: &str) -> CurrentUser {
        CurrentUser {
            user_id: id.to_string(),
            email: format!("{id}@example.test"),
            role: "member".into(),
            creds: Creds {
                user: id.to_string(),
                pass: "secret".into(),
            },
            session_id: "sess-1".into(),
            session_token: "tok-1".into(),
            ip: "127.0.0.1".into(),
            mailbox_creds: vec![],
        }
    }

    async fn fill_img_budget(s: &Arc<AppState>, user_id: &str) {
        let subject = iris_auth::hash_token(&format!("img_proxy-user:{user_id}"));
        for _ in 0..MAX_IMG_PROXY_FETCHES_PER_MINUTE {
            sqlx::query(
                "INSERT INTO rate_limit_events (id,subject_hash,action,occurred_at,outcome) \
                 VALUES (?,?,'img_proxy',?,'allowed')",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&subject)
            .bind(iris_auth::now())
            .execute(&s.pool)
            .await
            .unwrap();
        }
    }

    async fn img_charge_rows(s: &Arc<AppState>) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events WHERE action='img_proxy'")
            .fetch_one(&s.pool)
            .await
            .unwrap()
    }

    #[test]
    fn idle_user_semaphores_are_pruned_held_ones_kept() {
        let mut map: HashMap<String, Arc<Semaphore>> = HashMap::new();
        let idle = Arc::new(Semaphore::new(2));
        let held = Arc::new(Semaphore::new(2));
        let held_clone = held.clone();
        map.insert("idle".to_string(), idle);
        map.insert("held".to_string(), held);
        map.insert("current".to_string(), Arc::new(Semaphore::new(2)));
        prune_idle_user_semaphores(&mut map, "current");
        // Idle dropped, the current user kept, and a semaphore a
        // request still holds is never pruned from under it.
        assert!(!map.contains_key("idle"));
        assert!(map.contains_key("held"));
        assert!(map.contains_key("current"));
        drop(held_clone);
        prune_idle_user_semaphores(&mut map, "current");
        assert!(!map.contains_key("held"));
        assert_eq!(MAX_TRACKED_USER_SEMAPHORES, 512);
    }

    #[tokio::test]
    async fn per_user_concurrency_is_capped_at_two() {
        // Unique ids: the semaphore map is process-global.
        let alice = format!("alice-{}", uuid::Uuid::new_v4());
        let bob = format!("bob-{}", uuid::Uuid::new_v4());
        let first = acquire_user_permit(&alice).await.unwrap();
        let second = acquire_user_permit(&alice).await.unwrap();
        // A third fetch for Alice queues instead of running, while
        // Bob still gets his own slots: one reader cannot occupy
        // the whole pool.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), acquire_user_permit(&alice))
                .await
                .is_err(),
            "third concurrent fetch for one user must wait"
        );
        let bob_permit = acquire_user_permit(&bob).await.unwrap();
        drop(first);
        let third = tokio::time::timeout(Duration::from_secs(1), acquire_user_permit(&alice))
            .await
            .expect("slot frees when a fetch finishes")
            .unwrap();
        drop((second, third, bob_permit));
        assert_eq!(MAX_IMG_PROXY_CONCURRENT_PER_USER, 2);
    }

    #[tokio::test]
    async fn img_proxy_is_rate_limited_per_user() {
        let s = test_state().await;
        fill_img_budget(&s, "alice").await;
        let resp = img_proxy(
            State(s.clone()),
            Extension(user("alice")),
            Query(ImgProxyQuery {
                u: "https://cdn.example.com/a.png".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; sandbox"
        );
        // Bob has his own budget: his request reaches URL
        // validation (http is refused) instead of the rate limit.
        let resp = img_proxy(
            State(s.clone()),
            Extension(user("bob")),
            Query(ImgProxyQuery {
                u: "http://cdn.example.com/a.png".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // A malformed or blocked URL is refused before charging:
        // even Alice, whose budget is full, gets the URL error,
        // and neither refusal wrote a charge row.
        for u in ["http://cdn.example.com/a.png", "https://127.0.0.1/a.png"] {
            let resp = img_proxy(
                State(s.clone()),
                Extension(user("alice")),
                Query(ImgProxyQuery { u: u.into() }),
            )
            .await
            .unwrap();
            assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "{u}");
        }
        assert_eq!(img_charge_rows(&s).await, MAX_IMG_PROXY_FETCHES_PER_MINUTE);
        assert_eq!(MAX_IMG_PROXY_FETCHES_PER_MINUTE, 120);
    }

    #[tokio::test]
    async fn charge_database_failure_carries_sandbox_headers() {
        // The DB charge path must not be the one proxy response
        // without the inert headers.
        let s = test_state().await;
        s.pool.close().await;
        let resp = img_proxy(
            State(s),
            Extension(user("alice")),
            Query(ImgProxyQuery {
                u: "https://cdn.example.com/a.png".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; sandbox"
        );
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn html_body_grant_route_is_not_a_public_proxy() {
        let s = test_state().await;
        // One private-IP image URL (blocked by the SSRF guard
        // without network traffic) and one ordinary https URL.
        let blocked = "https://127.0.0.1/a.png";
        let valid = "https://cdn.example.com/a.png";
        let token = s
            .html_bodies
            .mint(
                "alice",
                "mb1",
                "msg1",
                true,
                false,
                format!("<img src=\"{blocked}\"><img src=\"{valid}\">"),
            )
            .unwrap();
        let (claimed, _, _) = s.html_bodies.claim(&token, "mb1", "msg1").unwrap();
        let grant = claimed
            .split("?g=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        let call = |grant: Option<String>, url: &str| {
            html_body_img_proxy(
                State(s.clone()),
                Path(("mb1".to_string(), "msg1".to_string())),
                Query(HtmlBodyImgProxyQuery {
                    g: grant,
                    u: url.to_string(),
                }),
            )
        };
        // No grant, a wrong grant, and a URL outside the grant all
        // answer 404 and fetch nothing.
        for (grant, url) in [
            (None, blocked),
            (Some("wrong".to_string()), blocked),
            (Some(grant.clone()), "https://127.0.0.1/other.png"),
        ] {
            let resp = call(grant, url).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
        // The minting user's rate budget applies to grant fetches,
        // and a rate-limited request does not burn a grant fetch
        // (proven below: all five manual consumes still succeed).
        fill_img_budget(&s, "alice").await;
        let resp = call(Some(grant.clone()), valid).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        sqlx::query("DELETE FROM rate_limit_events WHERE action='img_proxy'")
            .execute(&s.pool)
            .await
            .unwrap();
        // A blocked URL is refused before charging or consuming:
        // no rate row is written for it.
        let resp = call(Some(grant.clone()), blocked).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(img_charge_rows(&s).await, 0);
        // Exhaust the per-URL grant cap, then the next request is
        // refused by the cap and its rate charge is refunded: a
        // spent grant must not eat the user's budget.
        for _ in 0..iris_config::limits::MAX_HTML_BODY_IMAGE_FETCHES_PER_URL {
            assert!(s
                .html_bodies
                .consume_image_grant(&grant, "mb1", "msg1", valid));
        }
        let resp = call(Some(grant.clone()), valid).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            img_charge_rows(&s).await,
            0,
            "grant-cap refusal must refund the rate charge"
        );
        // Refunding one grant fetch (the fetch-failure path) lets
        // exactly one more consume through.
        s.html_bodies
            .refund_image_grant(&grant, "mb1", "msg1", valid);
        assert!(s
            .html_bodies
            .consume_image_grant(&grant, "mb1", "msg1", valid));
        assert!(!s
            .html_bodies
            .consume_image_grant(&grant, "mb1", "msg1", valid));
    }
}
