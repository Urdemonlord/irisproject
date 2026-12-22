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

use crate::{ApiError, ApiResult, CurrentUser};
use axum::{
    extract::Query,
    http::{header, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use iris_mail::imap::{is_public_ip, resolve_public, validate_host};
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::sync::Semaphore;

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

/// Fetch under the total deadline and the concurrency cap.
/// The deadline covers waiting for a fetch slot too: a queue
/// that never drains answers 502 in bounded time instead of
/// piling up requests, each holding a buffered body.
async fn fetch_image(raw: &str) -> Result<(String, Vec<u8>), ProxyError> {
    fetch_with_deadline(TOTAL_DEADLINE, async {
        let _permit = FETCH_SEMAPHORE
            .acquire()
            .await
            .map_err(|_| ProxyError::Upstream)?;
        fetch_image_inner(raw).await
    })
    .await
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

/// `GET /api/v1/img-proxy?u=<encoded https url>`. Registered on the
/// protected router, so `require_session` has already authenticated
/// the reader; the extension is taken to keep that contract visible
/// at the handler, like the other protected handlers.
pub(crate) async fn img_proxy(
    Extension(_u): Extension<CurrentUser>,
    Query(q): Query<ImgProxyQuery>,
) -> ApiResult {
    match fetch_image(&q.u).await {
        Ok((content_type, bytes)) => Ok((
            [
                (header::CONTENT_TYPE, content_type),
                // Private: a shared cache must not serve one
                // reader's proxied image (and its tracking
                // token) to another. Short max-age: the
                // session is only checked when the browser
                // actually asks us, so a cached copy keeps
                // displaying after sign-out or after remote
                // images are switched off, for up to max-age.
                // Five minutes bounds that window while still
                // deduping repeat opens inside one reading
                // session; no-store would refetch (and
                // re-notify the sender's host) on every open.
                (header::CACHE_CONTROL, "private, max-age=300".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                (header::CONTENT_SECURITY_POLICY, CSP_SANDBOX.to_string()),
            ],
            bytes,
        )
            .into_response()),
        Err(e) => Ok(proxy_error_response(e)),
    }
}

/// Error answer with the same inert headers as a success:
/// this route is exempt from the shell CSP in main.rs, so an
/// error that skipped these headers would be the one
/// response on the app origin with no sandbox policy at
/// all. Errors are never cached: a transient upstream
/// failure or a blocked host must be re-decided next open,
/// not replayed from the browser cache.
fn proxy_error_response(e: ProxyError) -> axum::response::Response {
    let ApiError(status, code) = ApiError::from(e);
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
}
