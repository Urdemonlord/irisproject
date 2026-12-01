//! Mail aliases and per-domain catch-all settings.
//!
//! An alias is an extra address on one of the user's own domains that
//! delivers into one of their mailboxes (e.g. `sales@x.id` into
//! `me@x.id`). A domain's catch-all is the address every
//! otherwise-unmatched address in the domain delivers to — or off,
//! so unknown recipients are rejected again.
//!
//! Both live on the mail server: aliases are entries of the account's
//! server-side alias list, catch-all is the domain's `catchAllAddress`
//! field, and both are changed through the Stalwart management API
//! with an admin credential (`crates/mail/src/admin.rs`). IRIS keeps a
//! mirror of what it created (`mail_aliases`, `domain_catch_all`,
//! migration 015) for ownership checks and the audit trail; Stalwart
//! is delivery truth. Writes go to Stalwart first, then the mirror;
//! a failed mirror write compensates by undoing the Stalwart change
//! (same pattern as `linked_mailboxes.rs`).
//!
//! The admin credential is optional: while `STALWART_ADMIN_USER` /
//! `STALWART_ADMIN_PASSWORD` are unset, every endpoint here answers
//! 503 `aliases_unavailable` (fail closed, like `IRIS_ADMIN_EMAILS`).
//! Alias writes are serialized with `organize_lock`: the alias list is
//! read, modified and written back whole, so two concurrent IRIS
//! requests must not interleave a read-modify-write. That lock cannot
//! cover an out-of-band writer (WebUI/CLI), and Stalwart's management
//! API offers no conditional write for the alias list (no etag or
//! `ifInState` on `x:Account/set`: it is an unconditional whole-list
//! replacement), so whole-list writes additionally go through
//! `apply::update_alias_list`: re-read before the write, compare with the
//! list the change was computed from, verify after the write, and
//! retry while the wanted state does not stick. That closes the race
//! for every change the re-read or the verify can see, and repairs a
//! concurrent writer overwriting our change. One window remains and
//! is inherent to the API, not to this code: an out-of-band change
//! landing between the final pre-write read and the `set` is still
//! overwritten, because nothing in the read or the write can observe
//! it. The window is a single round trip, and the verify step means
//! the loss is one-sided (our change can be re-applied; theirs
//! cannot be detected).
//!
//! This is a normal mail feature: aliases and catch-all for the user's
//! own domains. There is no bulk creation, no temp-email provider API
//! and no connection to any token-harvesting tooling.

use crate::{
    apply::{self, domain_of},
    email_address::valid_email_address,
    ApiError, ApiResult, AppState, CurrentUser, S,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_database::mailbox;
use iris_mail::admin::AdminClient;
use serde::Deserialize;
use serde_json::json;

/// The admin management client, or 503 while the admin credential is
/// unconfigured. The credential never reaches the browser.
fn admin_client(s: &AppState) -> Result<AdminClient, ApiError> {
    if !s.config.stalwart_admin_configured() {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "aliases_unavailable",
        ));
    }
    Ok(AdminClient::new(
        s.config.stalwart_management_url.clone(),
        s.config.stalwart_admin_user.clone(),
        s.config.stalwart_admin_password.clone(),
    ))
}

/// One mirror row, as the list endpoint returns it.
fn alias_json(
    id: &str,
    address: &str,
    mailbox_id: &str,
    enabled: bool,
    created_at: &str,
) -> serde_json::Value {
    json!({
        "id": id,
        "address": address,
        "mailbox_id": mailbox_id,
        "enabled": enabled,
        "created_at": created_at,
    })
}

/// GET /api/v1/aliases. The caller's own aliases, oldest first.
pub(crate) async fn list_aliases(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    // Fail closed like the other endpoints: without the admin
    // credential the mirror may hold aliases the server no longer
    // has, so answer 503 instead of serving stale rows.
    admin_client(&s)?;
    let rows = mailbox::list_aliases_for_user(&s.pool, &u.user_id).await?;
    let aliases: Vec<_> = rows
        .iter()
        .map(|a| alias_json(&a.id, &a.address, &a.mailbox_id, a.enabled, &a.created_at))
        .collect();
    Ok(Json(json!({ "aliases": aliases })).into_response())
}

#[derive(Deserialize)]
pub(crate) struct CreateAliasBody {
    address: String,
    mailbox_id: String,
}

/// A validated `POST /api/v1/aliases` body: normalized address plus
/// its split parts. Pure input shaping, no I/O.
struct CreateAliasInput {
    address: String,
    domain: String,
    local: String,
}

/// Normalizes and validates the create body: a well-formed address
/// on some domain, with a non-empty mailbox id.
fn parse_create_alias_input(address: &str, mailbox_id: &str) -> Result<CreateAliasInput, ApiError> {
    let address = address.trim().to_lowercase();
    if address.is_empty() || !valid_email_address(&address) || mailbox_id.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let Some(domain) = domain_of(&address).map(str::to_string) else {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    let local = address
        .split_once('@')
        .map(|(local, _)| local.to_string())
        .unwrap_or_default();
    Ok(CreateAliasInput {
        address,
        domain,
        local,
    })
}

/// POST /api/v1/aliases. Creates an alias on one of the caller's own
/// mailboxes: the alias domain must equal the mailbox's domain, the
/// address must not already exist (here or on the server), and the
/// caller must be under the per-user cap. The mailbox need not be
/// unlocked: the change is made with the admin credential, never the
/// mailbox's own. The write itself runs through the apply path
/// (`apply::create_alias`); this handler only validates the input
/// and renders the response.
pub(crate) async fn create_alias(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(b): Json<CreateAliasBody>,
) -> ApiResult {
    let admin = admin_client(&s)?;
    let input = parse_create_alias_input(&b.address, &b.mailbox_id)?;
    let created = apply::create_alias(
        &s,
        &u,
        &admin,
        &b.mailbox_id,
        &input.address,
        &input.domain,
        &input.local,
    )
    .await?;
    Ok(Json(alias_json(
        &created.id,
        &created.address,
        &created.mailbox_id,
        created.enabled,
        &created.created_at,
    ))
    .into_response())
}

/// DELETE /api/v1/aliases/:id. Removes the alias from the server list
/// and the mirror. The owner, or an admin, may delete it; anyone else
/// gets 404, never a hint the row exists. A server list that no longer
/// contains the address still converges: the mirror row goes away.
/// The write itself runs through the apply path
/// (`apply::delete_alias`).
pub(crate) async fn delete_alias(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(alias_id): Path<String>,
) -> ApiResult {
    let admin = admin_client(&s)?;
    let deleted = apply::delete_alias(&s, &u, &admin, &alias_id).await?;
    Ok(Json(json!({ "id": deleted.id, "deleted": true })).into_response())
}
fn catch_all_json(domain: &str, target: Option<&str>) -> serde_json::Value {
    json!({
        "domain": domain,
        "target_address": target,
        "enabled": target.is_some(),
    })
}

/// GET /api/v1/domains. The domains the caller can use: every server
/// domain for an admin, the distinct domains of the caller's own
/// active mailboxes otherwise. Sorted by name.
pub(crate) async fn list_domains(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    let admin = admin_client(&s)?;
    let mut names: Vec<String> = if iris_config::is_admin_email(&s.config.admin_emails, &u.email) {
        admin
            .list_domains()
            .await?
            .into_iter()
            .map(|d| d.name)
            .collect()
    } else {
        let emails = mailbox::active_mailbox_emails(&s.pool, &u.user_id).await?;
        emails
            .iter()
            .filter_map(|e| domain_of(e).map(|d| d.to_lowercase()))
            .collect()
    };
    names.sort();
    names.dedup();
    let domains: Vec<_> = names.iter().map(|n| json!({ "name": n })).collect();
    Ok(Json(json!({ "domains": domains })).into_response())
}

/// GET /api/v1/domains/catch-all. Every catch-all setting the caller
/// may manage, in one request backed by a single domain-catalog read:
/// the web used to GET each domain in turn (four concurrent workers,
/// still one whole-catalog read per domain under `organize_lock`),
/// which made an admin with many domains pay one catalog read per
/// domain and apply the results in domain order, so a 503 on an early
/// domain could swallow a 401 on a later one and a failed domain
/// silently rendered Off. One call returns the settings for every
/// domain the caller may manage (every server domain for an admin,
/// the caller's own mailbox domains otherwise) plus the managed
/// domains the server does not know, so the web can render those as
/// missing instead of a global error. The mirror
/// (`domain_catch_all`) is not refreshed here: nothing in production
/// reads it (only the per-domain GET upserts it), and a read that
/// wrote rows would need the lock for no benefit.
pub(crate) async fn list_catch_alls(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
) -> ApiResult {
    let admin = admin_client(&s)?;
    let is_admin = iris_config::is_admin_email(&s.config.admin_emails, &u.email);
    let mut managed: Vec<String> = if is_admin {
        Vec::new()
    } else {
        let emails = mailbox::active_mailbox_emails(&s.pool, &u.user_id).await?;
        emails
            .iter()
            .filter_map(|e| domain_of(e).map(|d| d.to_lowercase()))
            .collect()
    };
    let catalog = admin.list_domains().await?;
    let mut catch_alls = Vec::new();
    let mut missing = Vec::new();
    if is_admin {
        for d in &catalog {
            catch_alls.push(catch_all_json(
                &d.name.to_lowercase(),
                d.catch_all.as_deref(),
            ));
        }
    } else {
        managed.sort();
        managed.dedup();
        for name in &managed {
            match catalog.iter().find(|d| d.name.eq_ignore_ascii_case(name)) {
                Some(d) => catch_alls.push(catch_all_json(
                    &d.name.to_lowercase(),
                    d.catch_all.as_deref(),
                )),
                None => missing.push(json!({ "name": name })),
            }
        }
    }
    Ok(Json(json!({ "catch_alls": catch_alls, "missing": missing })).into_response())
}

/// GET /api/v1/domains/:domain/catch-all. The server is the source of
/// truth; the mirror row is refreshed best-effort from the answer.
pub(crate) async fn get_catch_all(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(domain): Path<String>,
) -> ApiResult {
    let admin = admin_client(&s)?;
    let domain = domain.trim().to_lowercase();
    if !apply::can_manage_domain(&s, &u, &domain).await? {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    // Hold the lock from the server read through the mirror upsert,
    // so a concurrent PUT cannot commit a new target before this GET
    // writes its stale target back to `domain_catch_all`.
    let _guard = s.organize_lock.lock().await;
    let info = admin
        .resolve_domain(&domain)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    let _ = mailbox::upsert_catch_all_mirror(
        &s.pool,
        &domain,
        info.catch_all.as_deref(),
        &iris_auth::now(),
    )
    .await;
    Ok(Json(catch_all_json(&domain, info.catch_all.as_deref())).into_response())
}

#[derive(Deserialize)]
pub(crate) struct SetCatchAllBody {
    target_address: Option<String>,
}

/// A validated catch-all target: `Some` address on the domain, or
/// `None` to disable catch-all so unknown recipients are rejected
/// again.
fn parse_catch_all_target(
    domain: &str,
    target: Option<String>,
) -> Result<Option<String>, ApiError> {
    match target.map(|t| t.trim().to_lowercase()) {
        Some(t) if !t.is_empty() => {
            if !valid_email_address(&t)
                || domain_of(&t).is_some_and(|d| !d.eq_ignore_ascii_case(domain))
            {
                return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
            }
            Ok(Some(t))
        }
        _ => Ok(None),
    }
}

/// PUT /api/v1/domains/:domain/catch-all. Sets the catch-all target
/// (an address on the same domain), or `null` to disable catch-all so
/// unknown recipients are rejected again. Catch-all accepts every
/// guessed or misspelled address, so it invites more spam: the web
/// says so next to the toggle. The write itself runs through the
/// apply path (`apply::set_catch_all`).
pub(crate) async fn set_catch_all(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(domain): Path<String>,
    Json(b): Json<SetCatchAllBody>,
) -> ApiResult {
    let admin = admin_client(&s)?;
    let domain = domain.trim().to_lowercase();
    let target = parse_catch_all_target(&domain, b.target_address)?;
    let target = apply::set_catch_all(&s, &u, &admin, &domain, target).await?;
    Ok(Json(catch_all_json(&domain, target.as_deref())).into_response())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mailbox_creds, Creds};
    use axum::body::to_bytes;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use iris_config::limits::MAX_ALIASES_PER_USER;
    use std::collections::HashMap;
    use std::sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc, Mutex,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration},
    };

    /// Armed one-shot hook for `disable_alias_on_get`: (account,
    /// alias name, domain id, Nth get) — disable that entry on the
    /// Nth `x:Account/get` for its account.
    type DisableOnGet = Arc<Mutex<Option<(String, String, String, usize)>>>;

    /// Fake Stalwart management server: stateful, so tests prove the
    /// exact JMAP calls and the read-modify-write of the alias list.
    /// `acct-me` starts with no aliases; `acct-other` already owns
    /// `taken@x.id`, so creating it for anyone else is refused with
    /// `notUpdated` exactly like a real server refuses a taken
    /// address. Domains: `x.id` (no catch-all) and `y.id` (catch-all
    /// to `postmaster@y.id`). Records every request's basic-auth user
    /// and body. Tests may seed server aliases directly, and may arm
    /// the next `x:Account/set` to drop its response — with the
    /// update committed (a lost response after a landed write) or
    /// without it (the write never landed) — or to have its committed
    /// list replaced right after, as if a concurrent out-of-band
    /// writer overwrote it.
    struct FakeMgmt {
        base_url: String,
        requests: Arc<Mutex<Vec<serde_json::Value>>>,
        state: Arc<Mutex<MgmtState>>,
        set_fail_mode: Arc<AtomicU8>,
        replace_after_set: Arc<Mutex<Option<Vec<serde_json::Value>>>>,
        domain_set_fail_mode: Arc<AtomicU8>,
        disable_on_get: DisableOnGet,
        _task: tokio::task::JoinHandle<()>,
    }

    impl FakeMgmt {
        /// Puts an alias straight onto the server for `account`, as
        /// if another management client (WebUI/CLI, or a previous
        /// attempt whose mirror write never landed) had created it.
        fn seed_alias(&self, account: &str, name: &str, domain_id: &str) {
            self.seed_alias_enabled(account, name, domain_id, true);
        }

        /// Same, with an explicit `enabled` flag: a disabled entry
        /// is what a pre-existing alias disabled out of band looks
        /// like on the server.
        fn seed_alias_enabled(&self, account: &str, name: &str, domain_id: &str, enabled: bool) {
            self.state
                .lock()
                .unwrap()
                .aliases
                .entry(account.to_string())
                .or_default()
                .push(json!({"name": name, "domainId": domain_id, "enable": enabled}));
        }

        /// The server's current alias list for `account`, in order.
        fn server_aliases(&self, account: &str) -> Vec<serde_json::Value> {
            self.state
                .lock()
                .unwrap()
                .aliases
                .get(account)
                .cloned()
                .unwrap_or_default()
        }

        /// Drops the next `x:Account/set` response without answering.
        /// `commit` decides whether the update still lands on the
        /// server first: true simulates a response lost after the
        /// write, false a write that never happened.
        fn drop_next_set_response(&self, commit: bool) {
            self.set_fail_mode
                .store(if commit { 1 } else { 2 }, Ordering::SeqCst);
        }

        /// Drops the next `x:Domain/set` response without answering,
        /// with the same commit semantics as `drop_next_set_response`.
        fn drop_next_domain_set_response(&self, commit: bool) {
            self.domain_set_fail_mode
                .store(if commit { 1 } else { 2 }, Ordering::SeqCst);
        }

        /// Answers the next `x:Domain/set` with a malformed HTTP-200
        /// body instead of a JMAP response: mode 3 still commits
        /// first, mode 4 does not. The client sees `Protocol`, the
        /// same ambiguous failure a truncated real response gives.
        fn malformed_next_domain_set_response(&self, commit: bool) {
            self.domain_set_fail_mode
                .store(if commit { 3 } else { 4 }, Ordering::SeqCst);
        }

        /// Disables one alias on the Nth `x:Account/get` for its
        /// account, as if another management client disabled it
        /// between two reads of the same handler.
        fn disable_alias_on_get(&self, account: &str, name: &str, domain_id: &str, nth_get: usize) {
            *self.disable_on_get.lock().unwrap() = Some((
                account.to_string(),
                name.to_string(),
                domain_id.to_string(),
                nth_get,
            ));
        }

        /// Replaces the account's alias list right after the next
        /// committed `x:Account/set`, as if a concurrent out-of-band
        /// writer overwrote our whole-list write with its own list.
        /// One-shot: the replacement is consumed by that set.
        fn replace_after_next_set(&self, aliases: Vec<serde_json::Value>) {
            *self.replace_after_set.lock().unwrap() = Some(aliases);
        }
    }

    struct MgmtState {
        aliases: HashMap<String, Vec<serde_json::Value>>,
        catch_all: HashMap<String, Option<String>>,
    }

    async fn fake_mgmt() -> FakeMgmt {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(Mutex::new(MgmtState {
            aliases: HashMap::from([(
                "acct-other".to_string(),
                vec![json!({"name": "taken", "domainId": "d-x", "enable": true})],
            )]),
            catch_all: HashMap::from([
                ("d-x".to_string(), None),
                ("d-y".to_string(), Some("postmaster@y.id".to_string())),
            ]),
        }));
        let task_requests = requests.clone();
        let task_state = state.clone();
        let set_fail_mode = Arc::new(AtomicU8::new(0));
        let set_dropped = Arc::new(AtomicBool::new(false));
        let replace_after_set: Arc<Mutex<Option<Vec<serde_json::Value>>>> =
            Arc::new(Mutex::new(None));
        let domain_set_fail_mode = Arc::new(AtomicU8::new(0));
        let domain_set_dropped = Arc::new(AtomicBool::new(false));
        let disable_on_get: DisableOnGet = Arc::new(Mutex::new(None));
        let get_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let task_set_fail_mode = set_fail_mode.clone();
        let task_set_dropped = set_dropped.clone();
        let task_replace_after_set = replace_after_set.clone();
        let task_domain_set_fail_mode = domain_set_fail_mode.clone();
        let task_domain_set_dropped = domain_set_dropped.clone();
        let task_disable_on_get = disable_on_get.clone();
        let task_get_counts = get_counts.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(end);
                            let headers = String::from_utf8_lossy(&bytes[..end]);
                            let length = headers
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected = Some(end + 4 + length);
                        }
                    }
                    if let Some(end) = expected {
                        if bytes.len() >= end {
                            break;
                        }
                    }
                }
                let end = header_end.unwrap();
                let head = String::from_utf8_lossy(&bytes[..end]).to_string();
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let auth_user = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if !name.eq_ignore_ascii_case("authorization") {
                            return None;
                        }
                        let token = value.trim().strip_prefix("Basic ")?;
                        let decoded = STANDARD.decode(token).unwrap_or_default();
                        let text = String::from_utf8_lossy(&decoded).to_string();
                        Some(
                            text.split_once(':')
                                .map(|(u, _)| u.to_string())
                                .unwrap_or(text),
                        )
                    })
                    .unwrap_or_default();
                let body = bytes[end + 4..].to_vec();
                let body_json: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                task_requests.lock().unwrap().push(json!({
                    "method": method, "path": path, "user": auth_user, "body": body_json,
                }));
                let payload: Vec<u8> = if method == "POST" && path == "/jmap/" {
                    let first = body_json["methodCalls"][0][0].as_str().unwrap_or_default();
                    let args = &body_json["methodCalls"][0][1];
                    match first {
                        "x:Account/get" => {
                            let id = args["ids"][0].as_str().unwrap_or_default();
                            // One-shot test hook (see
                            // `disable_alias_on_get`): on the Nth get
                            // for this account, disable the armed
                            // entry first, as if another client had
                            // just disabled it.
                            {
                                let mut counts = task_get_counts.lock().unwrap();
                                let n = counts.entry(id.to_string()).or_insert(0);
                                *n += 1;
                                if let Some((acct, name, domain_id, nth)) =
                                    task_disable_on_get.lock().unwrap().clone()
                                {
                                    if acct == id && *n == nth {
                                        if let Some(list) =
                                            task_state.lock().unwrap().aliases.get_mut(&acct)
                                        {
                                            for a in list.iter_mut() {
                                                if a["name"].as_str().unwrap_or("") == name
                                                    && a["domainId"].as_str().unwrap_or("")
                                                        == domain_id
                                                {
                                                    a["enable"] = json!(false);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let aliases = task_state
                                .lock()
                                .unwrap()
                                .aliases
                                .get(id)
                                .cloned()
                                .unwrap_or_default();
                            serde_json::to_vec(&json!({"methodResponses": [[
                                "x:Account/get",
                                {"list": [{"id": id, "aliases": aliases}], "notFound": []},
                                "g",
                            ]]}))
                            .unwrap()
                        }
                        "x:Account/set" => {
                            // Whole-list replacement: reject an alias
                            // another account already owns. An armed
                            // drop mode (see `drop_next_set_response`)
                            // closes the connection without answering:
                            // mode 1 still commits first, mode 2 does
                            // not.
                            let fail_mode = task_set_fail_mode.swap(0, Ordering::SeqCst);
                            let mut st = task_state.lock().unwrap();
                            let update = args["update"].as_object().cloned().unwrap_or_default();
                            let mut refused = false;
                            for (acct, patch) in &update {
                                let new_list: Vec<serde_json::Value> = patch["aliases"]
                                    .as_object()
                                    .map(|o| {
                                        let mut items: Vec<(usize, serde_json::Value)> = o
                                            .iter()
                                            .filter_map(|(k, v)| {
                                                Some((k.parse::<usize>().ok()?, v.clone()))
                                            })
                                            .collect();
                                        items.sort_by_key(|(k, _)| *k);
                                        items.into_iter().map(|(_, v)| v).collect()
                                    })
                                    .unwrap_or_default();
                                for (other_acct, other_aliases) in st.aliases.iter() {
                                    if other_acct == acct {
                                        continue;
                                    }
                                    for a in &new_list {
                                        let name = a["name"].as_str().unwrap_or("");
                                        let domain_id = a["domainId"].as_str().unwrap_or("");
                                        if other_aliases.iter().any(|o| {
                                            o["name"].as_str().unwrap_or("") == name
                                                && o["domainId"].as_str().unwrap_or("") == domain_id
                                        }) {
                                            refused = true;
                                        }
                                    }
                                }
                                if !refused && fail_mode != 2 {
                                    st.aliases.insert(acct.clone(), new_list);
                                }
                            }
                            // An armed concurrent writer: right after
                            // our committed set, its own whole-list
                            // write replaces the list we just wrote.
                            if !refused && fail_mode != 2 {
                                if let Some(replacement) =
                                    task_replace_after_set.lock().unwrap().take()
                                {
                                    for acct in update.keys() {
                                        st.aliases.insert(acct.clone(), replacement.clone());
                                    }
                                }
                            }
                            if refused {
                                serde_json::to_vec(&json!({"methodResponses": [[
                                    "x:Account/set",
                                    {"updated": {}, "notUpdated": {"acct-me": {"type": "invalidPatch", "description": "address taken"}}},
                                    "s",
                                ]]}))
                                .unwrap()
                            } else {
                                if fail_mode != 0 {
                                    task_set_dropped.store(true, Ordering::SeqCst);
                                }
                                serde_json::to_vec(&json!({"methodResponses": [[
                                    "x:Account/set",
                                    {"updated": {"acct-me": {}}, "notUpdated": {}},
                                    "s",
                                ]]}))
                                .unwrap()
                            }
                        }
                        "x:Domain/get" => {
                            let st = task_state.lock().unwrap();
                            let list = vec![
                                json!({"id": "d-x", "name": "x.id", "catchAllAddress": st.catch_all["d-x"]}),
                                json!({"id": "d-y", "name": "y.id", "catchAllAddress": st.catch_all["d-y"]}),
                            ];
                            serde_json::to_vec(&json!({"methodResponses": [[
                                "x:Domain/get",
                                {"list": list, "notFound": []},
                                "g",
                            ]]}))
                            .unwrap()
                        }
                        "x:Domain/set" => {
                            // Armed failure modes (see
                            // `drop_next_domain_set_response` and
                            // `malformed_next_domain_set_response`):
                            // 1 drops the response after committing,
                            // 2 drops it without committing, 3 answers
                            // with a malformed body after committing,
                            // 4 the same without committing.
                            let fail_mode = task_domain_set_fail_mode.swap(0, Ordering::SeqCst);
                            let mut st = task_state.lock().unwrap();
                            let update = args["update"].as_object().cloned().unwrap_or_default();
                            for (domain_id, patch) in &update {
                                if fail_mode != 2 && fail_mode != 4 {
                                    st.catch_all.insert(
                                        domain_id.clone(),
                                        patch["catchAllAddress"].as_str().map(str::to_string),
                                    );
                                }
                            }
                            if fail_mode == 1 || fail_mode == 2 {
                                task_domain_set_dropped.store(true, Ordering::SeqCst);
                            }
                            if fail_mode == 3 || fail_mode == 4 {
                                // Truncated JSON: the HTTP 200 arrives
                                // but cannot be parsed, so the client
                                // reports Protocol even though the
                                // server may have committed.
                                b"{\"methodResponses\":[".to_vec()
                            } else {
                                serde_json::to_vec(&json!({"methodResponses": [[
                                    "x:Domain/set",
                                    {"updated": {"d-x": {}}, "notUpdated": {}},
                                    "s",
                                ]]}))
                                .unwrap()
                            }
                        }
                        _ => br#"{"methodResponses":[]}"#.to_vec(),
                    }
                } else {
                    br#"{"error":"no such route"}"#.to_vec()
                };
                // An armed drop: close without answering, so the
                // client sees a transport failure.
                if task_set_dropped.swap(false, Ordering::SeqCst)
                    || task_domain_set_dropped.swap(false, Ordering::SeqCst)
                {
                    let _ = stream.shutdown().await;
                    continue;
                }
                let status = if method == "POST" && path == "/jmap/" {
                    "200 OK"
                } else {
                    "404 Not Found"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    payload.len()
                );
                let mut out = response.into_bytes();
                out.extend_from_slice(&payload);
                let _ = stream.write_all(&out).await;
                let _ = stream.shutdown().await;
            }
        });
        FakeMgmt {
            base_url: format!("http://{address}"),
            requests,
            state,
            set_fail_mode,
            replace_after_set,
            domain_set_fail_mode,
            disable_on_get,
            _task: task,
        }
    }

    fn requests(fake: &FakeMgmt) -> Vec<serde_json::Value> {
        fake.requests.lock().unwrap().clone()
    }

    async fn pool() -> sqlx::SqlitePool {
        iris_database::init_pool("sqlite::memory:").await.unwrap()
    }

    /// Test state: u1 (me@x.id, mailbox mb1, server acct-me) and u2
    /// (other@x.id, mailbox mb-other, server acct-other).
    async fn state(fake: &FakeMgmt, admin_user: &str, admin_emails: Vec<String>) -> Arc<AppState> {
        let pool = pool().await;
        for (uid, email) in [("u1", "me@x.id"), ("u2", "other@x.id")] {
            sqlx::query(
                "INSERT INTO app_users (id,email,display_name,created_at,updated_at) VALUES (?,?,?,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(uid)
            .bind(email)
            .bind(email)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) VALUES ('mb1','u1','me@x.id','acct-me','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) VALUES ('mb-other','u2','other@x.id','acct-other','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) VALUES ('sess-1','u1','h','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        app_state(pool, fake.base_url.clone(), admin_user, admin_emails)
    }

    /// Test-only admin password, assembled rather than written as a
    /// literal (Pakem section 10; pattern from linked_mailboxes.rs).
    fn admin_pass() -> String {
        ["admin-", "pass"].concat()
    }

    /// Same state shape, on an existing pool: lets a test re-point the
    /// config (e.g. an admin allow-list) without reseeding the data.
    fn app_state(
        pool: sqlx::SqlitePool,
        mgmt_url: String,
        admin_user: &str,
        admin_emails: Vec<String>,
    ) -> Arc<AppState> {
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: iris_config::Config {
                env: "test".into(),
                host: "127.0.0.1".into(),
                port: 8000,
                database_url: "sqlite::memory:".into(),
                session_secret: "test-secret".into(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: "http://127.0.0.1:9".into(),
                stalwart_management_url: mgmt_url,
                stalwart_admin_user: admin_user.to_string(),
                stalwart_admin_password: admin_pass(),
                heartbeat_mailbox_user: String::new(),
                heartbeat_mailbox_password: String::new(),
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
                admin_emails,
            },
        })
    }

    fn user() -> CurrentUser {
        CurrentUser {
            user_id: "u1".into(),
            email: "me@x.id".into(),
            creds: Creds {
                user: "me@x.id".into(),
                pass: "app-primary".into(),
            },
            session_id: "sess-1".into(),
            session_token: "tok-1".into(),
            ip: "127.0.0.1".into(),
            mailbox_creds: vec![(
                "mb1".to_string(),
                Creds {
                    user: "me@x.id".into(),
                    pass: "app-primary".into(),
                },
            )],
        }
    }

    fn other_user() -> CurrentUser {
        CurrentUser {
            user_id: "u2".into(),
            email: "other@x.id".into(),
            creds: Creds {
                user: "other@x.id".into(),
                pass: "app-other".into(),
            },
            session_id: "sess-2".into(),
            session_token: "tok-2".into(),
            ip: "127.0.0.1".into(),
            mailbox_creds: vec![(
                "mb-other".to_string(),
                Creds {
                    user: "other@x.id".into(),
                    pass: "app-other".into(),
                },
            )],
        }
    }

    async fn create(
        s: &Arc<AppState>,
        u: CurrentUser,
        address: &str,
        mailbox_id: &str,
    ) -> Result<axum::response::Response, ApiError> {
        create_alias(
            State(s.clone()),
            Extension(u),
            Json(CreateAliasBody {
                address: address.to_string(),
                mailbox_id: mailbox_id.to_string(),
            }),
        )
        .await
    }

    async fn create_ok(s: &Arc<AppState>, address: &str) -> String {
        let res = create(s, user(), address, "mb1").await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["address"], address);
        assert_eq!(v["enabled"], true);
        v["id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn create_writes_server_list_and_mirror_row() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        let id = create_ok(&s, "sales@x.id").await;
        let row: (String, String, String, String) = sqlx::query_as(
            "SELECT user_id, mailbox_id, address, stalwart_account_id FROM mail_aliases WHERE id=?",
        )
        .bind(&id)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "u1".into(),
                "mb1".into(),
                "sales@x.id".into(),
                "acct-me".into()
            )
        );
        // The exact JMAP patch: whole-list replacement as an
        // index-keyed map, authenticated as the admin user.
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Account/set")
            .collect();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0]["user"], "admin");
        let patch = &sets[0]["body"]["methodCalls"][0][1]["update"]["acct-me"]["aliases"];
        assert_eq!(
            patch,
            &json!({"0": {"name": "sales", "domainId": "d-x", "enable": true}})
        );
        // And the audit trail recorded it, with the address only.
        let audit: (String, String) =
            sqlx::query_as("SELECT action, detail FROM audit_events WHERE target_id=?")
                .bind(&id)
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(audit.0, "alias.create");
        assert!(audit.1.contains("sales@x.id"));
        assert!(!audit.1.contains(&admin_pass()));
    }

    #[tokio::test]
    async fn create_refuses_duplicates_wrong_domain_and_own_address() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        create_ok(&s, "sales@x.id").await;
        // Same address twice.
        let err = create(&s, user(), "sales@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "alias_taken");
        // The mailbox's own address is not an alias.
        let err = create(&s, user(), "me@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "alias_taken");
        // Another domain than the mailbox's.
        let err = create(&s, user(), "sales@y.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "alias_taken");
        // Not an address at all.
        let err = create(&s, user(), "not-an-email", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        // Another user's mailbox is not found, never aliased.
        let err = create(&s, user(), "sales@x.id", "mb-other")
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn create_conflict_when_server_refuses_taken_address() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // `taken@x.id` already belongs to acct-other on the server.
        let err = create(&s, user(), "taken@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "alias_taken");
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn create_self_heals_when_server_already_has_alias() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // A previous attempt committed on the server, but its mirror
        // write never landed: the server already holds the alias and
        // no row owns it. Creating it again must not answer
        // `alias_taken`; it heals the mirror instead.
        fake.seed_alias("acct-me", "sales", "d-x");
        let id = create_ok(&s, "sales@x.id").await;
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id=?")
            .bind(&id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // No server write was needed: the alias was already there,
        // and it was not duplicated.
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Account/set")
            .collect();
        assert_eq!(sets.len(), 0);
        assert_eq!(
            fake.server_aliases("acct-me"),
            vec![json!({"name": "sales", "domainId": "d-x", "enable": true})]
        );
    }

    #[tokio::test]
    async fn create_refuses_disabled_server_alias() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // A matching server alias that is disabled cannot be from a
        // failed IRIS create (IRIS only creates enabled aliases):
        // adopting it would report the alias as enabled while
        // Stalwart still rejects its mail.
        fake.seed_alias_enabled("acct-me", "sales", "d-x", false);
        let err = create(&s, user(), "sales@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "alias_taken");
        // No mirror row, and no server write touched the list: the
        // disabled entry is left exactly as it was.
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Account/set")
            .collect();
        assert_eq!(sets.len(), 0);
        assert_eq!(
            fake.server_aliases("acct-me"),
            vec![json!({"name": "sales", "domainId": "d-x", "enable": false})]
        );
    }

    #[tokio::test]
    async fn create_retries_when_concurrent_writer_overwrites_set() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // A concurrent out-of-band writer replaces our whole-list
        // write with its own list right after our set commits: the
        // post-write verify must notice our alias is gone and
        // re-apply it on top of the other writer's list, instead of
        // writing a mirror row for an alias the server no longer has.
        fake.replace_after_next_set(vec![
            json!({"name": "other", "domainId": "d-x", "enable": true}),
        ]);
        let id = create_ok(&s, "sales@x.id").await;
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id=?")
            .bind(&id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // Two sets: the overwritten first attempt, then the retry.
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Account/set")
            .collect();
        assert_eq!(sets.len(), 2);
        assert_eq!(
            fake.server_aliases("acct-me"),
            vec![
                json!({"name": "other", "domainId": "d-x", "enable": true}),
                json!({"name": "sales", "domainId": "d-x", "enable": true}),
            ]
        );
    }

    #[tokio::test]
    async fn create_preserves_out_of_band_alias() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // An alias another management client added to this account:
        // our whole-list write must carry it along, not erase it.
        fake.seed_alias("acct-me", "other", "d-x");
        create_ok(&s, "sales@x.id").await;
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Account/set")
            .collect();
        assert_eq!(sets.len(), 1);
        assert_eq!(
            sets[0]["body"]["methodCalls"][0][1]["update"]["acct-me"]["aliases"],
            json!({
                "0": {"name": "other", "domainId": "d-x", "enable": true},
                "1": {"name": "sales", "domainId": "d-x", "enable": true},
            })
        );
        assert_eq!(
            fake.server_aliases("acct-me"),
            vec![
                json!({"name": "other", "domainId": "d-x", "enable": true}),
                json!({"name": "sales", "domainId": "d-x", "enable": true}),
            ]
        );
    }

    #[tokio::test]
    async fn create_reconciles_when_set_response_is_lost() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // The server commits, then the response is lost: the create
        // must re-read, find the alias landed, and still write the
        // mirror row instead of failing.
        fake.drop_next_set_response(true);
        let id = create_ok(&s, "sales@x.id").await;
        let row: (String, String) =
            sqlx::query_as("SELECT mailbox_id, address FROM mail_aliases WHERE id=?")
                .bind(&id)
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(row, ("mb1".into(), "sales@x.id".into()));
        assert_eq!(
            fake.server_aliases("acct-me"),
            vec![json!({"name": "sales", "domainId": "d-x", "enable": true})]
        );
    }

    #[tokio::test]
    async fn create_reports_original_error_when_lost_set_did_not_land() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // The response is lost and the write never landed: the
        // reconcile re-read finds nothing, so the original transport
        // error is returned and no mirror row is written.
        fake.drop_next_set_response(false);
        let err = create(&s, user(), "sales@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);
        assert_eq!(err.1, "mail_server_unavailable");
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
        assert!(fake.server_aliases("acct-me").is_empty());
    }

    #[tokio::test]
    async fn list_answers_503_while_admin_credential_unset() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "", vec![]).await;
        let err = list_aliases(State(s.clone()), Extension(user()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "aliases_unavailable");
        assert!(requests(&fake).is_empty());
    }

    #[tokio::test]
    async fn list_domains_admin_sees_all_domains() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec!["admin@x.id".into()]).await;
        let mut admin = user();
        admin.email = "admin@x.id".into();
        admin.user_id = "u-admin".into();
        let res = list_domains(State(s.clone()), Extension(admin))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["domains"], json!([{"name": "x.id"}, {"name": "y.id"}]));
    }

    #[tokio::test]
    async fn list_domains_non_admin_sees_own_domains_only() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // u1's only mailbox is on x.id: y.id must not leak.
        let res = list_domains(State(s.clone()), Extension(user()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["domains"], json!([{"name": "x.id"}]));
        // A second own mailbox on y.id adds that domain, and only
        // that one; no server call is made for non-admins.
        sqlx::query(
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) VALUES ('mb-y','u1','you@y.id','acct-me','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let res = list_domains(State(s.clone()), Extension(user()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["domains"], json!([{"name": "x.id"}, {"name": "y.id"}]));
        assert!(requests(&fake).is_empty());
    }

    #[tokio::test]
    async fn list_domains_answers_503_while_admin_credential_unset() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "", vec![]).await;
        let err = list_domains(State(s.clone()), Extension(user()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "aliases_unavailable");
        assert!(requests(&fake).is_empty());
    }

    #[tokio::test]
    async fn create_answers_503_while_admin_credential_unset() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "", vec![]).await;
        let err = create(&s, user(), "sales@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "aliases_unavailable");
        // No management call was made at all.
        assert!(requests(&fake).is_empty());
    }

    #[tokio::test]
    async fn create_enforces_per_user_cap() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        for i in 0..MAX_ALIASES_PER_USER {
            sqlx::query(
                "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
                 VALUES (?,?,?,?,?,?,'2026-01-01T00:00:00Z')",
            )
            .bind(format!("a{i}"))
            .bind("u1")
            .bind("mb1")
            .bind(format!("alias{i}@x.id"))
            .bind("acct-me")
            .bind(1)
            .execute(&s.pool)
            .await
            .unwrap();
        }
        let err = create(&s, user(), "one-more@x.id", "mb1")
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "alias_limit_reached");
    }

    #[tokio::test]
    async fn delete_removes_from_server_and_mirror() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        let id = create_ok(&s, "sales@x.id").await;
        let res = delete_alias(State(s.clone()), Extension(user()), Path(id.clone()))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id=?")
            .bind(&id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
        // The last server write carried an empty alias list.
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Account/set")
            .collect();
        assert_eq!(sets.len(), 2);
        assert_eq!(
            sets[1]["body"]["methodCalls"][0][1]["update"]["acct-me"]["aliases"],
            json!({})
        );
    }

    #[tokio::test]
    async fn create_undoes_server_alias_when_mirror_insert_fails() {
        // The apply path's compensation, proven end to end: the
        // server write lands, the mirror write fails, the handler
        // undoes the server entry instead of leaving a live alias
        // with no IRIS row. The mirror failure is forced with a
        // trigger, so the test does not depend on timing or on a
        // second request racing the first.
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        sqlx::query(
            "CREATE TRIGGER trg_mirror_boom BEFORE INSERT ON mail_aliases \
             WHEN NEW.address = 'boom@x.id' BEGIN SELECT RAISE(ABORT, 'mirror boom'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = create(&s, user(), "boom@x.id", "mb1").await.unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.1, "internal_error");
        // The server entry was undone: no live alias without a row.
        assert!(
            !fake
                .server_aliases("acct-me")
                .iter()
                .any(|a| a["name"] == "boom"),
            "server still holds the undone alias: {:?}",
            fake.server_aliases("acct-me")
        );
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE address='boom@x.id'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn delete_restores_server_alias_when_mirror_delete_fails() {
        // The delete path's compensation: the server removal lands,
        // the mirror delete fails, the handler puts the server entry
        // back instead of leaving server and mirror inconsistent.
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        let id = create_ok(&s, "sales@x.id").await;
        sqlx::query(
            "CREATE TRIGGER trg_del_boom BEFORE DELETE ON mail_aliases \
             BEGIN SELECT RAISE(ABORT, 'mirror del boom'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = delete_alias(State(s.clone()), Extension(user()), Path(id.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.1, "internal_error");
        // The server entry was restored, and the mirror row survives.
        assert!(
            fake.server_aliases("acct-me")
                .iter()
                .any(|a| a["name"] == "sales"),
            "server lost the alias the failed delete should restore"
        );
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id=?")
            .bind(&id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn delete_refuses_others_alias() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        let id = create_ok(&s, "sales@x.id").await;
        // Another user sees 404, and the row survives.
        let err = delete_alias(State(s.clone()), Extension(other_user()), Path(id.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id=?")
            .bind(&id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // An admin may delete anyone's alias.
        let mut admin = user();
        admin.email = "admin@x.id".into();
        admin.user_id = "u-admin".into();
        let s_admin = app_state(
            s.pool.clone(),
            fake.base_url.clone(),
            "admin",
            vec!["admin@x.id".into()],
        );
        delete_alias(State(s_admin), Extension(admin), Path(id))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn list_returns_only_own_aliases() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        create_ok(&s, "sales@x.id").await;
        sqlx::query(
            "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
             VALUES ('other-alias','u2','mb-other','info@x.id','acct-other',1,'2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let res = list_aliases(State(s.clone()), Extension(user()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let list = v["aliases"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["address"], "sales@x.id");
    }

    #[tokio::test]
    async fn catch_all_get_and_set_round_trip() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        let res = get_catch_all(State(s.clone()), Extension(user()), Path("x.id".into()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["enabled"], false);
        assert!(v["target_address"].is_null());
        let res = set_catch_all(
            State(s.clone()),
            Extension(user()),
            Path("x.id".into()),
            Json(SetCatchAllBody {
                target_address: Some("me@x.id".into()),
            }),
        )
        .await
        .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["target_address"], "me@x.id");
        // The server write carried the target, and the mirror followed.
        let sets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Domain/set")
            .collect();
        assert_eq!(sets.len(), 1);
        assert_eq!(
            sets[0]["body"]["methodCalls"][0][1]["update"]["d-x"]["catchAllAddress"],
            "me@x.id"
        );
        let target: Option<String> = sqlx::query_scalar::<_, Option<String>>(
            "SELECT target_address FROM domain_catch_all WHERE domain='x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(target.as_deref(), Some("me@x.id"));
        // Disabling clears it again.
        set_catch_all(
            State(s.clone()),
            Extension(user()),
            Path("x.id".into()),
            Json(SetCatchAllBody {
                target_address: None,
            }),
        )
        .await
        .unwrap();
        let target: Option<String> = sqlx::query_scalar::<_, Option<String>>(
            "SELECT target_address FROM domain_catch_all WHERE domain='x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(target, None);
    }

    #[tokio::test]
    async fn catch_all_refuses_foreign_domain_and_bad_target() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // y.id has no mailbox of this user.
        let err = get_catch_all(State(s.clone()), Extension(user()), Path("y.id".into()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        // A target on another domain, or not an address at all.
        for bad in [
            Some("me@y.id".to_string()),
            Some("not-an-email".to_string()),
        ] {
            let err = set_catch_all(
                State(s.clone()),
                Extension(user()),
                Path("x.id".into()),
                Json(SetCatchAllBody {
                    target_address: bad,
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::BAD_REQUEST);
        }
        // A domain the caller owns no mailbox on is forbidden — the
        // server is never asked, so its existence does not leak.
        for domain in ["y.id", "nope.id"] {
            let err = get_catch_all(State(s.clone()), Extension(user()), Path(domain.into()))
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "{domain}");
        }
        // An admin asking for a domain the server does not know gets 404.
        let s_admin = app_state(
            s.pool.clone(),
            fake.base_url.clone(),
            "admin",
            vec!["admin@x.id".into()],
        );
        let mut admin = user();
        admin.email = "admin@x.id".into();
        admin.user_id = "u-admin".into();
        let err = get_catch_all(State(s_admin), Extension(admin), Path("nope.id".into()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn catch_all_answers_503_while_admin_credential_unset() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "", vec![]).await;
        let err = get_catch_all(State(s.clone()), Extension(user()), Path("x.id".into()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "aliases_unavailable");
    }

    #[tokio::test]
    async fn list_catch_alls_admin_sees_all_in_one_call() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec!["admin@x.id".into()]).await;
        let mut admin = user();
        admin.email = "admin@x.id".into();
        admin.user_id = "u-admin".into();
        let res = list_catch_alls(State(s.clone()), Extension(admin))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["catch_alls"],
            json!([
                {"domain": "x.id", "target_address": null, "enabled": false},
                {"domain": "y.id", "target_address": "postmaster@y.id", "enabled": true},
            ])
        );
        assert_eq!(v["missing"], json!([]));
        // One management call backs the whole answer.
        let gets: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][0] == "x:Domain/get")
            .collect();
        assert_eq!(gets.len(), 1);
    }

    #[tokio::test]
    async fn list_catch_alls_non_admin_sees_own_domains_and_missing() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // A second mailbox on a domain the server does not know.
        sqlx::query(
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) VALUES ('mb-z','u1','me@z.id','acct-me','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let res = list_catch_alls(State(s.clone()), Extension(user()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["catch_alls"],
            json!([{"domain": "x.id", "target_address": null, "enabled": false}])
        );
        assert_eq!(v["missing"], json!([{"name": "z.id"}]));
        // y.id is on the server but not the caller's, so it leaks
        // neither as a setting nor as missing.
        assert!(!body.windows(4).any(|w| w == b"y.id"));
    }

    #[tokio::test]
    async fn list_catch_alls_answers_503_while_admin_credential_unset() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "", vec![]).await;
        let err = list_catch_alls(State(s.clone()), Extension(user()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "aliases_unavailable");
        assert!(requests(&fake).is_empty());
    }

    #[tokio::test]
    async fn set_catch_all_reconciles_lost_response_when_write_landed() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // The Domain/set response is lost, but the update committed.
        fake.drop_next_domain_set_response(true);
        let res = set_catch_all(
            State(s.clone()),
            Extension(user()),
            Path("x.id".into()),
            Json(SetCatchAllBody {
                target_address: Some("me@x.id".into()),
            }),
        )
        .await
        .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["target_address"], "me@x.id");
        // The mirror followed the landed write.
        let target: Option<String> =
            sqlx::query_scalar("SELECT target_address FROM domain_catch_all WHERE domain='x.id'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(target.as_deref(), Some("me@x.id"));
    }

    #[tokio::test]
    async fn set_catch_all_returns_error_when_lost_write_never_landed() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // The Domain/set response is lost and the update never
        // committed: the readback proves it, so the original error
        // is returned instead of a phantom success.
        fake.drop_next_domain_set_response(false);
        let err = set_catch_all(
            State(s.clone()),
            Extension(user()),
            Path("x.id".into()),
            Json(SetCatchAllBody {
                target_address: Some("me@x.id".into()),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);
        assert_eq!(err.1, "mail_server_unavailable");
        // The mirror must still have no row: the failed PUT must not
        // have written one. Check it directly here — the GET below
        // upserts the server's (unset) target into the mirror, so it
        // would hide a row the PUT wrote by mistake.
        let mirror: Option<String> =
            sqlx::query_scalar("SELECT target_address FROM domain_catch_all WHERE domain='x.id'")
                .fetch_optional(&s.pool)
                .await
                .unwrap();
        assert!(mirror.is_none());
        // Server and mirror both keep the old (unset) target.
        let res = get_catch_all(State(s.clone()), Extension(user()), Path("x.id".into()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["enabled"], false);
        assert!(v["target_address"].is_null());
    }

    #[tokio::test]
    async fn set_catch_all_reconciles_malformed_response_when_write_landed() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // The Domain/set update committed, but the HTTP-200 body is
        // malformed: a Protocol error the handler must still
        // reconcile via readback instead of leaving the mirror stale.
        fake.malformed_next_domain_set_response(true);
        let res = set_catch_all(
            State(s.clone()),
            Extension(user()),
            Path("x.id".into()),
            Json(SetCatchAllBody {
                target_address: Some("me@x.id".into()),
            }),
        )
        .await
        .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["target_address"], "me@x.id");
        // The mirror followed the landed write.
        let target: Option<String> =
            sqlx::query_scalar("SELECT target_address FROM domain_catch_all WHERE domain='x.id'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(target.as_deref(), Some("me@x.id"));
    }

    #[tokio::test]
    async fn set_catch_all_returns_error_on_malformed_response_when_write_never_landed() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        // The malformed response hides a write that never committed:
        // the readback proves it, so the original Protocol error is
        // returned instead of a phantom success.
        fake.malformed_next_domain_set_response(false);
        let err = set_catch_all(
            State(s.clone()),
            Extension(user()),
            Path("x.id".into()),
            Json(SetCatchAllBody {
                target_address: Some("me@x.id".into()),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);
        assert_eq!(err.1, "mail_server_error");
        // The mirror must still have no row: the failed PUT must not
        // have written one. Check it directly here — the GET below
        // upserts the server's (unset) target into the mirror, so it
        // would hide a row the PUT wrote by mistake.
        let mirror: Option<String> =
            sqlx::query_scalar("SELECT target_address FROM domain_catch_all WHERE domain='x.id'")
                .fetch_optional(&s.pool)
                .await
                .unwrap();
        assert!(mirror.is_none());
        // Server and mirror both keep the old (unset) target.
        let res = get_catch_all(State(s.clone()), Extension(user()), Path("x.id".into()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["enabled"], false);
        assert!(v["target_address"].is_null());
    }

    #[tokio::test]
    async fn delete_restore_puts_back_the_entry_the_write_removed() {
        let fake = fake_mgmt().await;
        let s = state(&fake, "admin", vec![]).await;
        fake.seed_alias("acct-me", "sales", "d-x");
        sqlx::query(
            "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
             VALUES ('al-del','u1','mb1','sales@x.id','acct-me',1,'2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        // Another client disables the alias on the second server
        // read (the fresh read inside `update_alias_list`), after
        // the preliminary read saw it enabled.
        fake.disable_alias_on_get("acct-me", "sales", "d-x", 2);
        // Make the mirror delete fail, so the handler must restore
        // the server alias it just removed.
        sqlx::query(
            "CREATE TRIGGER fail_alias_delete BEFORE DELETE ON mail_aliases \
             BEGIN SELECT RAISE(ABORT, 'delete blocked for test'); END;",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = delete_alias(State(s.clone()), Extension(user()), Path("al-del".into()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.1, "internal_error");
        // The alias is back exactly as the accepted write removed
        // it: disabled, not re-enabled from the preliminary
        // snapshot the handler read first.
        let server = fake.server_aliases("acct-me");
        assert_eq!(server.len(), 1);
        assert_eq!(server[0]["name"], "sales");
        assert_eq!(server[0]["enable"], json!(false));
        // And the mirror row survives the refused delete.
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id='al-del'")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn mailbox_creds_helper_still_resolves() {
        // `mailbox_creds` is imported by this module; keep the import
        // honest by exercising it the way handlers do.
        assert_eq!(mailbox_creds(&user(), "mb1").unwrap().user, "me@x.id");
    }
}
