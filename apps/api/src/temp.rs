//! Anonymous temporary inboxes: random receive-only address, capability token, hard expiry.
//! Mail for *@TEMP_INBOX_DOMAIN lands in one catch-all mailbox; each inbox sees only
//! messages whose To: header is its address and that arrived after it was created.
use crate::{
    attachment_preview_response, attachment_response, client_ip, raw_response, valid_message_id,
    valid_part_id, ApiError, ApiResult, S,
};
use axum::{
    extract::{ConnectInfo, Path},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use iris_auth as auth;
use iris_config::limits::{
    MAX_TEMP_EXTENSIONS, MAX_TEMP_INBOX_LIFETIME_HOURS, TEMP_EXTEND_HOURS, TEMP_INBOX_MESSAGE_LIMIT,
};
use serde_json::json;
use std::net::SocketAddr;

const CLIENT_COOKIE: &str = "iris_temp_client";

pub(crate) fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|c| c.strip_prefix(name)?.strip_prefix('='))
}

/// 12 chars of [a-z0-9] (~62 bits) from two UUIDv4s.
fn random_local_part() -> String {
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let bytes = [
        uuid::Uuid::new_v4().into_bytes(),
        uuid::Uuid::new_v4().into_bytes(),
    ]
    .concat();
    bytes
        .iter()
        .filter(|b| **b < 252)
        .take(12)
        .map(|b| A[(*b % 36) as usize] as char)
        .collect()
}

pub async fn create(
    axum::extract::State(s): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> ApiResult {
    let now = Utc::now();
    let ip_subject = auth::hash_token(&format!(
        "{}:temp-ip:{}",
        s.config.session_secret,
        client_ip(peer, &headers)
    ));
    let client = cookie(&headers, CLIENT_COOKIE)
        .filter(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_string)
        .unwrap_or_else(auth::new_token);
    let client_subject = auth::hash_token(&format!("temp-client:{client}"));
    let expiry = Duration::hours(s.config.temp_inbox_default_expiry_hours.max(1) as i64);
    let id = uuid::Uuid::new_v4().to_string();
    let token = auth::new_token();
    let address = format!("{}@{}", random_local_part(), s.config.temp_inbox_domain);
    let expires_at = now + expiry;
    let created_at = ts(now);
    let expires_at_s = ts(expires_at);
    let ip_window_start = ts(now - Duration::hours(1));
    let client_window_start = ts(now - expiry);
    let created = crate::apply::create_temp_inbox(
        &s,
        &crate::apply::NewTempInbox {
            id: &id,
            address: &address,
            token: &token,
            ip_subject: &ip_subject,
            client_subject: &client_subject,
            created_at: &created_at,
            expires_at: &expires_at_s,
            expires_in_seconds: expiry.num_seconds(),
            ip_window_start: &ip_window_start,
            client_window_start: &client_window_start,
        },
    )
    .await?;
    let secure = if s.config.env == "production" {
        "; Secure"
    } else {
        ""
    };
    let set = format!("{CLIENT_COOKIE}={client}; Path=/api/v1/temp-inboxes; HttpOnly; SameSite=Strict; Max-Age=86400{secure}");
    Ok((
        StatusCode::CREATED,
        [(header::SET_COOKIE, set)],
        Json(json!({
            "id": created.id, "address": created.address, "access_token": created.access_token,
            "created_at": created.created_at, "expires_at": created.expires_at,
            "expires_in_seconds": created.expires_in_seconds,
        })),
    )
        .into_response())
}

/// The Bearer capability token, or 401 when the header is missing
/// or malformed. The orchestrator answers 404 for a wrong token,
/// so a token can never enumerate inbox ids.
fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))
}

/// The shared capability check for the read endpoints: Bearer
/// token, then the orchestrator's authorize (same 404 for an
/// unknown id and a wrong token, 410 for an expired inbox).
async fn authorize_temp(
    s: &crate::AppState,
    id: &str,
    headers: &HeaderMap,
) -> Result<crate::apply::TempInboxView, ApiError> {
    let token = bearer_token(headers)?;
    crate::apply::authorize_temp_inbox(s, id, token).await
}

pub(crate) fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn seconds_left(expires_at: &str) -> i64 {
    DateTime::parse_from_rfc3339(expires_at)
        .map(|t| (t.with_timezone(&Utc) - Utc::now()).num_seconds().max(0))
        .unwrap_or(0)
}

pub async fn status(
    axum::extract::State(s): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let i = authorize_temp(&s, &id, &headers).await?;
    Ok(Json(json!({
        "id": id, "address": i.address, "status": "active",
        "created_at": i.created_at, "expires_at": i.expires_at,
        "expires_in_seconds": seconds_left(&i.expires_at),
        "extensions": i.extensions,
        "extensions_left": (MAX_TEMP_EXTENSIONS - i.extensions).max(0),
    }))
    .into_response())
}

/// New expiry for a 1-hour extension, or `None` when no further extension
/// is possible: the extension count is spent, or the lifetime cap leaves no
/// room past the current expiry. Pure, so the cap rules are testable
/// without a database.
pub(crate) fn extended_expiry(
    now: DateTime<Utc>,
    current_expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    extensions: i64,
) -> Option<DateTime<Utc>> {
    if extensions >= MAX_TEMP_EXTENSIONS {
        return None;
    }
    let base = now.max(current_expires_at);
    let capped = created_at + Duration::hours(MAX_TEMP_INBOX_LIFETIME_HOURS);
    let next = (base + Duration::hours(TEMP_EXTEND_HOURS)).min(capped);
    if next <= current_expires_at {
        return None;
    }
    Some(next)
}

/// Push the expiry forward by one hour from now (or from the current
/// expiry, whichever is later), capped at 24 hours total life and at five
/// extensions. Same Bearer-token check as every other temp endpoint, so
/// one browser can never extend another browser's inbox.
pub async fn extend(
    axum::extract::State(s): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let token = bearer_token(&headers)?;
    let e = crate::apply::extend_temp_inbox(&s, &id, token).await?;
    Ok(Json(json!({
        "id": id, "address": e.address, "status": "active",
        "created_at": e.created_at, "expires_at": e.expires_at,
        "expires_in_seconds": e.expires_in_seconds,
        "extensions": e.extensions,
        "extensions_left": MAX_TEMP_EXTENSIONS - e.extensions,
    }))
    .into_response())
}

/// Delete an address early. The address stops working immediately:
/// `authorize` answers 410 for anything not `active`. The row goes to
/// `deletion_pending`, the queue the retention job already purges through
/// JMAP (mail to the address, then the row flips to `deleted`), so delete
/// reuses the expiry path instead of growing a second one.
pub async fn delete(
    axum::extract::State(s): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let token = bearer_token(&headers)?;
    let d = crate::apply::delete_temp_inbox(&s, &id, token).await?;
    Ok(Json(json!({
        "id": id, "address": d.address, "status": "deleted", "deleted_at": d.deleted_at,
    }))
    .into_response())
}

async fn mail_account(s: &crate::AppState) -> Result<String, ApiError> {
    // shortcut: one session lookup per request; cache the account id if this gets hot.
    Ok(s.jmap
        .login(
            &s.config.temp_inbox_mail_user,
            &s.config.temp_inbox_mail_password,
        )
        .await?)
}

pub async fn messages(
    axum::extract::State(s): S,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let i = authorize_temp(&s, &id, &headers).await?;
    let c = &s.config;
    let account = mail_account(&s).await?;
    let list = s
        .jmap
        .list_to(
            &c.temp_inbox_mail_user,
            &c.temp_inbox_mail_password,
            &account,
            &i.address,
            &i.created_at,
            TEMP_INBOX_MESSAGE_LIMIT,
        )
        .await?;
    Ok(
        Json(json!({ "messages": list, "expires_in_seconds": seconds_left(&i.expires_at) }))
            .into_response(),
    )
}

pub async fn message(
    axum::extract::State(s): S,
    Path((id, message_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let i = authorize_temp(&s, &id, &headers).await?;
    if !valid_message_id(&message_id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let c = &s.config;
    let account = mail_account(&s).await?;
    let m = s
        .jmap
        .get_message_to(
            &c.temp_inbox_mail_user,
            &c.temp_inbox_mail_password,
            &account,
            &message_id,
            &i.address,
        )
        .await?;
    if m.summary.received_at.as_str() < i.created_at.as_str() {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    Ok(Json(json!({ "message": m })).into_response())
}

/// Shared detail lookup for the temp raw / attachment endpoints: same
/// capability-token check, same To: check, same received-after-creation
/// check as `message`, so a temp token can never open another inbox's mail.
/// Returns the catch-all account id alongside the detail, so callers do
/// not repeat the session lookup.
async fn temp_message(
    s: &crate::AppState,
    id: &str,
    message_id: &str,
    headers: &HeaderMap,
) -> Result<(String, iris_mail::MessageDetail), ApiError> {
    let i = authorize_temp(s, id, headers).await?;
    if !valid_message_id(message_id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let c = &s.config;
    let account = mail_account(s).await?;
    let m = s
        .jmap
        .get_message_to(
            &c.temp_inbox_mail_user,
            &c.temp_inbox_mail_password,
            &account,
            message_id,
            &i.address,
        )
        .await?;
    if m.summary.received_at.as_str() < i.created_at.as_str() {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    Ok((account, m))
}

pub async fn message_raw(
    axum::extract::State(s): S,
    Path((id, message_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let (account, m) = temp_message(&s, &id, &message_id, &headers).await?;
    let c = &s.config;
    raw_response(
        &s,
        &c.temp_inbox_mail_user,
        &c.temp_inbox_mail_password,
        &account,
        &m,
    )
    .await
}

pub async fn message_attachment(
    axum::extract::State(s): S,
    Path((id, message_id, attachment_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    if !valid_part_id(&attachment_id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let (account, m) = temp_message(&s, &id, &message_id, &headers).await?;
    let c = &s.config;
    attachment_response(
        &s,
        &c.temp_inbox_mail_user,
        &c.temp_inbox_mail_password,
        &account,
        &m,
        &attachment_id,
    )
    .await
}

pub async fn message_attachment_preview(
    axum::extract::State(s): S,
    Path((id, message_id, attachment_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    if !valid_part_id(&attachment_id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let (account, m) = temp_message(&s, &id, &message_id, &headers).await?;
    let c = &s.config;
    attachment_preview_response(
        &s,
        &c.temp_inbox_mail_user,
        &c.temp_inbox_mail_password,
        &account,
        &m,
        &attachment_id,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use iris_config::limits::{ACTIVE_PER_CLIENT, IP_CREATES_PER_HOUR};
    use std::sync::Arc;

    #[test]
    fn local_part_shape() {
        let a = super::random_local_part();
        assert_eq!(a.len(), 12);
        assert!(a
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        assert_ne!(a, super::random_local_part());
    }

    #[test]
    fn extended_expiry_adds_one_hour_from_later_of_now_and_expiry() {
        let now = Utc::now();
        let created = now - Duration::minutes(30);
        // Expiry still in the future: one hour past it.
        let next = super::extended_expiry(now, now + Duration::minutes(30), created, 0).unwrap();
        assert!((next - (now + Duration::minutes(90))).num_seconds().abs() <= 1);
        // Expiry already past: one hour from now, not from the stale expiry.
        let next = super::extended_expiry(now, now - Duration::minutes(10), created, 2).unwrap();
        assert!((next - (now + Duration::hours(1))).num_seconds().abs() <= 1);
    }

    #[test]
    fn extended_expiry_stops_at_count_cap() {
        let now = Utc::now();
        assert_eq!(
            super::extended_expiry(now, now + Duration::hours(1), now, MAX_TEMP_EXTENSIONS),
            None
        );
        assert!(super::extended_expiry(
            now,
            now + Duration::hours(1),
            now,
            MAX_TEMP_EXTENSIONS - 1
        )
        .is_some());
    }

    #[test]
    fn extended_expiry_stops_at_lifetime_cap() {
        let now = Utc::now();
        // Created 23 hours ago with 1 hour left: no room past the 24-hour cap.
        let created = now - Duration::hours(23);
        assert_eq!(
            super::extended_expiry(now, now + Duration::hours(1), created, 0),
            None
        );
        // Created 23.5 hours ago with 20 minutes left: the extension is
        // truncated to the 30 minutes left under the cap.
        let created = now - Duration::minutes(23 * 60 + 30);
        let next = super::extended_expiry(now, now + Duration::minutes(20), created, 0).unwrap();
        assert!((next - (now + Duration::minutes(30))).num_seconds().abs() <= 1);
    }

    async fn test_state() -> Arc<crate::AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        Arc::new(crate::AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: iris_config::Config {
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

    fn auth_headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        h
    }

    async fn seed_inbox(
        s: &Arc<crate::AppState>,
        id: &str,
        token: &str,
        created: DateTime<Utc>,
        expires: DateTime<Utc>,
        extensions: i64,
    ) {
        sqlx::query(
            "INSERT INTO temporary_inboxes (id,address,access_token_hash,status,created_at,expires_at,extensions) VALUES (?,?,?,'active',?,?,?)",
        )
        .bind(id)
        .bind(format!("{id}@example.test"))
        .bind(auth::hash_token(token))
        .bind(super::ts(created))
        .bind(super::ts(expires))
        .bind(extensions)
        .execute(&s.pool)
        .await
        .unwrap();
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1_000_000)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn seed_rate_limit(
        s: &Arc<crate::AppState>,
        subject: &str,
        occurred_at: &str,
        outcome: &str,
        n: i64,
    ) {
        for i in 0..n {
            sqlx::query(
                "INSERT INTO rate_limit_events (id,subject_hash,action,occurred_at,outcome) VALUES (?,?,'temp_create',?,?)",
            )
            .bind(format!("seed-{subject}-{i}"))
            .bind(subject)
            .bind(occurred_at)
            .bind(outcome)
            .execute(&s.pool)
            .await
            .unwrap();
        }
    }

    fn peer() -> axum::extract::ConnectInfo<SocketAddr> {
        axum::extract::ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1234)))
    }

    #[tokio::test]
    async fn create_happy_path_returns_token_and_logs_allowed() {
        let s = test_state().await;
        let resp = super::create(State(s.clone()), peer(), HeaderMap::new())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.starts_with("iris_temp_client="), "{set_cookie}");
        let v = body_json(resp).await;
        assert_eq!(v["expires_in_seconds"], 3600);
        assert!(v["address"].as_str().unwrap().ends_with("@example.test"));
        let token = v["access_token"].as_str().unwrap().to_string();
        let id = v["id"].as_str().unwrap().to_string();
        let row: (String, String, String) = sqlx::query_as(
            "SELECT address,access_token_hash,status FROM temporary_inboxes WHERE id=?",
        )
        .bind(&id)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(row.0, v["address"].as_str().unwrap());
        assert_eq!(row.1, auth::hash_token(&token));
        assert_eq!(row.2, "active");
        // Both subjects logged "allowed" in the same transaction.
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE action='temp_create' AND outcome='allowed'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(n, 2);
    }

    #[tokio::test]
    async fn create_ip_rate_limit_blocks_and_logs() {
        let s = test_state().await;
        let now = Utc::now();
        let ip_subject = auth::hash_token("test-secret:temp-ip:127.0.0.1");
        seed_rate_limit(
            &s,
            &ip_subject,
            &super::ts(now - Duration::minutes(30)),
            "allowed",
            IP_CREATES_PER_HOUR,
        )
        .await;
        let err = super::create(State(s.clone()), peer(), HeaderMap::new())
            .await
            .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
        );
        // The attempt is logged, and no inbox was created.
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE subject_hash=? AND outcome='blocked'",
        )
        .bind(&ip_subject)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM temporary_inboxes")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn create_concurrent_creates_never_exceed_client_quota() {
        // Two creates racing with one quota slot left: exactly one
        // lands, the other answers quota_exceeded. Without the
        // organize_lock in create_temp_inbox both can read a count
        // below the limit and both land.
        let s = test_state().await;
        let now = Utc::now();
        let client = "b".repeat(64);
        let client_subject = auth::hash_token(&format!("temp-client:{client}"));
        seed_rate_limit(
            &s,
            &client_subject,
            &super::ts(now - Duration::minutes(30)),
            "allowed",
            ACTIVE_PER_CLIENT - 1,
        )
        .await;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{CLIENT_COOKIE}={client}").parse().unwrap(),
        );
        let (a, b) = tokio::join!(
            super::create(State(s.clone()), peer(), headers.clone()),
            super::create(State(s.clone()), peer(), headers),
        );
        let mut created = 0;
        let mut blocked = 0;
        for r in [a, b] {
            match r {
                Ok(resp) => {
                    assert_eq!(resp.status(), StatusCode::CREATED);
                    created += 1;
                }
                Err(err) => {
                    assert_eq!(
                        (err.0, err.1),
                        (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded")
                    );
                    blocked += 1;
                }
            }
        }
        assert_eq!((created, blocked), (1, 1));
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE subject_hash=? AND action='temp_create' AND outcome='allowed'",
        )
        .bind(&client_subject)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(n, ACTIVE_PER_CLIENT);
    }

    #[tokio::test]
    async fn create_client_quota_blocks_and_logs() {
        let s = test_state().await;
        let now = Utc::now();
        let client = "a".repeat(64);
        let client_subject = auth::hash_token(&format!("temp-client:{client}"));
        seed_rate_limit(
            &s,
            &client_subject,
            &super::ts(now - Duration::minutes(30)),
            "allowed",
            ACTIVE_PER_CLIENT,
        )
        .await;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{CLIENT_COOKIE}={client}").parse().unwrap(),
        );
        let err = super::create(State(s.clone()), peer(), headers)
            .await
            .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded")
        );
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE subject_hash=? AND outcome='blocked'",
        )
        .bind(&client_subject)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM temporary_inboxes")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn extend_happy_path_pushes_expiry_and_counts() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(&s, "inbox-a", "tok-a", now, now + Duration::hours(1), 0).await;
        let v = body_json(
            super::extend(
                State(s.clone()),
                Path("inbox-a".to_string()),
                auth_headers("tok-a"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(v["status"], "active");
        assert_eq!(v["extensions"], 1);
        assert_eq!(v["extensions_left"], MAX_TEMP_EXTENSIONS - 1);
        let secs = v["expires_in_seconds"].as_i64().unwrap();
        assert!((6900..=7200).contains(&secs), "expires in {secs}s");
        let (expires, extensions): (String, i64) = sqlx::query_as(
            "SELECT expires_at,extensions FROM temporary_inboxes WHERE id='inbox-a'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(extensions, 1);
        assert!(
            (super::parse_ts(&expires).unwrap() - (now + Duration::hours(2)))
                .num_seconds()
                .abs()
                <= 2
        );
    }

    #[tokio::test]
    async fn extend_wrong_token_is_not_found() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(&s, "inbox-a", "tok-a", now, now + Duration::hours(1), 0).await;
        let err = super::extend(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-other"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::NOT_FOUND, "not_found"));
    }

    #[tokio::test]
    async fn extend_token_cannot_touch_another_inbox() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(&s, "inbox-a", "tok-a", now, now + Duration::hours(1), 0).await;
        seed_inbox(&s, "inbox-b", "tok-b", now, now + Duration::hours(1), 0).await;
        let err = super::extend(
            State(s.clone()),
            Path("inbox-b".to_string()),
            auth_headers("tok-a"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::NOT_FOUND, "not_found"));
        // And inbox B is untouched.
        let extensions: i64 =
            sqlx::query_scalar("SELECT extensions FROM temporary_inboxes WHERE id='inbox-b'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(extensions, 0);
    }

    #[tokio::test]
    async fn extend_expired_inbox_is_gone() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(
            &s,
            "inbox-a",
            "tok-a",
            now - Duration::hours(2),
            now - Duration::minutes(1),
            0,
        )
        .await;
        let err = super::extend(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-a"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::GONE, "expired"));
        // authorize() flips the row to expired on the way out.
        let status: String =
            sqlx::query_scalar("SELECT status FROM temporary_inboxes WHERE id='inbox-a'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(status, "expired");
    }

    #[tokio::test]
    async fn extend_at_count_cap_is_conflict() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(
            &s,
            "inbox-a",
            "tok-a",
            now,
            now + Duration::hours(1),
            MAX_TEMP_EXTENSIONS,
        )
        .await;
        let err = super::extend(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-a"),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::CONFLICT, "extension_limit_reached")
        );
    }

    #[tokio::test]
    async fn extend_at_lifetime_cap_is_conflict() {
        let s = test_state().await;
        let now = Utc::now();
        // Created 23 hours ago with 1 hour left: the 24-hour cap is hit.
        seed_inbox(
            &s,
            "inbox-a",
            "tok-a",
            now - Duration::hours(23),
            now + Duration::hours(1),
            0,
        )
        .await;
        let err = super::extend(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-a"),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::CONFLICT, "extension_limit_reached")
        );
    }

    #[tokio::test]
    async fn delete_happy_path_queues_purge_and_stops_access() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(&s, "inbox-a", "tok-a", now, now + Duration::hours(1), 2).await;
        let v = body_json(
            super::delete(
                State(s.clone()),
                Path("inbox-a".to_string()),
                auth_headers("tok-a"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(v["status"], "deleted");
        let status: String =
            sqlx::query_scalar("SELECT status FROM temporary_inboxes WHERE id='inbox-a'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        // `deletion_pending`: the retention job purges the mail through JMAP
        // and flips the row to `deleted`.
        assert_eq!(status, "deletion_pending");
        // The address is dead immediately: even the status endpoint 410s.
        let err = super::status(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-a"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::GONE, "expired"));
    }

    #[tokio::test]
    async fn delete_wrong_token_is_not_found() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(&s, "inbox-a", "tok-a", now, now + Duration::hours(1), 0).await;
        let err = super::delete(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-other"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::NOT_FOUND, "not_found"));
        let status: String =
            sqlx::query_scalar("SELECT status FROM temporary_inboxes WHERE id='inbox-a'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(status, "active");
    }

    #[tokio::test]
    async fn delete_expired_inbox_is_gone() {
        let s = test_state().await;
        let now = Utc::now();
        seed_inbox(
            &s,
            "inbox-a",
            "tok-a",
            now - Duration::hours(2),
            now - Duration::minutes(1),
            0,
        )
        .await;
        let err = super::delete(
            State(s.clone()),
            Path("inbox-a".to_string()),
            auth_headers("tok-a"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::GONE, "expired"));
    }
}
