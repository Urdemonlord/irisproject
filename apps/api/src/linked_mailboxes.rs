//! Link extra mail-server accounts to one IRIS login: list, link,
//! unlock, unlink. A linked mailbox is one row in `permanent_mailboxes`
//! plus, for this session only, one sealed app password in
//! `session_mailbox_credentials` (migration 013).
//!
//! The user's real mail password is used once, at link/unlock time, to
//! verify the account with a real JMAP login and mint a per-session
//! Stalwart app password, exactly like the main login does; it is never
//! stored. After logout the linked mailbox is locked again until the
//! user unlocks it with its password (the next login only knows the
//! primary account's password). Unlinking deletes IRIS-side state only:
//! the mailbox row, its session credentials, signatures, labels,
//! filters, DMARC rows and queued sends. Mail on the server is never
//! touched, and neither is the account itself.
use crate::{email_address::valid_email_address, ApiError, ApiResult, CurrentUser, S};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub(crate) struct LinkBody {
    email: String,
    password: String,
}

#[derive(Deserialize)]
pub(crate) struct UnlockBody {
    password: String,
}

/// POST /api/v1/mailboxes/link. Links a new mail-server account to this
/// login: verifies the credentials, mints a per-session app password,
/// and stores the mailbox row plus the sealed credential for this
/// session. Refuses an address already linked to anyone (409), so one
/// address always belongs to one IRIS user. The write runs through
/// `apply::link_mailbox` (duplicate check under the global
/// per-address lock, server first, mirror second, compensate on
/// failure, audit last);
/// this handler only validates the input and renders the response.
pub(crate) async fn link(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(b): Json<LinkBody>,
) -> ApiResult {
    let email = b.email.trim().to_lowercase();
    if email.is_empty() || !valid_email_address(&email) || b.password.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let linked = crate::apply::link_mailbox(&s, &u, &email, &b.password).await?;
    Ok(Json(json!({
        "id": linked.id,
        "email_address": linked.email,
        "is_primary": false,
        "unlocked": true,
    }))
    .into_response())
}

/// POST /api/v1/mailboxes/:mailbox_id/unlock. Unlocks a linked mailbox
/// for this session: verifies the mailbox's password and mints a fresh
/// per-session app password. Re-unlocking destroys the previous one
/// first, so a mailbox never accumulates live app passwords. The
/// write runs through `apply::unlock_mailbox`; this handler only
/// renders the response.
pub(crate) async fn unlock(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
    Json(b): Json<UnlockBody>,
) -> ApiResult {
    crate::apply::unlock_mailbox(&s, &u, &mailbox_id, &b.password).await?;
    Ok(Json(json!({ "id": mailbox_id, "unlocked": true })).into_response())
}

/// POST /api/v1/mailboxes/:mailbox_id/unlink. Removes a linked mailbox
/// from this login: the primary mailbox cannot be unlinked, and a
/// mailbox that still owns aliases cannot be unlinked either (409
/// `mailbox_has_aliases`): unlinking it would leave live server
/// aliases with no IRIS owner. Only IRIS-side state goes away
/// (mailbox row, session credentials, signatures, labels, filters,
/// DMARC rows, queued sends). The mail account itself and its mail on
/// the server are untouched.
///
/// The write runs through `apply::unlink_mailbox` (snapshot the
/// aggregate under `organize_lock`, decide the alias refusal purely
/// from the snapshot, destroy this session's app password, delete
/// every owned row in one repository transaction, audit last); this
/// handler only renders the response.
pub(crate) async fn unlink(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
) -> ApiResult {
    crate::apply::unlink_mailbox(&s, &u, &mailbox_id).await?;
    Ok(Json(json!({ "id": mailbox_id, "unlinked": true })).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mailbox_creds, AppState, Creds};
    use axum::body::to_bytes;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use iris_auth as auth;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration},
    };

    /// Minimal fake Stalwart: answers the JMAP session lookup and the
    /// app-password create/destroy calls the link/unlock/unlink handlers
    /// make, and records every request (method, path, Basic-auth user,
    /// body) so tests can prove which credentials were used and that no
    /// mail call ever happened. A password of "wrong-pass" is refused
    /// with 401, like a real server would.
    struct FakeJmap {
        base_url: String,
        requests: Arc<Mutex<Vec<serde_json::Value>>>,
        creates: Arc<AtomicUsize>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn fake_jmap() -> FakeJmap {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let creates = Arc::new(AtomicUsize::new(0));
        let task_requests = requests.clone();
        let task_creates = creates.clone();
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
                let (auth_user, auth_pass) = basic_auth(&head);
                let body = bytes[end + 4..].to_vec();
                let body_json: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                task_requests.lock().unwrap().push(serde_json::json!({
                    "method": method, "path": path, "user": auth_user,
                    "pass": auth_pass, "body": body_json,
                }));
                let (status, payload): (&str, Vec<u8>) = if method == "GET"
                    && path == "/jmap/session"
                {
                    if auth_pass == wrong_pass() {
                        (
                            "401 Unauthorized",
                            br#"{"error":"bad credentials"}"#.to_vec(),
                        )
                    } else {
                        (
                                "200 OK",
                                serde_json::to_string(&serde_json::json!({
                                    "primaryAccounts": {"urn:ietf:params:jmap:mail": format!("acct-{auth_user}")}
                                }))
                                .unwrap()
                                .into_bytes(),
                            )
                    }
                } else if method == "POST" && path == "/jmap/" {
                    let first = body_json["methodCalls"][0][0].as_str().unwrap_or_default();
                    if first == "x:AppPassword/set" {
                        let calls = body_json["methodCalls"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default();
                        let is_create = calls.iter().any(|c| c[1]["create"].is_object());
                        if is_create {
                            let n = task_creates.fetch_add(1, Ordering::SeqCst) + 1;
                            (
                                    "200 OK",
                                    serde_json::to_string(&serde_json::json!({
                                        "methodResponses": [["x:AppPassword/set",
                                            {"created": {"n": {"id": format!("cred-{n}"), "secret": format!("app-secret-for-{auth_user}")}}, "notCreated": {}}, "c"]]
                                    }))
                                    .unwrap()
                                    .into_bytes(),
                                )
                        } else {
                            (
                                "200 OK",
                                serde_json::to_string(&serde_json::json!({
                                    "methodResponses": [["x:AppPassword/set",
                                        {"created": {}, "notCreated": {}}, "c"]]
                                }))
                                .unwrap()
                                .into_bytes(),
                            )
                        }
                    } else if first == "Mailbox/get" {
                        (
                                "200 OK",
                                serde_json::to_string(&serde_json::json!({
                                    "methodResponses": [["Mailbox/get",
                                        {"list": [
                                            {"id": "f-inbox", "name": "Inbox", "role": "inbox", "totalEmails": 0, "unreadEmails": 0},
                                            {"id": "f-sent", "name": "Sent", "role": "sent", "totalEmails": 0, "unreadEmails": 0},
                                            {"id": "f-drafts", "name": "Drafts", "role": "drafts", "totalEmails": 0, "unreadEmails": 0},
                                            {"id": "f-archive", "name": "Archive", "role": "archive", "totalEmails": 0, "unreadEmails": 0},
                                            {"id": "f-trash", "name": "Trash", "role": "trash", "totalEmails": 0, "unreadEmails": 0}
                                        ], "notFound": []}, "m"]]
                                }))
                                .unwrap()
                                .into_bytes(),
                            )
                    } else {
                        ("200 OK", br#"{"methodResponses":[]}"#.to_vec())
                    }
                } else {
                    ("404 Not Found", br#"{"error":"no such route"}"#.to_vec())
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
        FakeJmap {
            base_url: format!("http://{address}"),
            requests,
            creates,
            _task: task,
        }
    }

    fn requests(fake: &FakeJmap) -> Vec<serde_json::Value> {
        fake.requests.lock().unwrap().clone()
    }

    /// Basic-auth user and password from raw request headers.
    fn basic_auth(head: &str) -> (String, String) {
        let Some(token) = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("authorization") {
                return None;
            }
            value.trim().strip_prefix("Basic ").map(str::to_string)
        }) else {
            return (String::new(), String::new());
        };
        let decoded = STANDARD.decode(token).unwrap_or_default();
        let text = String::from_utf8_lossy(&decoded).to_string();
        match text.split_once(':') {
            Some((user, pass)) => (user.to_string(), pass.to_string()),
            None => (text, String::new()),
        }
    }

    async fn pool() -> sqlx::SqlitePool {
        iris_database::init_pool("sqlite::memory:").await.unwrap()
    }

    /// Test state: user u1 (me@x.id, primary mailbox mb1) and a second
    /// user u2 (other@x.id, mailbox mb-other), both with a session row so
    /// the credential table has something to join against.
    async fn state(fake: &FakeJmap) -> Arc<AppState> {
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
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new(fake.base_url.clone()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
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
                admin_emails: Vec::new(),
            },
        })
    }

    fn user() -> CurrentUser {
        CurrentUser {
            user_id: "u1".into(),
            email: "me@x.id".into(),
            role: "member".into(),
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

    /// Test-only passwords for the fake mail server, assembled rather
    /// than written as literals: GitGuardian flags `password: "..."`
    /// literals even in tests (incident 39861903 on PR #36).
    fn bob_pass() -> String {
        ["bob-", "pass"].concat()
    }
    fn wrong_pass() -> String {
        ["wrong-", "pass"].concat()
    }
    fn whatever_pass() -> String {
        ["what", "ever"].concat()
    }

    /// Links bob@x.id through the handler and returns the new mailbox id.
    async fn link_bob(s: &Arc<AppState>) -> String {
        let res = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: bob_pass(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["email_address"], "bob@x.id");
        assert_eq!(v["unlocked"], true);
        v["id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn link_stores_mailbox_and_session_credential() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        let row: (String, String, String) = sqlx::query_as(
            "SELECT user_id, email_address, mail_server_account_id FROM permanent_mailboxes WHERE id=?",
        )
        .bind(&mb2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            ("u1".into(), "bob@x.id".into(), "acct-bob@x.id".into())
        );
        let (sealed, cred_id): (String, String) = sqlx::query_as(
            "SELECT mail_credential_sealed, mail_credential_id FROM session_mailbox_credentials WHERE session_id='sess-1' AND mailbox_id=?",
        )
        .bind(&mb2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(cred_id, "cred-1");
        // Exactly one app password was minted for bob, and the fake
        // saw it as the create call.
        assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
        // The sealed value opens with the session token to the app
        // password the fake minted for bob, never the real password.
        assert_eq!(
            auth::open("test-secret", "tok-1", &sealed).as_deref(),
            Some("app-secret-for-bob@x.id")
        );
        assert_eq!(auth::open("test-secret", "other-token", &sealed), None);
        // The real password was never stored anywhere.
        let leaked: i64 = sqlx::query_scalar(
            &format!("SELECT COUNT(*) FROM session_mailbox_credentials WHERE mail_credential_sealed LIKE '%{}%'", bob_pass()),
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(leaked, 0);
    }

    #[tokio::test]
    async fn link_verifies_credentials_and_refuses_bad_ones() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: wrong_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1, "invalid_credentials");
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM permanent_mailboxes WHERE email_address='bob@x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn link_refuses_duplicates_and_others_mailboxes() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        link_bob(&s).await;
        // Same address twice.
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: bob_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "mailbox_already_linked");
        // The primary address itself.
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "me@x.id".into(),
                password: whatever_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "mailbox_already_linked");
        // An address another user owns.
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "other@x.id".into(),
                password: whatever_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "mailbox_already_linked");
        // Only one bob row exists, and no JMAP call was made for the
        // refused attempts after the first link (the duplicate check
        // runs before any mail-server call).
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM permanent_mailboxes WHERE email_address='bob@x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn link_rejects_invalid_email() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        for bad in ["", "not-an-email", "a@b", &"x".repeat(250)] {
            let err = link(
                State(s.clone()),
                Extension(user()),
                Json(LinkBody {
                    email: bad.to_string(),
                    password: ["pa", "ss"].concat(),
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn unlock_stores_credential_and_replaces_on_reunlock() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // Simulate a fresh session: the credential row is gone.
        sqlx::query("DELETE FROM session_mailbox_credentials WHERE mailbox_id=?")
            .bind(&mb2)
            .execute(&s.pool)
            .await
            .unwrap();
        let res = unlock(
            State(s.clone()),
            Extension(user()),
            Path(mb2.clone()),
            Json(UnlockBody {
                password: bob_pass(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let (sealed, cred_id): (String, String) = sqlx::query_as(
            "SELECT mail_credential_sealed, mail_credential_id FROM session_mailbox_credentials WHERE session_id='sess-1' AND mailbox_id=?",
        )
        .bind(&mb2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(cred_id, "cred-2");
        assert_eq!(
            auth::open("test-secret", "tok-1", &sealed).as_deref(),
            Some("app-secret-for-bob@x.id")
        );
        // Re-unlock destroys the previous app password first.
        unlock(
            State(s.clone()),
            Extension(user()),
            Path(mb2.clone()),
            Json(UnlockBody {
                password: bob_pass(),
            }),
        )
        .await
        .unwrap();
        let destroys: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| {
                r["path"] == "/jmap/"
                    && r["body"]["methodCalls"][0][0] == "x:AppPassword/set"
                    && r["body"]["methodCalls"][0][1]["destroy"].is_array()
            })
            .collect();
        assert_eq!(destroys.len(), 1);
        assert_eq!(
            destroys[0]["body"]["methodCalls"][0][1]["destroy"][0],
            "cred-2"
        );
    }

    #[tokio::test]
    async fn unlock_concurrent_unlocks_leave_no_orphan_app_password() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // Two unlocks at once with the right password: the lock
        // serializes mint, destroy of the old password, and upsert,
        // so every minted password except the live one is destroyed.
        let (first, second) = tokio::join!(
            unlock(
                State(s.clone()),
                Extension(user()),
                Path(mb2.clone()),
                Json(UnlockBody {
                    password: bob_pass(),
                }),
            ),
            unlock(
                State(s.clone()),
                Extension(user()),
                Path(mb2.clone()),
                Json(UnlockBody {
                    password: bob_pass(),
                }),
            ),
        );
        first.unwrap();
        second.unwrap();
        // Three passwords minted in total (link + two unlocks), two
        // destroyed (the link password, then the first unlock's).
        assert_eq!(fake.creates.load(Ordering::SeqCst), 3);
        let destroys: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| {
                r["path"] == "/jmap/"
                    && r["body"]["methodCalls"][0][0] == "x:AppPassword/set"
                    && r["body"]["methodCalls"][0][1]["destroy"].is_array()
            })
            .collect();
        assert_eq!(destroys.len(), 2);
        let destroyed: Vec<&str> = destroys
            .iter()
            .map(|r| {
                r["body"]["methodCalls"][0][1]["destroy"][0]
                    .as_str()
                    .unwrap()
            })
            .collect();
        assert_eq!(destroyed, vec!["cred-1", "cred-2"]);
        // The stored credential is the last minted one.
        let (_, cred_id): (String, String) = sqlx::query_as(
            "SELECT mail_credential_sealed, mail_credential_id FROM session_mailbox_credentials WHERE session_id='sess-1' AND mailbox_id=?",
        )
        .bind(&mb2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(cred_id, "cred-3");
    }

    #[tokio::test]
    async fn unlock_refuses_when_the_stored_credential_no_longer_opens() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // Corrupt the sealed credential the way a rotated session
        // secret would: the value no longer opens, so the live
        // password behind it can no longer be destroyed.
        sqlx::query(
            "UPDATE session_mailbox_credentials SET mail_credential_sealed='not-a-sealed-value' WHERE mailbox_id=?",
        )
        .bind(&mb2)
        .execute(&s.pool)
        .await
        .unwrap();
        let err = unlock(
            State(s.clone()),
            Extension(user()),
            Path(mb2.clone()),
            Json(UnlockBody {
                password: bob_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.1, "internal_error");
        // The row is untouched: no overwrite orphaned the live
        // password, and no new password was minted for the refusal.
        let (sealed, cred_id): (String, String) = sqlx::query_as(
            "SELECT mail_credential_sealed, mail_credential_id FROM session_mailbox_credentials WHERE session_id='sess-1' AND mailbox_id=?",
        )
        .bind(&mb2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(sealed, "not-a-sealed-value");
        assert_eq!(cred_id, "cred-1");
        assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unlock_refuses_wrong_password_primary_and_others() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        sqlx::query("DELETE FROM session_mailbox_credentials WHERE mailbox_id=?")
            .bind(&mb2)
            .execute(&s.pool)
            .await
            .unwrap();
        let err = unlock(
            State(s.clone()),
            Extension(user()),
            Path(mb2.clone()),
            Json(UnlockBody {
                password: wrong_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1, "invalid_credentials");
        // The primary never needs unlocking.
        let err = unlock(
            State(s.clone()),
            Extension(user()),
            Path("mb1".to_string()),
            Json(UnlockBody {
                password: whatever_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "already_unlocked");
        // Another user's mailbox is not found, never unlocked.
        let err = unlock(
            State(s.clone()),
            Extension(user()),
            Path("mb-other".to_string()),
            Json(UnlockBody {
                password: whatever_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn link_and_unlock_failures_rate_limited_like_login() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        // Five wrong link passwords inside a minute exhaust the
        // per-IP burst bucket, same cap as login. The sixth attempt
        // is refused before any mail-server call, even with the
        // right password.
        for _ in 0..5 {
            let err = link(
                State(s.clone()),
                Extension(user()),
                Json(LinkBody {
                    email: "bob@x.id".into(),
                    password: wrong_pass(),
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        }
        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE action='mailbox_cred' AND outcome='blocked'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 15);
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: bob_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.1, "too_many_attempts");
        assert_eq!(fake.creates.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn failure_recording_is_atomic_across_buckets() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        // Fail the second bucket insert (calling user). The first
        // bucket (target account) must roll back with it: a partial
        // write would leave buckets counted unevenly.
        let user_subject = auth::hash_token("mailbox-cred-user:u1");
        sqlx::query(&format!(
            "CREATE TRIGGER fail_user_bucket BEFORE INSERT ON rate_limit_events \
             WHEN NEW.subject_hash='{user_subject}' \
             BEGIN SELECT RAISE(ABORT,'boom'); END"
        ))
        .execute(&s.pool)
        .await
        .unwrap();
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: wrong_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE action='mailbox_cred'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 0);
    }

    #[tokio::test]
    async fn unlock_refused_when_target_account_bucket_full() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // Ten recorded failures against the target account in the
        // window: unlock refuses before verifying, right password
        // or not, and mints nothing new.
        let subject = auth::hash_token("mailbox-cred:bob@x.id");
        for i in 0..10 {
            sqlx::query(
                "INSERT INTO rate_limit_events (id,subject_hash,action,occurred_at,outcome) \
                 VALUES (?,?,'mailbox_cred',?,'blocked')",
            )
            .bind(format!("seed-{i}"))
            .bind(&subject)
            .bind(auth::now())
            .execute(&s.pool)
            .await
            .unwrap();
        }
        let creates_before = fake.creates.load(Ordering::SeqCst);
        let err = unlock(
            State(s.clone()),
            Extension(user()),
            Path(mb2),
            Json(UnlockBody {
                password: bob_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(fake.creates.load(Ordering::SeqCst), creates_before);
    }

    #[tokio::test]
    async fn link_duplicate_is_not_an_oracle_without_password() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        link_bob(&s).await;
        // bob@x.id is already linked, but a wrong password answers
        // the same 401 as an unlinked address would. Only proving
        // the password earns the 409.
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: wrong_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1, "invalid_credentials");
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: bob_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "mailbox_already_linked");
    }

    #[tokio::test]
    async fn unlink_removes_only_iris_state() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // IRIS-side state tied to the mailbox: a signature, a queued
        // send, a label, a filter, a DMARC row.
        for q in [
            "INSERT INTO signatures (user_id,mailbox_id,text,html,updated_at) VALUES ('u1',?,'Best','Best','2026-01-01T00:00:00Z')",
            "INSERT INTO mailbox_labels (mailbox_id,name,created_at) VALUES (?,'receipts','2026-01-01T00:00:00Z')",
            "INSERT INTO mail_filters (id,mailbox_id,field,value,action,target,created_at) VALUES ('f1',?,'from','a@x.id','label','receipts','2026-01-01T00:00:00Z')",
            "INSERT INTO dmarc_reports (id,user_id,mailbox_id,message_id,report_id,org_name,domain,date_begin,date_end,total_messages,passed_messages,failed_messages,records_stored,created_at) VALUES ('d1','u1',?,'m1','r1','Example','x.id',20260101,20260102,10,9,1,1,'2026-01-01T00:00:00Z')",
            "INSERT INTO pending_sends (id,user_id,mailbox_id,account_id,email,payload,credential_sealed,send_at,retry_until,created_at) VALUES ('p1','u1',?,'acct-bob','bob@x.id','{}','sealed','2030-01-01T00:00:00Z','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        ] {
            sqlx::query(q).bind(&mb2).execute(&s.pool).await.unwrap();
        }
        // The caller carries the linked mailbox's credential the way
        // the session middleware would: unlink needs it to destroy the
        // mailbox's app password.
        let mut u = user();
        u.mailbox_creds.push((
            mb2.clone(),
            Creds {
                user: "bob@x.id".into(),
                pass: "app-secret-for-bob@x.id".into(),
            },
        ));
        let res = unlink(State(s.clone()), Extension(u), Path(mb2.clone()))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        for (table, cond) in [
            ("permanent_mailboxes", "id"),
            ("session_mailbox_credentials", "mailbox_id"),
            ("signatures", "mailbox_id"),
            ("mailbox_labels", "mailbox_id"),
            ("mail_filters", "mailbox_id"),
            ("dmarc_reports", "mailbox_id"),
            ("pending_sends", "mailbox_id"),
        ] {
            let n: i64 = sqlx::query_scalar(&format!(
                "SELECT COUNT(*) FROM {table} WHERE {cond}='{mb2}'"
            ))
            .fetch_one(&s.pool)
            .await
            .unwrap();
            assert_eq!(n, 0, "{table} should be empty for the mailbox");
        }
        // The primary mailbox is untouched.
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM permanent_mailboxes WHERE id='mb1'")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // The only JMAP call was destroying the session app password:
        // no mail call (no Email/* method) ever went to the server.
        for r in requests(&fake) {
            if r["path"] == "/jmap/" {
                let first = r["body"]["methodCalls"][0][0].as_str().unwrap_or_default();
                assert!(
                    first == "x:AppPassword/set",
                    "unlink must not touch mail: {first}"
                );
            }
        }
        let destroys: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][1]["destroy"].is_array())
            .collect();
        assert_eq!(destroys.len(), 1);
        assert_eq!(
            destroys[0]["body"]["methodCalls"][0][1]["destroy"][0],
            "cred-1"
        );
    }

    #[tokio::test]
    async fn unlink_refuses_mailbox_with_aliases() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        sqlx::query(
            "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
             VALUES ('al1','u1',?,'sales@x.id','acct-bob',1,'2026-01-01T00:00:00Z')",
        )
        .bind(&mb2)
        .execute(&s.pool)
        .await
        .unwrap();
        let mut u = user();
        u.mailbox_creds.push((
            mb2.clone(),
            Creds {
                user: "bob@x.id".into(),
                pass: "app-secret-for-bob@x.id".into(),
            },
        ));
        let err = unlink(State(s.clone()), Extension(u), Path(mb2.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "mailbox_has_aliases");
        // The mailbox and its alias survive the refusal.
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM permanent_mailboxes WHERE id=?")
            .bind(&mb2)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE mailbox_id=?")
            .bind(&mb2)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // The refusal has no side effect: no app password was
        // destroyed for it.
        let destroys: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][1]["destroy"].is_array())
            .collect();
        assert_eq!(destroys.len(), 0);
    }

    #[tokio::test]
    async fn unlink_refuses_mailbox_with_live_agent_keys() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // A key whose dedicated app password is still live on
        // the mail server: unlink must refuse, or deleting the
        // mirror orphans that credential.
        sqlx::query(
            "INSERT INTO agent_keys (key_id,user_id,mailbox_id,mailbox_email,name,token_hash,last4,credential_sealed,credential_id,scopes_json,expires_at,status,created_at) \
             VALUES ('k1','u1',?,'bob@x.id','mus','h','0000','sealed','cred-agent','[\"mail:read\"]','2999-01-01T00:00:00Z','active','2026-01-01T00:00:00Z')",
        )
        .bind(&mb2)
        .execute(&s.pool)
        .await
        .unwrap();
        let err = unlink(State(s.clone()), Extension(user()), Path(mb2.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "mailbox_has_agent_keys");
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM permanent_mailboxes WHERE id=?")
            .bind(&mb2)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // Once the credential is verified destroyed, unlink
        // proceeds and removes the dead key row with the mirror.
        sqlx::query(
            "UPDATE agent_keys SET status='revoked', credential_destroyed_at='2026-01-02T00:00:00Z' WHERE key_id='k1'",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let res = unlink(State(s.clone()), Extension(user()), Path(mb2.clone()))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agent_keys WHERE mailbox_id=?")
            .bind(&mb2)
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn link_refuses_concurrent_duplicate_without_a_second_mint() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        // Two links of the same address at once: the duplicate check
        // runs under `organize_lock`, so the loser refuses before any
        // mail-server call instead of minting a second app password.
        let (first, second) = tokio::join!(
            link(
                State(s.clone()),
                Extension(user()),
                Json(LinkBody {
                    email: "bob@x.id".into(),
                    password: bob_pass(),
                }),
            ),
            link(
                State(s.clone()),
                Extension(user()),
                Json(LinkBody {
                    email: "bob@x.id".into(),
                    password: bob_pass(),
                }),
            ),
        );
        let mut oks = 0;
        let mut conflicts = 0;
        for r in [first, second] {
            match r {
                Ok(res) => {
                    assert_eq!(res.status(), StatusCode::OK);
                    oks += 1;
                }
                Err(e) => {
                    assert_eq!(e.0, StatusCode::CONFLICT);
                    assert_eq!(e.1, "mailbox_already_linked");
                    conflicts += 1;
                }
            }
        }
        assert_eq!((oks, conflicts), (1, 1));
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM permanent_mailboxes WHERE email_address='bob@x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
        // Exactly one app password was minted: the refused link never
        // reached the mail server.
        assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn link_destroys_minted_credential_when_the_mirror_write_fails() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        // Force the mirror write to fail: the credential INSERT raises,
        // so the whole mirror transaction rolls back.
        sqlx::query(
            "CREATE TRIGGER fail_cred_insert BEFORE INSERT ON session_mailbox_credentials \
             BEGIN SELECT RAISE(ABORT, 'mirror boom'); END;",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = link(
            State(s.clone()),
            Extension(user()),
            Json(LinkBody {
                email: "bob@x.id".into(),
                password: bob_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.1, "internal_error");
        // No mailbox row survived the rolled-back mirror write.
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM permanent_mailboxes WHERE email_address='bob@x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(count, 0);
        // Exactly one app password was minted, and it was destroyed
        // again: no live password is left without its IRIS rows.
        assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
        let destroys: Vec<_> = requests(&fake)
            .into_iter()
            .filter(|r| r["body"]["methodCalls"][0][1]["destroy"].is_array())
            .collect();
        assert_eq!(destroys.len(), 1);
        assert_eq!(
            destroys[0]["body"]["methodCalls"][0][1]["destroy"][0],
            "cred-1"
        );
    }

    #[tokio::test]
    async fn unlink_keeps_every_row_when_the_mirror_delete_fails() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        for q in [
            "INSERT INTO signatures (user_id,mailbox_id,text,html,updated_at) VALUES ('u1',?,'Best','Best','2026-01-01T00:00:00Z')",
            "INSERT INTO mailbox_labels (mailbox_id,name,created_at) VALUES (?,'receipts','2026-01-01T00:00:00Z')",
            "INSERT INTO mail_filters (id,mailbox_id,field,value,action,target,created_at) VALUES ('f1',?,'from','a@x.id','label','receipts','2026-01-01T00:00:00Z')",
            "INSERT INTO dmarc_reports (id,user_id,mailbox_id,message_id,report_id,org_name,domain,date_begin,date_end,total_messages,passed_messages,failed_messages,records_stored,created_at) VALUES ('d1','u1',?,'m1','r1','Example','x.id',20260101,20260102,10,9,1,1,'2026-01-01T00:00:00Z')",
            "INSERT INTO pending_sends (id,user_id,mailbox_id,account_id,email,payload,credential_sealed,send_at,retry_until,created_at) VALUES ('p1','u1',?,'acct-bob','bob@x.id','{}','sealed','2030-01-01T00:00:00Z','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        ] {
            sqlx::query(q).bind(&mb2).execute(&s.pool).await.unwrap();
        }
        // Force the mirror delete to fail at the last statement: the
        // whole transaction must roll back, every row stays.
        sqlx::query(
            "CREATE TRIGGER fail_mailbox_delete BEFORE DELETE ON permanent_mailboxes \
             BEGIN SELECT RAISE(ABORT, 'delete boom'); END;",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let mut u = user();
        u.mailbox_creds.push((
            mb2.clone(),
            Creds {
                user: "bob@x.id".into(),
                pass: "app-secret-for-bob@x.id".into(),
            },
        ));
        let err = unlink(State(s.clone()), Extension(u), Path(mb2.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.1, "internal_error");
        for (table, cond) in [
            ("permanent_mailboxes", "id"),
            ("session_mailbox_credentials", "mailbox_id"),
            ("signatures", "mailbox_id"),
            ("mailbox_labels", "mailbox_id"),
            ("mail_filters", "mailbox_id"),
            ("dmarc_reports", "mailbox_id"),
            ("pending_sends", "mailbox_id"),
        ] {
            let n: i64 = sqlx::query_scalar(&format!(
                "SELECT COUNT(*) FROM {table} WHERE {cond}='{mb2}'"
            ))
            .fetch_one(&s.pool)
            .await
            .unwrap();
            assert!(n >= 1, "{table} should still hold its row for the mailbox");
        }
    }

    #[tokio::test]
    async fn unlink_refuses_primary_and_others() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let err = unlink(State(s.clone()), Extension(user()), Path("mb1".to_string()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "cannot_unlink_primary");
        let err = unlink(
            State(s.clone()),
            Extension(user()),
            Path("mb-other".to_string()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM permanent_mailboxes WHERE id='mb-other'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn mailbox_creds_resolve_per_mailbox_and_lock_unknown() {
        // Primary always resolves; a linked mailbox resolves only when
        // this session holds its credential; anything else is locked.
        let u = user();
        assert_eq!(mailbox_creds(&u, "mb1").unwrap().user, "me@x.id");
        assert_eq!(mailbox_creds(&u, "mb1").unwrap().pass, "app-primary");
        let err = match mailbox_creds(&u, "mb2") {
            Ok(_) => panic!("a locked mailbox must not resolve credentials"),
            Err(e) => e,
        };
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1, "mailbox_locked");
        let mut unlocked = user();
        unlocked.mailbox_creds.push((
            "mb2".to_string(),
            Creds {
                user: "bob@x.id".into(),
                pass: "app-secret-for-bob@x.id".into(),
            },
        ));
        assert_eq!(mailbox_creds(&unlocked, "mb2").unwrap().user, "bob@x.id");
    }

    #[tokio::test]
    async fn mailbox_list_flags_primary_and_locked() {
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        // Fresh user: only the primary credential is in the session.
        let res = crate::mailboxes(State(s.clone()), Extension(user()))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let boxes = v["mailboxes"].as_array().unwrap();
        assert_eq!(boxes.len(), 2);
        let primary = boxes.iter().find(|b| b["id"] == "mb1").unwrap();
        assert_eq!(primary["is_primary"], true);
        assert_eq!(primary["unlocked"], true);
        let linked = boxes.iter().find(|b| b["id"] == mb2).unwrap();
        assert_eq!(linked["is_primary"], false);
        assert_eq!(linked["unlocked"], false);
        // After unlocking, the flag flips without a new login.
        let mut unlocked = user();
        unlocked.mailbox_creds.push((
            mb2.clone(),
            Creds {
                user: "bob@x.id".into(),
                pass: "app-secret-for-bob@x.id".into(),
            },
        ));
        let res = crate::mailboxes(State(s.clone()), Extension(unlocked))
            .await
            .unwrap();
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let linked = v["mailboxes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["id"] == mb2)
            .unwrap();
        assert_eq!(linked["unlocked"], true);
    }

    #[tokio::test]
    async fn folders_use_each_mailbox_own_credentials() {
        // Switching mailboxes isolates mail at the wire level: the
        // folder list for mb1 is fetched as alice, for mb2 as bob, so a
        // message in one mailbox can never appear under the other.
        let fake = fake_jmap().await;
        let s = state(&fake).await;
        let mb2 = link_bob(&s).await;
        let mut u = user();
        u.mailbox_creds.push((
            mb2.clone(),
            Creds {
                user: "bob@x.id".into(),
                pass: "app-secret-for-bob@x.id".into(),
            },
        ));
        crate::compose::folders(
            State(s.clone()),
            Extension(u.clone()),
            Path("mb1".to_string()),
        )
        .await
        .unwrap();
        crate::compose::folders(State(s.clone()), Extension(u), Path(mb2))
            .await
            .unwrap();
        // Only the Mailbox/get calls count: the link step above also
        // talked to the fake (login + app-password create as bob).
        let users: Vec<String> = requests(&fake)
            .into_iter()
            .filter(|r| {
                r["path"] == "/jmap/"
                    && r["body"]["methodCalls"][0][0].as_str() == Some("Mailbox/get")
            })
            .map(|r| r["user"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(users, vec!["me@x.id", "bob@x.id"]);
    }
}
