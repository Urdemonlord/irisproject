//! Undo send: a compose send waits out a 10 second window in SQLite
//! before the background sweeper dispatches it, so the web can offer Undo.
//!
//! The request handler only validates and queues; delivery happens in
//! `sweep_pending_sends`, which runs every second in-process. The pending row
//! carries the validated compose request as JSON plus the user's mail
//! credential sealed with the server secret alone (the sweeper has no
//! session token to open a session-sealed credential with). The row is
//! deleted on dispatch, on undo, or when its retry deadline passes.
//!
//! At-least-once, by design: a row is claimed atomically (a conditional
//! UPDATE, so two sweeps cannot both send it), but a crash between a
//! successful delivery and the row delete would re-dispatch after a
//! restart. The relay and JMAP have no idempotency key for user compose
//! sends, so that window cannot be closed here; it is one DELETE
//! statement wide.
//!
//! The writes live in the Sending apply path (`apply.rs`) over the
//! `sending` repository (`crates/database`): this module only holds
//! the undo handler, the sweeper loop, and the tests.
use crate::{ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension,
};
use std::sync::Arc;

const SWEEP_INTERVAL_SECS: u64 = 1;

/// DELETE /api/v1/mailboxes/:mailbox_id/pending-sends/:id, undo a send
/// inside the window. 204 when the send is cancelled, 409 when it is
/// already being dispatched, 404 when it already went out (or never
/// existed). Only the owning user and mailbox can cancel a row.
pub(crate) async fn undo(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, id)): Path<(String, String)>,
) -> ApiResult {
    match crate::apply::undo_pending_send(&s, &u, &mailbox_id, &id).await? {
        crate::apply::UndoOutcome::Cancelled => Ok(StatusCode::NO_CONTENT.into_response()),
        crate::apply::UndoOutcome::AlreadySent => {
            Err(ApiError(StatusCode::CONFLICT, "already_sent"))
        }
        crate::apply::UndoOutcome::Unknown => {
            Err(ApiError(StatusCode::NOT_FOUND, "unknown_pending_send"))
        }
    }
}

pub(crate) async fn run(s: Arc<AppState>) {
    if let Err(e) = crate::apply::reset_stuck_claims(&s).await {
        tracing::warn!("pending sends reset: {} {}", e.0, e.1);
    }
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_INTERVAL_SECS));
    loop {
        tick.tick().await;
        if let Err(e) = crate::apply::sweep_pending_sends(&s).await {
            tracing::warn!("pending sends sweep: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compose::ComposeBody, Creds};
    use chrono::{Duration, SecondsFormat, Utc};
    use iris_auth as auth;
    use iris_mail::{Relay, RelayChain, ResendClient};

    fn ts(t: chrono::DateTime<Utc>) -> String {
        t.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    fn test_user() -> CurrentUser {
        CurrentUser {
            user_id: "u1".into(),
            email: "me@x.id".into(),
            role: "member".into(),
            creds: Creds {
                user: "me@x.id".into(),
                pass: "secret".into(),
            },
            session_id: "sess-1".into(),
            session_token: "tok-1".into(),
            ip: "127.0.0.1".into(),
            mailbox_creds: vec![(
                "mb1".to_string(),
                Creds {
                    user: "me@x.id".into(),
                    pass: "secret".into(),
                },
            )],
        }
    }

    fn body() -> ComposeBody {
        ComposeBody {
            to: vec!["b@example.com".into()],
            subject: "hi".into(),
            text: "hello".into(),
            ..Default::default()
        }
    }

    async fn state_with_relay(relay: Option<RelayChain>) -> Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        // Production queues only after `owned_mailbox` finds the
        // permanent_mailboxes row, and dispatch re-checks that row
        // fail-closed; seed it so the fixture matches that
        // invariant instead of dispatching for a missing mailbox.
        sqlx::query(
            "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
             VALUES ('u1','me@x.id','Me','member','active', \
                     '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        for (id, email, account) in [("mb1", "me@x.id", "acc1"), ("mb2", "bob@x.id", "acc2")] {
            sqlx::query(
                "INSERT INTO permanent_mailboxes \
                 (id,user_id,email_address,mail_server_account_id,status,quota_bytes, \
                  created_at,updated_at) \
                 VALUES (?,'u1',?,?,'active',1073741824, \
                         '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(email)
            .bind(account)
            .execute(&pool)
            .await
            .unwrap();
        }
        // Full Config literal, like the other test states: adding a field
        // to Config breaks this on purpose, so the test state never
        // silently runs with a zero value.
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay,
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
                resend_api_key: "test-resend-key".into(),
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

    /// Minimal local stand-in for the Resend relay: answers every request
    /// with the given status line and JSON body, and counts calls plus the
    /// raw request bytes, so a test can prove whether the relay was hit
    /// and what the send path actually rendered.
    struct FakeRelay {
        endpoint: String,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        captured: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn fake_relay(status_line: &'static str, response_body: &'static str) -> FakeRelay {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::{timeout, Duration},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls_in_task = calls.clone();
        let captured_in_task = captured.clone();
        let status_line = status_line.to_string();
        let response_body = response_body.to_string();
        let task = tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                calls_in_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 1024];
                let mut expected = None;
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    if expected.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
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
                    if expected.is_some_and(|end| bytes.len() >= end) {
                        break;
                    }
                }
                *captured_in_task.lock().unwrap() = bytes;
                let response = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                    response_body.len(),
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        FakeRelay {
            endpoint: format!("http://{address}"),
            calls,
            captured,
            _task: task,
        }
    }

    fn relay_chain(fake: &FakeRelay) -> RelayChain {
        RelayChain::new(vec![Relay::Resend(ResendClient::with_endpoint(
            "test-resend-key".into(),
            format!("{}/emails", fake.endpoint),
        ))])
    }

    async fn queued(state: &Arc<AppState>) -> crate::apply::Queued {
        crate::apply::queue_pending_send(
            state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            body(),
            None,
        )
        .await
        .unwrap()
    }

    async fn set_due(pool: &sqlx::SqlitePool, id: &str) {
        sqlx::query("UPDATE pending_sends SET send_at=? WHERE id=?")
            .bind(ts(Utc::now() - Duration::seconds(1)))
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }

    async fn row_status(pool: &sqlx::SqlitePool, id: &str) -> Option<String> {
        sqlx::query_scalar("SELECT status FROM pending_sends WHERE id=?")
            .bind(id)
            .fetch_optional(pool)
            .await
            .unwrap()
    }

    fn calls(fake: &FakeRelay) -> usize {
        fake.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn queue_stores_row_for_the_window() {
        let state = state_with_relay(None).await;
        let q = queued(&state).await;
        let row: (String, String, String, i64) =
            sqlx::query_as("SELECT status, send_at, email, attempts FROM pending_sends WHERE id=?")
                .bind(&q.id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(row.0, "pending");
        assert_eq!(row.2, "me@x.id");
        assert_eq!(row.3, 0);
        // send_at is ~10s out: not due yet, so a sweep must not send it.
        let sent_at: chrono::DateTime<Utc> =
            chrono::DateTime::parse_from_rfc3339(&row.1).unwrap().into();
        assert!(sent_at > Utc::now() + Duration::seconds(8));
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("pending")
        );
    }

    #[tokio::test]
    async fn queue_from_a_linked_mailbox_stores_that_mailbox() {
        // A queued send from a linked mailbox must dispatch as that
        // mailbox: the row carries the mailbox's address and its own
        // app password, never the primary's.
        let state = state_with_relay(None).await;
        let creds = Creds {
            user: "bob@x.id".into(),
            pass: "app-secret-for-bob".into(),
        };
        let q = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb2",
            "acc2",
            "bob@x.id",
            &creds,
            body(),
            None,
        )
        .await
        .unwrap();
        let (email, sealed): (String, String) =
            sqlx::query_as("SELECT email, credential_sealed FROM pending_sends WHERE id=?")
                .bind(&q.id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(email, "bob@x.id");
        assert_eq!(
            auth::open_server("test-secret", &sealed).as_deref(),
            Some("app-secret-for-bob")
        );
    }

    #[tokio::test]
    async fn queued_html_send_dispatches_as_multipart() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let mut html_body = body();
        html_body.html = Some("<p>Hello <b>world</b></p>".into());
        html_body.text = "Hello world".into();
        let q = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            html_body,
            None,
        )
        .await
        .unwrap();
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 1);
        let captured = String::from_utf8(fake.captured.lock().unwrap().clone()).unwrap();
        assert!(
            captured.contains("\"html\":\"<p>Hello <b>world</b></p>\""),
            "relay got: {captured}"
        );
        assert!(
            captured.contains("\"text\":\"Hello world\""),
            "relay got: {captured}"
        );
        assert_eq!(row_status(&state.pool, &q.id).await, None);
    }

    #[tokio::test]
    async fn undo_within_window_cancels_and_relay_is_never_called() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        let res = undo(
            State(state.clone()),
            Extension(test_user()),
            Path(("mb1".to_string(), q.id.clone())),
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(row_status(&state.pool, &q.id).await, None);
        // Even a due sweep afterwards has nothing to send.
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 0);
    }

    #[tokio::test]
    async fn undo_of_another_users_row_is_not_found() {
        let state = state_with_relay(None).await;
        let q = queued(&state).await;
        let mut other = test_user();
        other.user_id = "u2".into();
        let res = undo(
            State(state.clone()),
            Extension(other),
            Path(("mb1".to_string(), q.id.clone())),
        )
        .await;
        let err = res.unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        assert_eq!(err.1, "unknown_pending_send");
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("pending")
        );
    }

    #[tokio::test]
    async fn past_due_row_dispatches_via_relay() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 1);
        let body = String::from_utf8(fake.captured.lock().unwrap().clone()).unwrap();
        assert!(body.contains("b@example.com"), "relay got: {body}");
        assert!(body.contains("\"subject\":\"hi\""), "relay got: {body}");
        assert_eq!(row_status(&state.pool, &q.id).await, None);
    }

    #[tokio::test]
    async fn concurrent_sweeps_send_once() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        let (a, b) = tokio::join!(
            crate::apply::sweep_pending_sends(&state),
            crate::apply::sweep_pending_sends(&state)
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(calls(&fake), 1);
        assert_eq!(row_status(&state.pool, &q.id).await, None);
    }

    #[tokio::test]
    async fn stuck_claim_from_a_restart_dispatches() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        // Simulate a crash between claim and dispatch: the row is left `sending`.
        sqlx::query("UPDATE pending_sends SET status='sending' WHERE id=?")
            .bind(&q.id)
            .execute(&state.pool)
            .await
            .unwrap();
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(
            calls(&fake),
            0,
            "stuck claim is not retried by a plain sweep"
        );
        crate::apply::reset_stuck_claims(&state).await.unwrap();
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 1);
        assert_eq!(row_status(&state.pool, &q.id).await, None);
    }

    #[tokio::test]
    async fn rejected_send_marks_row_failed() {
        let fake = fake_relay("400 Bad Request", r#"{"message":"bad recipient"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 1);
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("failed")
        );
        let error: Option<String> =
            sqlx::query_scalar("SELECT error FROM pending_sends WHERE id=?")
                .bind(&q.id)
                .fetch_optional(&state.pool)
                .await
                .unwrap();
        assert!(error.unwrap().contains("bad recipient"));
    }

    #[tokio::test]
    async fn double_submit_queues_once() {
        let state = state_with_relay(None).await;
        let q1 = queued(&state).await;
        let q2 = queued(&state).await;
        assert_eq!(
            q1.id, q2.id,
            "second identical submit answers from the first row"
        );
        assert!(q2.deduped);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_sends")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
        // A genuinely different send still queues a second row.
        let mut other = body();
        other.subject = "different".into();
        let q3 = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            other,
            None,
        )
        .await
        .unwrap();
        assert_ne!(q3.id, q1.id);
        assert!(!q3.deduped);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_sends")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn idempotency_key_replay_queues_once() {
        // Offline queue replay after the undo window: same key
        // and same payload, same answer, no second row. The
        // same key with a different payload is a 409, never a
        // silent success that drops the second mail (finding
        // 25; this test previously asserted the old behavior).
        let state = state_with_relay(None).await;
        let q1 = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            body(),
            Some("offline-key-1"),
        )
        .await
        .unwrap();
        let q2 = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            body(),
            Some("offline-key-1"),
        )
        .await
        .unwrap();
        assert_eq!(q1.id, q2.id);
        assert!(q2.deduped);
        let mut other = body();
        other.subject = "changed".into();
        let err = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            other,
            Some("offline-key-1"),
        )
        .await
        .err()
        .expect("same key, different payload must conflict");
        assert_eq!(err.0, axum::http::StatusCode::CONFLICT);
        assert_eq!(err.1, "idempotency_conflict");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_sends")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn dedupe_hit_records_idempotency_key() {
        // Finding 16: an identical payload deduped inside the
        // undo window must still record the key, or a replay
        // after the window queues a second copy.
        let state = state_with_relay(None).await;
        let q1 = queued(&state).await;
        let q2 = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            body(),
            Some("offline-key-2"),
        )
        .await
        .unwrap();
        assert_eq!(q1.id, q2.id);
        assert!(q2.deduped);
        // After the window the pending row is gone (dispatched);
        // the recorded key alone must answer the replay.
        sqlx::query("DELETE FROM pending_sends WHERE id=?")
            .bind(&q1.id)
            .execute(&state.pool)
            .await
            .unwrap();
        let q3 = crate::apply::queue_pending_send(
            &state,
            &test_user(),
            "mb1",
            "acc1",
            "me@x.id",
            &test_user().creds,
            body(),
            Some("offline-key-2"),
        )
        .await
        .unwrap();
        assert_eq!(q3.id, q1.id);
        assert!(q3.deduped);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_sends")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 0, "replay must not queue a second copy");
    }

    #[tokio::test]
    async fn unsealable_credential_defers_instead_of_failing() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        // Simulate a rotated server secret: the credential was
        // sealed under a secret this process no longer knows.
        let sealed = auth::seal_server("rotated-secret", "secret");
        sqlx::query("UPDATE pending_sends SET credential_sealed=? WHERE id=?")
            .bind(&sealed)
            .bind(&q.id)
            .execute(&state.pool)
            .await
            .unwrap();
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 0, "nothing was sent");
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("pending"),
            "an unopenable credential defers, it does not fail the row"
        );
        let next_try: Option<String> =
            sqlx::query_scalar("SELECT next_try_at FROM pending_sends WHERE id=?")
                .bind(&q.id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert!(next_try.is_some(), "deferred row waits out its backoff");
    }

    async fn reserved_slots(pool: &sqlx::SqlitePool) -> i64 {
        let subject = auth::hash_token("send:u1");
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE subject_hash=? AND action='send'",
        )
        .bind(&subject)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn transient_relay_failure_refunds_the_slot() {
        let fake = fake_relay("500 Internal Server Error", r#"{"message":"boom"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 1);
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("pending"),
            "a transient failure defers the row"
        );
        assert_eq!(
            reserved_slots(&state.pool).await,
            0,
            "the transient attempt's slot goes back"
        );
    }

    #[tokio::test]
    async fn rejected_send_keeps_its_slot() {
        let fake = fake_relay("400 Bad Request", r#"{"message":"bad recipient"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("failed")
        );
        assert_eq!(
            reserved_slots(&state.pool).await,
            1,
            "a permanent refusal keeps its slot"
        );
    }

    #[tokio::test]
    async fn rate_limit_at_dispatch_keeps_row_pending() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        // Fill the user's hourly cap: 100 allowed sends in the last hour.
        let subject = iris_auth::hash_token("send:u1");
        let since = Utc::now() - Duration::minutes(30);
        for i in 0..100 {
            sqlx::query(
                "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) VALUES (?,?,?,?, 'allowed')",
            )
            .bind(format!("r{i}"))
            .bind(&subject)
            .bind("send")
            .bind(ts(since))
            .execute(&state.pool)
            .await
            .unwrap();
        }
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        assert_eq!(calls(&fake), 0);
        assert_eq!(
            row_status(&state.pool, &q.id).await.as_deref(),
            Some("pending")
        );
    }

    #[tokio::test]
    async fn undo_after_dispatch_is_not_found() {
        let fake = fake_relay("200 OK", r#"{"id":"resend-1"}"#).await;
        let state = state_with_relay(Some(relay_chain(&fake))).await;
        let q = queued(&state).await;
        set_due(&state.pool, &q.id).await;
        crate::apply::sweep_pending_sends(&state).await.unwrap();
        let err = undo(
            State(state.clone()),
            Extension(test_user()),
            Path(("mb1".to_string(), q.id.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        assert_eq!(err.1, "unknown_pending_send");
    }

    #[tokio::test]
    async fn undo_while_sending_is_conflict() {
        let state = state_with_relay(None).await;
        let q = queued(&state).await;
        sqlx::query("UPDATE pending_sends SET status='sending' WHERE id=?")
            .bind(&q.id)
            .execute(&state.pool)
            .await
            .unwrap();
        let err = undo(
            State(state.clone()),
            Extension(test_user()),
            Path(("mb1".to_string(), q.id.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "already_sent");
    }

    #[tokio::test]
    async fn queued_credential_opens_with_server_secret_only() {
        let state = state_with_relay(None).await;
        let q = queued(&state).await;
        let sealed: String =
            sqlx::query_scalar("SELECT credential_sealed FROM pending_sends WHERE id=?")
                .bind(&q.id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(
            auth::open_server("test-secret", &sealed).as_deref(),
            Some("secret")
        );
        assert_eq!(auth::open_server("other-secret", &sealed), None);
    }
}
