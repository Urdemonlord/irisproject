//! Background retention job (BSD §retention): expire temp inboxes, purge their mail through
//! JMAP (never by touching mail-server files), prune old sessions and rate-limit events.
use crate::AppState;
use chrono::{Duration, SecondsFormat, Utc};
use iris_database::cleanup as cleanup_db;
use std::sync::Arc;

const INTERVAL_SECS: u64 = 60;
/// Grace after the longest possible inbox life before catch-all mail is swept regardless of To:
/// (covers Bcc and mail to never-issued addresses).
const SWEEP_GRACE_HOURS: i64 = 1;

pub async fn run(s: Arc<AppState>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(INTERVAL_SECS));
    loop {
        tick.tick().await;
        if let Err(e) = once(&s).await {
            tracing::warn!("cleanup: {e}");
        }
    }
}

/// One pass of the retention job, for the out-of-process safety net
/// (`iris-api cleanup-once`, run by `iris-cleanup.timer`): same work as one tick
/// of [`run`], then exit. Safe to run while the API is alive: `mark` is a
/// conditional UPDATE and the JMAP destroys only count ids the server reports
/// destroyed, so overlapping passes cannot double-delete or resurrect rows.
pub async fn run_once(s: &AppState) -> anyhow::Result<()> {
    once(s).await
}

fn ts(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

async fn once(s: &AppState) -> anyhow::Result<()> {
    // Step 1 (DB only) lives in the repository now
    // (`iris_database::cleanup::mark`); the cutoffs are formatted
    // here, exactly as before.
    let now = Utc::now();
    let now_str = ts(now);
    let week_ago = (now - Duration::days(7)).to_rfc3339();
    let two_days_ago = ts(now - Duration::days(2));
    let one_day_ago = ts(now - Duration::days(1));
    let marked = cleanup_db::mark(
        &s.pool,
        &cleanup_db::RetentionCutoffs {
            now: &now_str,
            week_ago: &week_ago,
            two_days_ago: &two_days_ago,
            one_day_ago: &one_day_ago,
        },
    )
    .await?;
    let c = &s.config;
    if c.temp_inbox_mail_user.is_empty() {
        return Ok(());
    }
    let pending = cleanup_db::load_deletion_pending(&s.pool).await?;
    let (user, pass) = (&c.temp_inbox_mail_user, &c.temp_inbox_mail_password);
    let account = s.jmap.login(user, pass).await?;
    let mut purged = 0;
    for (id, address) in &pending {
        // Row only flips to `deleted` after the mail server confirmed; failures retry next tick.
        purged += s.jmap.destroy_to(user, pass, &account, address).await?;
        cleanup_db::mark_inbox_deleted(&s.pool, id, &ts(Utc::now())).await?;
    }
    let cutoff = Utc::now()
        - Duration::hours(c.temp_inbox_default_expiry_hours.max(1) as i64 + SWEEP_GRACE_HOURS);
    let swept = s
        .jmap
        .destroy_before(user, pass, &account, &ts(cutoff))
        .await?;
    if marked + pending.len() as u64 + purged as u64 + swept as u64 > 0 {
        tracing::info!(marked, inboxes = pending.len(), purged, swept, "cleanup");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The `mark` test moved with the SQL to
    // `crates/database/src/cleanup.rs`; only the `run_once` flow
    // test stays here.
    #[tokio::test]
    async fn run_once_marks_expired_inboxes_without_jmap() {
        // Empty temp_inbox_mail_user: run_once stops after mark(), no JMAP call.
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let now = Utc::now();
        sqlx::query("INSERT INTO temporary_inboxes (id,address,access_token_hash,status,created_at,expires_at) VALUES ('past','past@x','h','active',?,?)")
            .bind(ts(now))
            .bind(ts(now - Duration::minutes(1)))
            .execute(&pool)
            .await
            .unwrap();
        let state = Arc::new(AppState {
            pool: pool.clone(),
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
        });
        super::run_once(&state).await.unwrap();
        let status: String =
            sqlx::query_scalar("SELECT status FROM temporary_inboxes WHERE id='past'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "deletion_pending");
    }
}
