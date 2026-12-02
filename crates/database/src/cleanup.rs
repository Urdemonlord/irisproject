//! Background retention repository (Pakem Finding 001, slice 7).
//!
//! The retention job's database half: expire temp inboxes, prune
//! old sessions and rate-limit events, drop failed undo-send rows.
//! The JMAP half (purge the mail of expired inboxes) stays in
//! `apps/api/src/cleanup.rs`: it needs the mail client, and no
//! transaction can span the database and the mail server.
//!
//! `mark` is a cross-context prune (TempInbox rows, auth_sessions,
//! rate_limit_events and pending_sends, the last two owned by
//! Sending), so its four statements run sequenced, not wrapped in
//! one transaction: there is no invariant spanning them, and the
//! §3.1 Admin row's rule for cross-context writes is to sequence,
//! not to wrap. This crate has no clock, so the caller passes the
//! four cutoffs preformatted, exactly as the handler formatted
//! them before (seconds-precision RFC3339; the session cutoff in
//! `to_rfc3339` shape, matching how `auth::now` writes those
//! timestamps).

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// The four retention cutoffs, preformatted by the caller: now,
/// 7 days ago (sessions), 2 days ago (rate-limit events), 1 day
/// ago (failed pending sends).
pub struct RetentionCutoffs<'a> {
    pub now: &'a str,
    pub week_ago: &'a str,
    pub two_days_ago: &'a str,
    pub one_day_ago: &'a str,
}

/// Step 1 (DB only): active/expired inboxes past expiry become
/// `deletion_pending`; prune expired/revoked sessions after 7 days
/// and rate-limit events after 2 days; drop failed undo-send rows
/// after a day. Returns how many inboxes flipped to
/// `deletion_pending`.
pub async fn mark(pool: &SqlitePool, cutoffs: &RetentionCutoffs<'_>) -> Result<u64, SqlxError> {
    let n = sqlx::query("UPDATE temporary_inboxes SET status='deletion_pending' WHERE status IN ('active','expired') AND expires_at<=?")
        .bind(cutoffs.now).execute(pool).await?.rows_affected();
    // auth_sessions timestamps are chrono to_rfc3339 (+00:00); compare in the same format.
    sqlx::query("DELETE FROM auth_sessions WHERE expires_at<? OR revoked_at<?")
        .bind(cutoffs.week_ago)
        .bind(cutoffs.week_ago)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM rate_limit_events WHERE occurred_at<?")
        .bind(cutoffs.two_days_ago)
        .execute(pool)
        .await?;
    // Failed undo-send rows (permanent refusal, retry deadline) are kept
    // a day for forensics, then pruned; sent rows are deleted on dispatch
    // and undone rows on undo, so this is the only pending-sends growth.
    sqlx::query("DELETE FROM pending_sends WHERE status='failed' AND created_at<?")
        .bind(cutoffs.one_day_ago)
        .execute(pool)
        .await?;
    Ok(n)
}

/// The inboxes waiting for their mail purge: id and address,
/// oldest first by insertion order, at most 100 per pass.
pub async fn load_deletion_pending(pool: &SqlitePool) -> Result<Vec<(String, String)>, SqlxError> {
    sqlx::query_as(
        "SELECT id,address FROM temporary_inboxes WHERE status='deletion_pending' LIMIT 100",
    )
    .fetch_all(pool)
    .await
}

/// Flip one purged inbox to `deleted`. Only called after the mail
/// server confirmed the destroy, so a failure retries next tick.
pub async fn mark_inbox_deleted(pool: &SqlitePool, id: &str, now: &str) -> Result<(), SqlxError> {
    sqlx::query("UPDATE temporary_inboxes SET status='deleted', deleted_at=? WHERE id=?")
        .bind(now)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    fn cutoffs() -> RetentionCutoffs<'static> {
        RetentionCutoffs {
            now: "2026-01-01T00:00:00Z",
            week_ago: "2025-12-25T00:00:00+00:00",
            two_days_ago: "2025-12-30T00:00:00Z",
            one_day_ago: "2025-12-31T00:00:00Z",
        }
    }

    #[tokio::test]
    async fn mark_expires_only_past_inboxes() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        for (id, exp, status) in [
            ("past", "2025-12-31T23:59:00Z", "active"),
            ("flipped", "2025-12-31T22:00:00Z", "expired"),
            ("future", "2026-01-01T00:30:00Z", "active"),
            ("gone", "2025-12-31T21:00:00Z", "deleted"),
        ] {
            sqlx::query("INSERT INTO temporary_inboxes (id,address,access_token_hash,status,created_at,expires_at) VALUES (?,?,?,?,?,?)")
                .bind(id).bind(format!("{id}@x")).bind("h").bind(status).bind("2026-01-01T00:00:00Z").bind(exp).execute(&pool).await.unwrap();
        }
        assert_eq!(mark(&pool, &cutoffs()).await.unwrap(), 2);
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT id,status FROM temporary_inboxes ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            rows,
            [
                ("flipped", "deletion_pending"),
                ("future", "active"),
                ("gone", "deleted"),
                ("past", "deletion_pending")
            ]
            .map(|(a, b)| (a.to_string(), b.to_string()))
        );
    }

    #[tokio::test]
    async fn mark_prunes_old_sessions_events_and_failed_sends() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        sqlx::query(
            "INSERT INTO app_users (id, email, display_name, created_at, updated_at) \
             VALUES ('u1', 'u1@example.test', 'u1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        // One expired session (old), one live session (new).
        for (id, exp) in [
            ("s-old", "2025-12-01T00:00:00+00:00"),
            ("s-new", "2026-02-01T00:00:00+00:00"),
        ] {
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, token_hash, expires_at, created_at) \
                 VALUES (?, 'u1', ?, ?, '2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(format!("hash-{id}"))
            .bind(exp)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
             VALUES ('e-old', 's', 'read', '2025-12-01T00:00:00Z', 'allowed'), \
                    ('e-new', 's', 'read', '2026-01-01T00:00:00Z', 'allowed')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pending_sends (id, user_id, mailbox_id, account_id, email, payload, credential_sealed, send_at, retry_until, status, created_at) \
             VALUES ('p-old', 'u1', 'mb1', 'acct', 'u1@example.test', '{}', 'sealed', '2025-12-01T00:00:00Z', '2025-12-02T00:00:00Z', 'failed', '2025-12-01T00:00:00Z'), \
                    ('p-new', 'u1', 'mb1', 'acct', 'u1@example.test', '{}', 'sealed', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'failed', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        mark(&pool, &cutoffs()).await.unwrap();
        let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_sessions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sessions, 1);
        let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(events, 1);
        let sends: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_sends")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sends, 1);
    }

    #[tokio::test]
    async fn deletion_pending_round_trip() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        sqlx::query("INSERT INTO temporary_inboxes (id,address,access_token_hash,status,created_at,expires_at) VALUES ('past','past@x','h','active','2026-01-01T00:00:00Z','2025-12-31T23:59:00Z')")
            .execute(&pool)
            .await
            .unwrap();
        mark(&pool, &cutoffs()).await.unwrap();
        let pending = load_deletion_pending(&pool).await.unwrap();
        assert_eq!(pending, vec![("past".to_string(), "past@x".to_string())]);
        mark_inbox_deleted(&pool, "past", "2026-01-01T00:00:00Z")
            .await
            .unwrap();
        assert!(load_deletion_pending(&pool).await.unwrap().is_empty());
        let status: String =
            sqlx::query_scalar("SELECT status FROM temporary_inboxes WHERE id='past'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "deleted");
    }
}
