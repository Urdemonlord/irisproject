//! TempInbox aggregate: the TempInbox bounded context's root
//! (Pakem Finding 001, slice 4).
//!
//! The aggregate is one row of `temporary_inboxes`: a random
//! receive-only address with a capability token, a hard expiry,
//! and a status state machine (`active` / `expired` /
//! `deletion_pending` / `deleted` / `blocked`, migration 001
//! CHECK). Invariants are decided by pure functions on the loaded
//! snapshot (`TempInbox::is_expired`, `check_temp_create_limits`):
//! no I/O, no sqlx, no HTTP in the decision, so the rules are
//! unit-testable without a database. The repository functions
//! below are the only way the aggregate's rows are read or written.
//! The create save (inbox row + the two "allowed" rate-limit
//! events) runs in one transaction the repository owns;
//! single-statement writes are atomic in SQLite by themselves and
//! run directly on the pool.
//!
//! What this module deliberately does NOT do:
//! - It knows nothing about JMAP. Reading the inbox's mail is a
//!   mail-server read the handlers do after the capability check;
//!   the aggregate only guards the capability.
//! - It does not own `rate_limit_events`. That table is shared
//!   (compose, admin, pending sends, temp) and the design assigns
//!   it to the Sending context (slice 5). The two helpers here
//!   (`count_temp_creates`, `log_temp_create`) are the `temp_create`
//!   slice of that table, moved verbatim from the handler so no
//!   handler issues sqlx directly; slice 5 may consolidate them
//!   when it owns the table.
//! - It does not own the retention job (`cleanup.rs`, slice 7):
//!   the job's flips to `deletion_pending` / `deleted` still write
//!   directly, as before.
//! - `extended_expiry` stays in `apps/api/src/temp.rs`: it works
//!   on `chrono::DateTime`, and this crate has no chrono
//!   dependency; the pure cap rules are already unit-tested there.
//! - `message_count`, `bytes_used`, and `deleted_at` are not
//!   decision inputs, so they stay out of the snapshot; the admin
//!   stats reads keep reading them directly (slice 7 owns
//!   `admin.rs`).

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// One row of `temporary_inboxes`: the whole TempInbox aggregate.
/// Bounded size by construction: one row, no owned rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TempInbox {
    pub id: String,
    pub address: String,
    pub access_token_hash: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub last_accessed_at: Option<String>,
    pub extensions: i64,
    pub created_ip_hash: Option<String>,
}

impl TempInbox {
    /// Pure: true when this row can no longer answer requests: it
    /// is not `active`, or its expiry has passed. Both timestamps
    /// are seconds-precision RFC3339 UTC, so lexicographic order is
    /// chronological order, exactly as the handler compared them
    /// before.
    pub fn is_expired(&self, now: &str) -> bool {
        self.status != "active" || self.expires_at.as_str() <= now
    }
}

/// Which create limit, if any, a pair of recent-creation counts
/// trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TempCreateLimit {
    RateLimited,
    QuotaExceeded,
}

/// Pure: the create limit a pair of recent-creation counts trips.
/// The IP count is checked first, exactly as the handler has
/// always answered it: an IP over its hourly budget hears
/// `rate_limited` even when the client is also over quota.
pub fn check_temp_create_limits(
    ip_count: i64,
    client_count: i64,
    ip_limit: i64,
    active_limit: i64,
) -> Result<(), TempCreateLimit> {
    if ip_count >= ip_limit {
        return Err(TempCreateLimit::RateLimited);
    }
    if client_count >= active_limit {
        return Err(TempCreateLimit::QuotaExceeded);
    }
    Ok(())
}

/// Everything a temp-inbox create saves in one transaction: the
/// inbox row plus the two "allowed" rate-limit events (one per
/// subject). The subjects are the hashed identities the handler
/// derives; the event ids are fresh UUIDs the orchestrator mints.
pub struct TempInboxCreate<'a> {
    pub inbox: &'a TempInbox,
    pub ip_subject_hash: &'a str,
    pub client_subject_hash: &'a str,
    pub ip_event_id: &'a str,
    pub client_event_id: &'a str,
}

/// One `temporary_inboxes` row as `query_as` returns it, before it
/// becomes a `TempInbox`.
type TempInboxRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    Option<String>,
);

/// Snapshot: the inbox row by id, or `None` when the id is unknown.
pub async fn load_temp_inbox(pool: &SqlitePool, id: &str) -> Result<Option<TempInbox>, SqlxError> {
    let row: Option<TempInboxRow> = sqlx::query_as(
        "SELECT id,address,access_token_hash,status,created_at,expires_at,last_accessed_at,extensions,created_ip_hash FROM temporary_inboxes WHERE id=?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(
            id,
            address,
            access_token_hash,
            status,
            created_at,
            expires_at,
            last_accessed_at,
            extensions,
            created_ip_hash,
        )| TempInbox {
            id,
            address,
            access_token_hash,
            status,
            created_at,
            expires_at,
            last_accessed_at,
            extensions,
            created_ip_hash,
        },
    ))
}

/// The create save in one transaction: the inbox row and the two
/// "allowed" rate-limit events, whose `occurred_at` is the inbox's
/// `created_at`. A failed log rolls the inbox row back with it;
/// the handler used to write them as separate autocommit
/// statements, so a failed second log left a live inbox with an
/// uncounted creation.
pub async fn insert_temp_inbox(
    pool: &SqlitePool,
    create: &TempInboxCreate<'_>,
) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO temporary_inboxes (id,address,access_token_hash,created_at,expires_at,created_ip_hash) VALUES (?,?,?,?,?,?)")
        .bind(&create.inbox.id)
        .bind(&create.inbox.address)
        .bind(&create.inbox.access_token_hash)
        .bind(&create.inbox.created_at)
        .bind(&create.inbox.expires_at)
        .bind(&create.inbox.created_ip_hash)
        .execute(&mut *tx)
        .await?;
    for (event_id, subject) in [
        (create.ip_event_id, create.ip_subject_hash),
        (create.client_event_id, create.client_subject_hash),
    ] {
        sqlx::query("INSERT INTO rate_limit_events (id,subject_hash,action,occurred_at,outcome) VALUES (?,?,'temp_create',?,'allowed')")
            .bind(event_id)
            .bind(subject)
            .bind(&create.inbox.created_at)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// How many `temp_create` creations a subject was allowed since
/// `since` (seconds-precision RFC3339 UTC). Read-only.
pub async fn count_temp_creates(
    pool: &SqlitePool,
    subject_hash: &str,
    since: &str,
) -> Result<i64, SqlxError> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM rate_limit_events WHERE subject_hash=? AND action='temp_create' AND outcome='allowed' AND occurred_at>?")
        .bind(subject_hash)
        .bind(since)
        .fetch_one(pool)
        .await
}

/// One rate-limit event for a `temp_create` attempt. `outcome` is
/// `allowed` or `blocked` (the table's CHECK); the caller passes
/// the verbatim value.
pub async fn log_temp_create(
    pool: &SqlitePool,
    event_id: &str,
    subject_hash: &str,
    occurred_at: &str,
    outcome: &str,
) -> Result<(), SqlxError> {
    sqlx::query("INSERT INTO rate_limit_events (id,subject_hash,action,occurred_at,outcome) VALUES (?,?,'temp_create',?,?)")
        .bind(event_id)
        .bind(subject_hash)
        .bind(occurred_at)
        .bind(outcome)
        .execute(pool)
        .await?;
    Ok(())
}

/// Flips an `active` row to `expired`. No-op on any other status:
/// the caller already decided the row is expired, this only
/// records it. Single statement, atomic by itself.
pub async fn mark_expired(pool: &SqlitePool, id: &str) -> Result<(), SqlxError> {
    sqlx::query("UPDATE temporary_inboxes SET status='expired' WHERE id=? AND status='active'")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Records the last authorized access. Unconditional: the caller
/// already decided the row is active and unexpired.
pub async fn touch_last_accessed(pool: &SqlitePool, id: &str, now: &str) -> Result<(), SqlxError> {
    sqlx::query("UPDATE temporary_inboxes SET last_accessed_at=? WHERE id=?")
        .bind(now)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Pushes the expiry forward and spends one extension, but only
/// while the row is still `active`. Returns the rows changed: 0
/// means the row stopped being active between the authorize check
/// and this write (expiry, delete), and the caller answers 410
/// instead of a phantom extension.
pub async fn extend_temp_inbox(
    pool: &SqlitePool,
    id: &str,
    next_expires_at: &str,
) -> Result<u64, SqlxError> {
    let r = sqlx::query(
        "UPDATE temporary_inboxes SET expires_at=?, extensions=extensions+1 WHERE id=? AND status='active'",
    )
    .bind(next_expires_at)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// Shared delete write: mark an active inbox `deletion_pending` so
/// the address stops at once and the retention job purges the mail.
/// Returns the deletion time when a row flipped from active, `None`
/// when the id is unknown or not active. Both the user-facing
/// delete (after the Bearer check) and the admin delete use this,
/// so the semantics stay identical. Moved verbatim from the
/// handler, except the caller now passes `now`: this crate has no
/// clock of its own.
pub async fn mark_deletion_pending(
    pool: &SqlitePool,
    id: &str,
    now: &str,
) -> Result<Option<String>, SqlxError> {
    let updated = sqlx::query(
        "UPDATE temporary_inboxes SET status='deletion_pending', expires_at=? WHERE id=? AND status='active'",
    )
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    if updated.rows_affected() == 0 {
        return Ok(None);
    }
    Ok(Some(now.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    fn inbox(id: &str) -> TempInbox {
        TempInbox {
            id: id.to_string(),
            address: format!("{id}@example.test"),
            access_token_hash: "hash".to_string(),
            status: "active".to_string(),
            created_at: "2026-12-01T22:00:00Z".to_string(),
            expires_at: "2026-12-01T23:00:00Z".to_string(),
            last_accessed_at: None,
            extensions: 0,
            created_ip_hash: Some("ip-subject".to_string()),
        }
    }

    #[test]
    fn create_limits_ip_first() {
        // IP over budget wins even when the client is also over.
        assert_eq!(
            check_temp_create_limits(10, 3, 10, 3),
            Err(TempCreateLimit::RateLimited)
        );
        assert_eq!(
            check_temp_create_limits(10, 0, 10, 3),
            Err(TempCreateLimit::RateLimited)
        );
        assert_eq!(
            check_temp_create_limits(0, 3, 10, 3),
            Err(TempCreateLimit::QuotaExceeded)
        );
        assert_eq!(check_temp_create_limits(9, 2, 10, 3), Ok(()));
    }

    #[test]
    fn is_expired_needs_active_and_unexpired() {
        let mut row = inbox("a");
        assert!(!row.is_expired("2026-12-01T22:30:00Z"));
        // Expiry passed while still active.
        assert!(row.is_expired("2026-12-01T23:00:00Z"));
        // Any non-active status is expired whatever the clock says.
        row.status = "deletion_pending".to_string();
        assert!(row.is_expired("2026-12-01T22:00:00Z"));
        row.status = "deleted".to_string();
        assert!(row.is_expired("2026-12-01T22:00:00Z"));
    }

    async fn pool() -> SqlitePool {
        init_pool("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn insert_and_load_roundtrip() {
        let pool = pool().await;
        let row = inbox("inbox-a");
        insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &row,
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip",
                client_event_id: "ev-client",
            },
        )
        .await
        .unwrap();
        assert_eq!(load_temp_inbox(&pool, "inbox-a").await.unwrap(), Some(row));
        assert_eq!(load_temp_inbox(&pool, "missing").await.unwrap(), None);
        // The two allowed events landed in the same transaction.
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events WHERE action='temp_create' AND outcome='allowed'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 2);
    }

    #[tokio::test]
    async fn insert_duplicate_address_is_unique_error() {
        let pool = pool().await;
        let row = inbox("inbox-a");
        insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &row,
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip",
                client_event_id: "ev-client",
            },
        )
        .await
        .unwrap();
        let mut clash = inbox("inbox-b");
        clash.address = row.address.clone();
        let err = insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &clash,
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip2",
                client_event_id: "ev-client2",
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, SqlxError::Database(d) if d.message().contains("UNIQUE")),
            "expected a UNIQUE failure, got {err}"
        );
        // The failed transaction left neither the row nor its events.
        assert_eq!(load_temp_inbox(&pool, "inbox-b").await.unwrap(), None);
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events WHERE action='temp_create'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(n, 2);
    }

    #[tokio::test]
    async fn mark_expired_flips_only_active() {
        let pool = pool().await;
        insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &inbox("inbox-a"),
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip",
                client_event_id: "ev-client",
            },
        )
        .await
        .unwrap();
        mark_expired(&pool, "inbox-a").await.unwrap();
        let row = load_temp_inbox(&pool, "inbox-a").await.unwrap().unwrap();
        assert_eq!(row.status, "expired");
        // Second flip is a no-op: the row stays expired.
        mark_expired(&pool, "inbox-a").await.unwrap();
        let row = load_temp_inbox(&pool, "inbox-a").await.unwrap().unwrap();
        assert_eq!(row.status, "expired");
    }

    #[tokio::test]
    async fn touch_records_last_access() {
        let pool = pool().await;
        insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &inbox("inbox-a"),
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip",
                client_event_id: "ev-client",
            },
        )
        .await
        .unwrap();
        touch_last_accessed(&pool, "inbox-a", "2026-12-01T22:15:00Z")
            .await
            .unwrap();
        let row = load_temp_inbox(&pool, "inbox-a").await.unwrap().unwrap();
        assert_eq!(
            row.last_accessed_at.as_deref(),
            Some("2026-12-01T22:15:00Z")
        );
    }

    #[tokio::test]
    async fn extend_conditional_update() {
        let pool = pool().await;
        insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &inbox("inbox-a"),
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip",
                client_event_id: "ev-client",
            },
        )
        .await
        .unwrap();
        let n = extend_temp_inbox(&pool, "inbox-a", "2026-12-02T00:00:00Z")
            .await
            .unwrap();
        assert_eq!(n, 1);
        let row = load_temp_inbox(&pool, "inbox-a").await.unwrap().unwrap();
        assert_eq!(row.expires_at, "2026-12-02T00:00:00Z");
        assert_eq!(row.extensions, 1);
        // Not active any more: the guarded update changes nothing.
        mark_deletion_pending(&pool, "inbox-a", "2026-12-01T22:20:00Z")
            .await
            .unwrap();
        let n = extend_temp_inbox(&pool, "inbox-a", "2026-12-02T01:00:00Z")
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn deletion_pending_once() {
        let pool = pool().await;
        insert_temp_inbox(
            &pool,
            &TempInboxCreate {
                inbox: &inbox("inbox-a"),
                ip_subject_hash: "ip-subject",
                client_subject_hash: "client-subject",
                ip_event_id: "ev-ip",
                client_event_id: "ev-client",
            },
        )
        .await
        .unwrap();
        assert_eq!(
            mark_deletion_pending(&pool, "inbox-a", "2026-12-01T22:20:00Z")
                .await
                .unwrap(),
            Some("2026-12-01T22:20:00Z".to_string())
        );
        let row = load_temp_inbox(&pool, "inbox-a").await.unwrap().unwrap();
        assert_eq!(row.status, "deletion_pending");
        assert_eq!(row.expires_at, "2026-12-01T22:20:00Z");
        // Second attempt: nothing flips, nothing returned.
        assert_eq!(
            mark_deletion_pending(&pool, "inbox-a", "2026-12-01T22:21:00Z")
                .await
                .unwrap(),
            None
        );
        // Unknown id: also None.
        assert_eq!(
            mark_deletion_pending(&pool, "missing", "2026-12-01T22:21:00Z")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn count_and_log_rate_limit_events() {
        let pool = pool().await;
        log_temp_create(&pool, "ev-1", "subj", "2026-12-01T22:00:00Z", "allowed")
            .await
            .unwrap();
        log_temp_create(&pool, "ev-2", "subj", "2026-12-01T22:10:00Z", "allowed")
            .await
            .unwrap();
        log_temp_create(&pool, "ev-3", "subj", "2026-12-01T22:20:00Z", "blocked")
            .await
            .unwrap();
        // Blocked attempts are not counted: only allowed creations
        // consume the budget.
        assert_eq!(
            count_temp_creates(&pool, "subj", "2026-12-01T21:00:00Z")
                .await
                .unwrap(),
            2
        );
        // The window start excludes the first event.
        assert_eq!(
            count_temp_creates(&pool, "subj", "2026-12-01T22:05:00Z")
                .await
                .unwrap(),
            1
        );
        // Another subject sees nothing.
        assert_eq!(
            count_temp_creates(&pool, "other", "2026-12-01T21:00:00Z")
                .await
                .unwrap(),
            0
        );
    }
}
