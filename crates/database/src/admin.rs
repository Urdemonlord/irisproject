//! Admin dashboard repository (Pakem Finding 001, slice 7).
//!
//! The dashboard reads tables the API already maintains
//! (`app_users`, `permanent_mailboxes`, `auth_sessions`,
//! `integration_email_requests`, `integration_keys`,
//! `rate_limit_events`, `temporary_inboxes`) and the two admin
//! writes that flip user state. There is no `Admin` aggregate
//! struct: each write is one conditional statement, atomic by
//! itself, and no invariant spans the dashboard's tables (§15
//! decision D4). The handler keeps the JSON assembly (grouping
//! rows by user, building the response) and the in-memory reads
//! (registry snapshot, config, relay state); only the SQL moved
//! here. Audit for the writes stays best-effort after commit, in
//! the orchestrator, exactly as before.

use crate::session::SqliteTx;
use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;
use std::collections::HashMap;

/// One row of the dashboard users list.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UserRow {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub created_at: String,
}

/// One mailbox row for the per-user mailbox list.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct MailboxRow {
    pub user_id: String,
    pub email_address: String,
    pub quota_bytes: i64,
    pub status: String,
}

/// One user's live-session aggregate: how many, last seen when.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SessionRow {
    pub user_id: String,
    pub count: i64,
    pub last_seen: Option<String>,
}

/// One row of the per-app delivery breakdown.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PerAppRow {
    pub app_id: String,
    pub status: String,
    pub count: i64,
}

/// One row of the recent transactional-requests list: id, app,
/// template, status, provider, provider message id, rejection
/// reason, created time. Recipients are stored only as hashes, so
/// no recipient field exists.
pub type RecentRequestRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

/// One row of the integration-keys list: id, app, status, daily
/// limit, last used, expiry.
pub type IntegrationKeyRow = (String, String, String, i64, Option<String>, Option<String>);

/// One row of the temp-inbox status breakdown.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TempStatusRow {
    pub status: String,
    pub count: i64,
    pub messages: i64,
    pub bytes: i64,
}

/// One active temp inbox the admin can delete early.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TempActiveRow {
    pub id: String,
    pub address: String,
    pub created_at: String,
    pub expires_at: String,
    pub message_count: i64,
}

/// Total, active, and disabled user counts.
pub async fn count_users(pool: &SqlitePool) -> Result<(i64, i64, i64), SqlxError> {
    sqlx::query_as(
        "SELECT COUNT(*), COUNT(CASE WHEN status='active' THEN 1 END), COUNT(CASE WHEN status='disabled' THEN 1 END) FROM app_users",
    )
    .fetch_one(pool)
    .await
}

/// One page of people, newest first, optionally filtered by a
/// case-insensitive substring of email or display name. Returns the
/// filtered total with the page.
///
/// One query, filtered in Rust: SQLite `lower()` folds ASCII only,
/// so a stored `Élodie` would never match `élodie` in SQL, and
/// separate count/page queries could disagree when a first sign-in
/// lands between them. The directory is company-sized and this
/// endpoint is admin-only, so scanning it per search is the honest
/// trade for Unicode folding and a single snapshot.
pub async fn search_users(
    pool: &SqlitePool,
    q: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(i64, Vec<UserRow>), SqlxError> {
    let rows: Vec<UserRow> = sqlx::query_as(
        "SELECT id,email,display_name,role,status,created_at FROM app_users \
         ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(pool)
    .await?;
    let needle = q.map(|q| q.to_lowercase());
    let matched: Vec<UserRow> = rows
        .into_iter()
        .filter(|u| match &needle {
            None => true,
            Some(n) => {
                u.email.to_lowercase().contains(n.as_str())
                    || u.display_name.to_lowercase().contains(n.as_str())
            }
        })
        .collect();
    let total = matched.len() as i64;
    let page = matched
        .into_iter()
        .skip(offset.max(0) as usize)
        .take(limit.max(0) as usize)
        .collect();
    Ok((total, page))
}

/// Mailboxes for exactly one People page (one query, no N+1).
/// Ordered oldest first with the id tiebreak, so the first row per
/// user is the primary mailbox the quota endpoint writes to.
pub async fn list_mailboxes_for_users(
    pool: &SqlitePool,
    user_ids: &[String],
) -> Result<Vec<MailboxRow>, SqlxError> {
    if user_ids.is_empty() {
        return Ok(vec![]);
    }
    let marks = vec!["?"; user_ids.len()].join(",");
    let sql = format!(
        "SELECT user_id,email_address,quota_bytes,status FROM permanent_mailboxes \
         WHERE user_id IN ({marks}) ORDER BY created_at, id"
    );
    let mut query = sqlx::query_as(&sql);
    for id in user_ids {
        query = query.bind(id);
    }
    query.fetch_all(pool).await
}

/// Live sessions for exactly one People page (one query, no N+1).
pub async fn list_active_sessions_for_users(
    pool: &SqlitePool,
    now: &str,
    user_ids: &[String],
) -> Result<Vec<SessionRow>, SqlxError> {
    if user_ids.is_empty() {
        return Ok(vec![]);
    }
    let marks = vec!["?"; user_ids.len()].join(",");
    let sql = format!(
        "SELECT user_id, COUNT(*) AS count, MAX(last_seen_at) AS last_seen FROM auth_sessions \
         WHERE revoked_at IS NULL AND expires_at>? AND user_id IN ({marks}) GROUP BY user_id"
    );
    let mut query = sqlx::query_as(&sql).bind(now);
    for id in user_ids {
        query = query.bind(id);
    }
    query.fetch_all(pool).await
}

/// Transactional delivery status counts since `since`, by status.
pub async fn delivery_counts(
    pool: &SqlitePool,
    since: &str,
) -> Result<HashMap<String, i64>, SqlxError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, COUNT(*) FROM integration_email_requests WHERE created_at>=? GROUP BY status",
    )
    .bind(since)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Transactional delivery counts per app and status since `since`.
pub async fn per_app_delivery(pool: &SqlitePool, since: &str) -> Result<Vec<PerAppRow>, SqlxError> {
    sqlx::query_as(
        "SELECT k.app_id, r.status, COUNT(*) AS count FROM integration_email_requests r JOIN integration_keys k ON k.key_id=r.key_id WHERE r.created_at>=? GROUP BY k.app_id, r.status ORDER BY k.app_id, r.status",
    )
    .bind(since)
    .fetch_all(pool)
    .await
}

/// The 20 most recent transactional requests.
pub async fn recent_requests(pool: &SqlitePool) -> Result<Vec<RecentRequestRow>, SqlxError> {
    sqlx::query_as(
        "SELECT r.id, k.app_id, r.template_id, r.status, r.provider, r.provider_message_id, r.error_message, r.created_at FROM integration_email_requests r JOIN integration_keys k ON k.key_id=r.key_id ORDER BY r.created_at DESC LIMIT 20",
    )
    .fetch_all(pool)
    .await
}

/// The integration keys, newest first, capped at 100. The token
/// itself is never stored or shown, only its hash.
pub async fn list_integration_keys(pool: &SqlitePool) -> Result<Vec<IntegrationKeyRow>, SqlxError> {
    sqlx::query_as(
        "SELECT key_id, app_id, status, daily_send_limit, last_used_at, expires_at FROM integration_keys ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await
}

/// Global user sends in the last 24h. `rate_limit_events` records
/// sends under a hashed subject, so per-user attribution is
/// impossible by design; only the global total exists.
pub async fn user_sends_since(pool: &SqlitePool, since: &str) -> Result<i64, SqlxError> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM rate_limit_events WHERE action='send' AND outcome='allowed' AND occurred_at>=?",
    )
    .bind(since)
    .fetch_one(pool)
    .await
}

/// Temp inboxes by status, with message and byte totals.
pub async fn temp_by_status(pool: &SqlitePool) -> Result<Vec<TempStatusRow>, SqlxError> {
    sqlx::query_as(
        "SELECT status, COUNT(*) AS count, COALESCE(SUM(message_count),0) AS messages, COALESCE(SUM(bytes_used),0) AS bytes FROM temporary_inboxes GROUP BY status",
    )
    .fetch_all(pool)
    .await
}

/// Temp inboxes created since `since`.
pub async fn temp_created_since(pool: &SqlitePool, since: &str) -> Result<i64, SqlxError> {
    sqlx::query_scalar("SELECT COUNT(*) FROM temporary_inboxes WHERE created_at>=?")
        .bind(since)
        .fetch_one(pool)
        .await
}

/// Active temp inboxes, newest first, capped at 100.
pub async fn list_active_temp_inboxes(pool: &SqlitePool) -> Result<Vec<TempActiveRow>, SqlxError> {
    sqlx::query_as(
        "SELECT id, address, created_at, expires_at, message_count FROM temporary_inboxes WHERE status='active' ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await
}

/// A user's email, status, and company role, or `None` when the
/// id is unknown.
pub async fn load_user_status(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<(String, String, String)>, SqlxError> {
    sqlx::query_as("SELECT email, status, role FROM app_users WHERE id=?")
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Flip a user's status, but only from the expected old status.
/// Returns `false` when the row is gone or already in another
/// status, so a second click (or a second admin) hears 409
/// instead of silently succeeding. Disabling the last active
/// owner is refused in the same statement: the guard is part of
/// the UPDATE, so two admins racing to disable the last two
/// owners cannot both win and leave the company ownerless.
pub async fn set_user_status_cond_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    from: &str,
    to: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let updated = sqlx::query(
        "UPDATE app_users SET status=?, updated_at=? WHERE id=? AND status=? \
         AND NOT (role='owner' AND status='active' AND ?='disabled' \
                  AND (SELECT COUNT(*) FROM app_users \
                       WHERE role='owner' AND status='active') <= 1)",
    )
    .bind(to)
    .bind(now)
    .bind(id)
    .bind(from)
    .bind(to)
    .execute(&mut **tx)
    .await?;
    Ok(updated.rows_affected() > 0)
}

/// Transaction version of `load_user_status`.
pub async fn load_user_status_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
) -> Result<Option<(String, String, String)>, SqlxError> {
    sqlx::query_as("SELECT email, status, role FROM app_users WHERE id=?")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
}

/// Change a user's company role, but only from the expected old
/// role. Demoting the last active owner is refused in the same
/// statement (see `set_user_status_cond_tx` for why the guard lives
/// in the UPDATE). Returns `false` when the row is gone, already
/// in another role, or protected as the last active owner; the
/// orchestrator reloads to tell those apart. Runs in the caller's
/// transaction, so the audit row commits or rolls back with the
/// role change.
pub async fn set_user_role_cond_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    from: &str,
    to: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let updated = sqlx::query(
        "UPDATE app_users SET role=?, updated_at=? WHERE id=? AND role=? \
         AND NOT (role='owner' AND status='active' AND ?<>'owner' \
                  AND (SELECT COUNT(*) FROM app_users \
                       WHERE role='owner' AND status='active') <= 1)",
    )
    .bind(to)
    .bind(now)
    .bind(id)
    .bind(from)
    .bind(to)
    .execute(&mut **tx)
    .await?;
    Ok(updated.rows_affected() > 0)
}

/// True when the user id exists.
pub async fn user_exists(pool: &SqlitePool, id: &str) -> Result<bool, SqlxError> {
    let found: Option<String> = sqlx::query_scalar("SELECT id FROM app_users WHERE id=?")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}

/// Revoke all of a user's live sessions inside the caller's
/// write transaction, signing them out everywhere. Returns how
/// many sessions were revoked. The transaction is the point:
/// the orchestrator rechecks the target's role under the same
/// write lock, so a promotion landing after the handler's gate
/// cannot be signed out off a stale snapshot. This only flips
/// `revoked_at`: it cannot destroy the Stalwart app passwords
/// behind the sessions (opening a sealed mail credential needs
/// that user's session token, which the admin does not have).
/// The passwords expire on their own and the sessions stop
/// validating at once.
pub async fn revoke_user_sessions_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    now: &str,
) -> Result<u64, SqlxError> {
    let revoked = sqlx::query(
        "UPDATE auth_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND expires_at>?",
    )
    .bind(now)
    .bind(id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(revoked.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    async fn seed_user(pool: &SqlitePool, id: &str, status: &str) {
        sqlx::query(
            "INSERT INTO app_users (id, email, display_name, status, created_at, updated_at) \
             VALUES (?, ?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .bind(id)
        .bind(format!("{id}@example.test"))
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn user_counts_and_list() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice", "active").await;
        seed_user(&pool, "bob", "disabled").await;
        seed_user(&pool, "carol", "active").await;
        assert_eq!(count_users(&pool).await.unwrap(), (3, 2, 1));
        assert_eq!(search_users(&pool, None, 100, 0).await.unwrap().1.len(), 3);
        assert_eq!(
            load_user_status(&pool, "bob").await.unwrap(),
            Some((
                "bob@example.test".to_string(),
                "disabled".to_string(),
                "member".to_string()
            ))
        );
        assert!(load_user_status(&pool, "nobody").await.unwrap().is_none());
        assert!(user_exists(&pool, "alice").await.unwrap());
        assert!(!user_exists(&pool, "nobody").await.unwrap());
    }

    #[tokio::test]
    async fn people_search_folds_unicode_case() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        sqlx::query(
            "INSERT INTO app_users (id,email,display_name,status,created_at,updated_at) \
             VALUES ('elodie','elodie@example.test','Élodie','active', \
                     '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        seed_user(&pool, "alice", "active").await;
        for q in ["ÉLODIE", "élodie", "Élo"] {
            let (total, rows) = search_users(&pool, Some(q), 25, 0).await.unwrap();
            assert_eq!(total, 1, "query {q}");
            assert_eq!(rows[0].id, "elodie", "query {q}");
        }
        // LIKE wildcards in the term stay literal.
        let (total, _) = search_users(&pool, Some("%"), 25, 0).await.unwrap();
        assert_eq!(total, 0);
    }

    async fn set_status(pool: &SqlitePool, id: &str, from: &str, to: &str, now: &str) -> bool {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let done = set_user_status_cond_tx(&mut tx, id, from, to, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        done
    }

    #[tokio::test]
    async fn set_status_is_conditional() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice", "active").await;
        // Happy path: active -> disabled.
        assert!(set_status(&pool, "alice", "active", "disabled", "2026-01-02T00:00:00Z").await);
        // Second flip from the old status: refused, no silent success.
        assert!(!set_status(&pool, "alice", "active", "disabled", "2026-01-02T00:00:00Z").await);
        // Back to active, from the status it is actually in.
        assert!(set_status(&pool, "alice", "disabled", "active", "2026-01-03T00:00:00Z").await);
        // Unknown user: false, not an error.
        assert!(
            !set_status(
                &pool,
                "nobody",
                "active",
                "disabled",
                "2026-01-02T00:00:00Z"
            )
            .await
        );
        assert_eq!(
            load_user_status(&pool, "alice").await.unwrap(),
            Some((
                "alice@example.test".to_string(),
                "active".to_string(),
                "member".to_string()
            ))
        );
    }

    #[tokio::test]
    async fn revoke_only_live_sessions() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice", "active").await;
        for (id, exp, revoked) in [
            ("s-live", "2026-02-01T00:00:00+00:00", None),
            ("s-expired", "2025-12-01T00:00:00+00:00", None),
            (
                "s-revoked",
                "2026-02-01T00:00:00+00:00",
                Some("2026-01-01T00:00:00Z"),
            ),
        ] {
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, token_hash, expires_at, created_at, revoked_at) \
                 VALUES (?, 'alice', ?, ?, '2026-01-01T00:00:00Z', ?)",
            )
            .bind(id)
            .bind(format!("hash-{id}"))
            .bind(exp)
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        }
        // Exactly the one live session.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert_eq!(
            revoke_user_sessions_tx(&mut tx, "alice", "2026-01-01T12:00:00Z")
                .await
                .unwrap(),
            1
        );
        tx.commit().await.unwrap();
        // Second revoke: nothing left, still a success with zero.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert_eq!(
            revoke_user_sessions_tx(&mut tx, "alice", "2026-01-01T12:00:00Z")
                .await
                .unwrap(),
            0
        );
        tx.commit().await.unwrap();
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_sessions WHERE user_id='alice' AND revoked_at IS NULL AND expires_at>?",
        )
        .bind("2026-01-01T12:00:00Z")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live, 0);
    }

    #[tokio::test]
    async fn dashboard_reads_are_scoped() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice", "active").await;
        sqlx::query(
            "INSERT INTO permanent_mailboxes (id, user_id, email_address, mail_server_account_id, status, created_at, updated_at) \
             VALUES ('mb1', 'alice', 'alice@example.test', 'acct', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO temporary_inboxes (id, address, access_token_hash, status, created_at, expires_at, message_count, bytes_used) \
             VALUES ('t1', 'aaa@example.test', 'h', 'active', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 3, 100)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let alice = vec!["alice".to_string()];
        assert_eq!(
            list_mailboxes_for_users(&pool, &alice).await.unwrap().len(),
            1
        );
        assert_eq!(
            list_mailboxes_for_users(&pool, &alice).await.unwrap()[0].quota_bytes,
            1073741824
        );
        assert_eq!(temp_by_status(&pool).await.unwrap().len(), 1);
        assert_eq!(
            temp_created_since(&pool, "2025-12-31T00:00:00Z")
                .await
                .unwrap(),
            1
        );
        assert_eq!(list_active_temp_inboxes(&pool).await.unwrap().len(), 1);
        assert_eq!(
            user_sends_since(&pool, "2025-12-31T00:00:00Z")
                .await
                .unwrap(),
            0
        );
        assert!(delivery_counts(&pool, "2025-12-31T00:00:00Z")
            .await
            .unwrap()
            .is_empty());
        assert!(per_app_delivery(&pool, "2025-12-31T00:00:00Z")
            .await
            .unwrap()
            .is_empty());
        assert!(recent_requests(&pool).await.unwrap().is_empty());
        assert!(list_integration_keys(&pool).await.unwrap().is_empty());
        assert!(
            list_active_sessions_for_users(&pool, "2026-01-01T00:00:00Z", &alice)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
