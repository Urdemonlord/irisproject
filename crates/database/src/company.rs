//! Company user provisioning repository (Slice 2): the SQLite mirror
//! of a Stalwart account plus its invite/reset tokens.
//!
//! Stalwart is truth for the account, credential, and quota; these
//! rows are the mirror the API authorizes against. Token rows hold
//! hashes only. Every multi-row write runs in the caller's
//! `BEGIN IMMEDIATE` transaction so mirror, token, status flip, and
//! audit commit or roll back together.

use crate::session::SqliteTx;
use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// A person plus their primary mailbox mirror, for company actions.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct CompanyPerson {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub mailbox_id: Option<String>,
    pub mail_server_account_id: Option<String>,
    pub quota_bytes: Option<i64>,
}

/// One person by id, with their oldest mailbox mirror (the primary
/// one created with the account). `None` when the id is unknown.
pub async fn load_person(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Option<CompanyPerson>, SqlxError> {
    sqlx::query_as(
        "SELECT u.id, u.email, u.display_name, u.role, u.status, \
                m.id AS mailbox_id, m.mail_server_account_id, m.quota_bytes \
         FROM app_users u \
         LEFT JOIN permanent_mailboxes m ON m.id = ( \
             SELECT id FROM permanent_mailboxes WHERE user_id = u.id \
             ORDER BY created_at, id LIMIT 1) \
         WHERE u.id = ?",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
}

/// True when the email already has a mirror user or mailbox. The
/// create path checks this before touching Stalwart so the common
/// duplicate answers 409 without a server round trip; the UNIQUE
/// constraints stay the backstop for races.
pub async fn email_taken(pool: &SqlitePool, email: &str) -> Result<bool, SqlxError> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT id FROM app_users WHERE email = ? \
         UNION SELECT id FROM permanent_mailboxes WHERE email_address = ? LIMIT 1",
    )
    .bind(email)
    .bind(email)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Insert the pending mirror user and mailbox. Runs in the caller's
/// transaction; a UNIQUE violation surfaces as a database error so
/// the orchestrator can compensate the Stalwart account.
#[allow(clippy::too_many_arguments)]
pub async fn insert_pending_user_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    email: &str,
    display_name: &str,
    role: &str,
    mailbox_id: &str,
    mail_server_account_id: &str,
    quota_bytes: i64,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT INTO app_users (id, email, display_name, role, status, created_at, updated_at) \
         VALUES (?, ?, ?, ?, 'pending', ?, ?)",
    )
    .bind(user_id)
    .bind(email)
    .bind(display_name)
    .bind(role)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO permanent_mailboxes \
         (id, user_id, email_address, mail_server_account_id, status, quota_bytes, created_at, updated_at) \
         VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
    )
    .bind(mailbox_id)
    .bind(user_id)
    .bind(email)
    .bind(mail_server_account_id)
    .bind(quota_bytes)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Issue a token: supersede the live token for this user and purpose
/// (mark it used) and insert the new hash, in the caller's
/// transaction. The partial unique index makes a second live token
/// impossible even if two issuers race outside a write lock.
#[allow(clippy::too_many_arguments)]
pub async fn issue_token_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    user_id: &str,
    token_hash: &str,
    purpose: &str,
    expires_at: &str,
    created_by: &str,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "UPDATE account_invites SET used_at = ? \
         WHERE user_id = ? AND purpose = ? AND used_at IS NULL",
    )
    .bind(now)
    .bind(user_id)
    .bind(purpose)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO account_invites \
         (id, user_id, token_hash, purpose, expires_at, used_at, created_by, created_at) \
         VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash)
    .bind(purpose)
    .bind(expires_at)
    .bind(created_by)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// A token row joined with its user and primary mailbox, loaded by
/// hash for the accept endpoints.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct InviteRow {
    pub id: String,
    pub user_id: String,
    pub purpose: String,
    pub expires_at: String,
    pub used_at: Option<String>,
    pub created_by: Option<String>,
    pub password_written_at: Option<String>,
    pub completed_at: Option<String>,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub mailbox_id: Option<String>,
    pub mail_server_account_id: Option<String>,
}

/// Load a token by hash. Lookup is by the hash itself (unique
/// index), so no raw token ever touches the database.
pub async fn load_invite_by_hash(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<Option<InviteRow>, SqlxError> {
    sqlx::query_as(
        "SELECT i.id, i.user_id, i.purpose, i.expires_at, i.used_at, i.created_by, i.password_written_at, i.completed_at, \
                u.email, u.display_name, u.role, u.status, \
                m.id AS mailbox_id, m.mail_server_account_id \
         FROM account_invites i \
         JOIN app_users u ON u.id = i.user_id \
         LEFT JOIN permanent_mailboxes m ON m.id = ( \
             SELECT id FROM permanent_mailboxes WHERE user_id = u.id \
             ORDER BY created_at, id LIMIT 1) \
         WHERE i.token_hash = ?",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
}

/// Consume a token exactly once: the conditional update only lands
/// while the token is unused and unexpired, so two concurrent
/// accepts cannot both win. Returns false when the token was
/// already used, superseded, or expired.
pub async fn consume_token_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE account_invites SET used_at = ? \
         WHERE id = ? AND used_at IS NULL AND expires_at > ?",
    )
    .bind(now)
    .bind(id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Kill every live token of a user, in the caller's transaction.
/// A role change calls this so a link issued under the old role
/// cannot be accepted under the new one.
pub async fn invalidate_live_tokens_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    now: &str,
) -> Result<u64, SqlxError> {
    let done = sqlx::query(
        "UPDATE account_invites SET used_at = ? \
         WHERE user_id = ? AND used_at IS NULL",
    )
    .bind(now)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected())
}

/// Record that the Stalwart password write succeeded for a claimed
/// token. From here a retry finishes the IRIS side only and never
/// writes another password.
pub async fn mark_password_written(
    pool: &SqlitePool,
    id: &str,
    claim_at: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE account_invites SET password_written_at = ? \
         WHERE id = ? AND used_at = ? AND password_written_at IS NULL",
    )
    .bind(now)
    .bind(id)
    .bind(claim_at)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Activate a pending user and their mailbox after invite accept.
/// Conditional on `pending`, so a user disabled between issue and
/// accept is not silently reactivated. Returns false when the user
/// was not pending.
pub async fn activate_pending_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE app_users SET status = 'active', updated_at = ? \
         WHERE id = ? AND status = 'pending'",
    )
    .bind(now)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    if done.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE permanent_mailboxes SET status = 'active', updated_at = ? \
         WHERE user_id = ? AND status = 'pending'",
    )
    .bind(now)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// Revoke every live session of a user inside the caller's
/// transaction (password reset accept, disable).
pub async fn revoke_sessions_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    now: &str,
) -> Result<u64, SqlxError> {
    let done = sqlx::query(
        "UPDATE auth_sessions SET revoked_at = ? \
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(now)
    .bind(user_id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected())
}

/// Update the mirrored quota of one mailbox, in the caller's
/// transaction so the mirror and its audit row commit together.
pub async fn set_mailbox_quota_tx(
    tx: &mut SqliteTx<'_>,
    mailbox_id: &str,
    quota_bytes: i64,
    now: &str,
) -> Result<bool, SqlxError> {
    let done =
        sqlx::query("UPDATE permanent_mailboxes SET quota_bytes = ?, updated_at = ? WHERE id = ?")
            .bind(quota_bytes)
            .bind(now)
            .bind(mailbox_id)
            .execute(&mut **tx)
            .await?;
    Ok(done.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    async fn seed_pending(pool: &SqlitePool) {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        insert_pending_user_tx(
            &mut tx,
            "u-1",
            "alice@x.id",
            "Alice",
            "member",
            "m-1",
            "acct-1",
            1024,
            "2026-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn issue(pool: &SqlitePool, id: &str, hash: &str, purpose: &str, expires: &str) {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        issue_token_tx(
            &mut tx,
            id,
            "u-1",
            hash,
            purpose,
            expires,
            "u-1",
            "2026-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn pending_mirror_and_person_load() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_pending(&pool).await;
        let person = load_person(&pool, "u-1").await.unwrap().unwrap();
        assert_eq!(person.status, "pending");
        assert_eq!(person.mail_server_account_id.as_deref(), Some("acct-1"));
        assert_eq!(person.quota_bytes, Some(1024));
        assert!(load_person(&pool, "nobody").await.unwrap().is_none());
        assert!(email_taken(&pool, "alice@x.id").await.unwrap());
        assert!(!email_taken(&pool, "bob@x.id").await.unwrap());
    }

    #[tokio::test]
    async fn new_token_supersedes_old_and_consume_is_single_use() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_pending(&pool).await;
        issue(&pool, "t-1", "hash-1", "invite", "2026-01-04T00:00:00Z").await;
        issue(&pool, "t-2", "hash-2", "invite", "2026-01-04T00:00:00Z").await;
        // A reset token coexists with the invite token.
        issue(
            &pool,
            "t-3",
            "hash-3",
            "password_reset",
            "2026-01-01T01:00:00Z",
        )
        .await;

        let old = load_invite_by_hash(&pool, "hash-1").await.unwrap().unwrap();
        assert!(old.used_at.is_some(), "superseded token must be dead");

        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(consume_token_tx(&mut tx, "t-2", "2026-01-02T00:00:00Z")
            .await
            .unwrap());
        // Second consume in the same transaction: already used.
        assert!(!consume_token_tx(&mut tx, "t-2", "2026-01-02T00:00:00Z")
            .await
            .unwrap());
        tx.commit().await.unwrap();

        // Expired token cannot be consumed.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(!consume_token_tx(&mut tx, "t-3", "2026-01-02T00:00:00Z")
            .await
            .unwrap());
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn activate_pending_is_conditional() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_pending(&pool).await;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(activate_pending_tx(&mut tx, "u-1", "2026-01-02T00:00:00Z")
            .await
            .unwrap());
        assert!(!activate_pending_tx(&mut tx, "u-1", "2026-01-02T00:00:00Z")
            .await
            .unwrap());
        tx.commit().await.unwrap();
        let person = load_person(&pool, "u-1").await.unwrap().unwrap();
        assert_eq!(person.status, "active");
    }
}
