//! Two-factor rows (Slice A): the `user_totp` enrollment and its
//! recovery-code hashes. The secret arrives here already sealed
//! (iris-auth `seal_totp`) and recovery codes already hashed; this
//! layer never sees a plaintext secret or code.
//!
//! Replay and single-use are conditional updates, not
//! check-then-act: claiming a TOTP step and consuming a recovery
//! code each flip state in one statement and report whether this
//! caller won, so two concurrent sign-ins with the same code
//! cannot both pass.

use crate::session::SqliteTx;
use sqlx::{Error as SqlxError, FromRow, SqlitePool};

/// One `user_totp` row.
#[derive(Debug, Clone, FromRow)]
pub struct TotpRow {
    pub user_id: String,
    pub secret_sealed: String,
    pub status: String,
    pub pending_expires_at: Option<String>,
    pub last_used_step: i64,
    pub confirmed_at: Option<String>,
}

/// The enrollment row for a user, pending or active.
pub async fn load_totp(pool: &SqlitePool, user_id: &str) -> Result<Option<TotpRow>, SqlxError> {
    sqlx::query_as(
        "SELECT user_id, secret_sealed, status, pending_expires_at, last_used_step, confirmed_at \
         FROM user_totp WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
}

/// The active enrollment for a sign-in email, with the user id.
/// Only an `active` user with an `active` enrollment gates
/// sign-in: a disabled account is refused by the login flow as
/// disabled, and a pending enrollment never asks for a code.
pub async fn load_active_totp_by_email(
    pool: &SqlitePool,
    email: &str,
) -> Result<Option<TotpRow>, SqlxError> {
    sqlx::query_as(
        "SELECT t.user_id, t.secret_sealed, t.status, t.pending_expires_at, \
                t.last_used_step, t.confirmed_at \
         FROM user_totp t JOIN app_users u ON u.id = t.user_id \
         WHERE u.email = ? AND u.status = 'active' AND t.status = 'active'",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
}

/// The active enrollment for a user inside an open write
/// transaction. The login flow rechecks this under
/// `BEGIN IMMEDIATE` before inserting the session, so an
/// enrollment confirmed (or removed) while a sign-in was in
/// flight cannot be raced past.
pub async fn load_active_totp_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
) -> Result<Option<TotpRow>, SqlxError> {
    sqlx::query_as(
        "SELECT user_id, secret_sealed, status, pending_expires_at, last_used_step, confirmed_at \
         FROM user_totp WHERE user_id = ? AND status = 'active'",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
}

/// Start (or restart) a pending enrollment. Replacing a pending
/// row rotates the secret: the previously shown secret dies at
/// once. An active row is never overwritten here; the caller
/// refuses enroll while active, and the `WHERE` keeps that true
/// even if two enrolls race. Returns false when an active row
/// already exists.
pub async fn upsert_pending_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    secret_sealed: &str,
    pending_expires_at: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "INSERT INTO user_totp (user_id, secret_sealed, status, pending_expires_at, \
                                last_used_step, created_at, confirmed_at) \
         VALUES (?, ?, 'pending', ?, 0, ?, NULL) \
         ON CONFLICT(user_id) DO UPDATE SET \
             secret_sealed = excluded.secret_sealed, \
             pending_expires_at = excluded.pending_expires_at, \
             last_used_step = 0, created_at = excluded.created_at, confirmed_at = NULL \
         WHERE user_totp.status = 'pending'",
    )
    .bind(user_id)
    .bind(secret_sealed)
    .bind(pending_expires_at)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Flip a pending enrollment to active, claiming the confirm
/// code's step so that code cannot be replayed at sign-in. False
/// when the row is no longer pending (already active, reset, or
/// replaced by a newer enroll whose secret differs).
pub async fn activate_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    secret_sealed: &str,
    step: i64,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE user_totp SET status = 'active', pending_expires_at = NULL, \
                last_used_step = ?, confirmed_at = ? \
         WHERE user_id = ? AND status = 'pending' AND secret_sealed = ?",
    )
    .bind(step)
    .bind(now)
    .bind(user_id)
    .bind(secret_sealed)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Claim one TOTP step for the active enrollment that verified
/// the code, named by its sealed secret. True only for the
/// caller that moves that enrollment's `last_used_step` forward
/// to `step`; a replay of the same or an older step claims
/// nothing, and a claim verified against an enrollment that has
/// since been replaced claims nothing on the replacement, whose
/// own next code must still work.
pub async fn claim_step(
    pool: &SqlitePool,
    user_id: &str,
    secret_sealed: &str,
    step: i64,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE user_totp SET last_used_step = ? \
         WHERE user_id = ? AND status = 'active' AND secret_sealed = ? \
           AND last_used_step < ?",
    )
    .bind(step)
    .bind(user_id)
    .bind(secret_sealed)
    .bind(step)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Insert the recovery-code hashes issued at confirm, replacing
/// any previous set in the same transaction.
pub async fn replace_recovery_codes_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    code_hashes: &[String],
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    for hash in code_hashes {
        sqlx::query(
            "INSERT INTO totp_recovery_codes (id, user_id, code_hash, used_at, created_at) \
             VALUES (?, ?, ?, NULL, ?)",
        )
        // The hash is the id: unique per code, never shown, and
        // this crate carries no uuid dependency for a row whose
        // only lookup key is the hash itself.
        .bind(hash)
        .bind(user_id)
        .bind(hash)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Consume one recovery code by hash. True only for the caller
/// that flips `used_at`; a second use of the same code, or a code
/// of another user, consumes nothing.
pub async fn consume_recovery_code(
    pool: &SqlitePool,
    user_id: &str,
    code_hash: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE totp_recovery_codes SET used_at = ? \
         WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
    .bind(now)
    .bind(user_id)
    .bind(code_hash)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Whether an unused recovery code with this hash exists, without
/// spending it. Owner reset checks first and consumes inside the
/// reset transaction, so a reset that fails (missing target,
/// target already reset) does not burn the owner's code.
pub async fn recovery_code_exists(
    pool: &SqlitePool,
    user_id: &str,
    code_hash: &str,
) -> Result<bool, SqlxError> {
    let found: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM totp_recovery_codes \
         WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(code_hash)
    .fetch_one(pool)
    .await?;
    Ok(found > 0)
}

/// Consume one recovery code inside an open write transaction, so
/// the spend commits only with the work it authorized. Same
/// conditional flip as `consume_recovery_code`.
pub async fn consume_recovery_code_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    code_hash: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE totp_recovery_codes SET used_at = ? \
         WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
    .bind(now)
    .bind(user_id)
    .bind(code_hash)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Unused recovery codes left for a user.
pub async fn recovery_codes_remaining(pool: &SqlitePool, user_id: &str) -> Result<i64, SqlxError> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id = ? AND used_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
}

/// Remove the enrollment and every recovery code (disable and
/// owner reset). Returns true when an enrollment row existed.
pub async fn delete_totp_tx(tx: &mut SqliteTx<'_>, user_id: &str) -> Result<bool, SqlxError> {
    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    let done = sqlx::query("DELETE FROM user_totp WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Revoke every live session of a user except one (enroll confirm
/// and disable keep the acting session; sessions created before
/// the factor existed, or while it was on, must not ride past the
/// change). Like `company::revoke_sessions_tx`, this flips
/// `revoked_at` only; the app passwords behind other sessions
/// expire on their own.
pub async fn revoke_other_sessions_tx(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    keep_session_id: &str,
    now: &str,
) -> Result<u64, SqlxError> {
    let done = sqlx::query(
        "UPDATE auth_sessions SET revoked_at = ? \
         WHERE user_id = ? AND id != ? AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(now)
    .bind(user_id)
    .bind(keep_session_id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected())
}

/// Which of these users have an active enrollment (People list,
/// one query for the page, no N+1).
pub async fn list_totp_enabled_for_users(
    pool: &SqlitePool,
    user_ids: &[String],
) -> Result<Vec<String>, SqlxError> {
    if user_ids.is_empty() {
        return Ok(vec![]);
    }
    let marks = vec!["?"; user_ids.len()].join(",");
    let sql =
        format!("SELECT user_id FROM user_totp WHERE status = 'active' AND user_id IN ({marks})");
    let mut query = sqlx::query_scalar(&sql);
    for id in user_ids {
        query = query.bind(id);
    }
    query.fetch_all(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    async fn seed_user(pool: &SqlitePool, id: &str, email: &str, status: &str) {
        sqlx::query(
            "INSERT INTO app_users (id, email, display_name, role, status, created_at, updated_at) \
             VALUES (?, ?, ?, 'member', ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .bind(id)
        .bind(email)
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pending_activate_claim_and_replay() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "u-1", "alice@x.id", "active").await;
        let now = "2026-01-01T00:00:00Z";
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(
            upsert_pending_tx(&mut tx, "u-1", "sealed-1", "2026-01-01T00:10:00Z", now)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
        // Pending never gates sign-in.
        assert!(load_active_totp_by_email(&pool, "alice@x.id")
            .await
            .unwrap()
            .is_none());
        // Re-enroll rotates the pending secret.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(
            upsert_pending_tx(&mut tx, "u-1", "sealed-2", "2026-01-01T00:10:00Z", now)
                .await
                .unwrap()
        );
        // Activating against the rotated-away secret fails.
        assert!(!activate_tx(&mut tx, "u-1", "sealed-1", 100, now)
            .await
            .unwrap());
        assert!(activate_tx(&mut tx, "u-1", "sealed-2", 100, now)
            .await
            .unwrap());
        tx.commit().await.unwrap();
        let row = load_active_totp_by_email(&pool, "alice@x.id")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.last_used_step, 100);
        // Enroll cannot overwrite an active row.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(
            !upsert_pending_tx(&mut tx, "u-1", "sealed-3", "2026-01-01T00:10:00Z", now)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
        // Step claim: forward once, replay never, older never.
        assert!(!claim_step(&pool, "u-1", "sealed-2", 100).await.unwrap());
        assert!(claim_step(&pool, "u-1", "sealed-2", 101).await.unwrap());
        assert!(!claim_step(&pool, "u-1", "sealed-2", 101).await.unwrap());
        assert!(!claim_step(&pool, "u-1", "sealed-2", 99).await.unwrap());
        // A claim verified against a replaced enrollment must not
        // advance the replacement's replay counter: swap the
        // sealed secret as a re-enroll after reset would, then a
        // stale claim for a later step claims nothing and the
        // replacement's own claim for that step still works.
        sqlx::query(
            "UPDATE user_totp SET secret_sealed = 'sealed-9', last_used_step = 100 \
             WHERE user_id = 'u-1'",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(!claim_step(&pool, "u-1", "sealed-2", 102).await.unwrap());
        assert!(claim_step(&pool, "u-1", "sealed-9", 102).await.unwrap());
        // A disabled user's active enrollment does not gate.
        sqlx::query("UPDATE app_users SET status = 'disabled' WHERE id = 'u-1'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(load_active_totp_by_email(&pool, "alice@x.id")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn recovery_codes_single_use_and_delete() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "u-1", "alice@x.id", "active").await;
        seed_user(&pool, "u-2", "bob@x.id", "active").await;
        let now = "2026-01-01T00:00:00Z";
        let hashes: Vec<String> = (0..3).map(|i| format!("hash-{i}")).collect();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        replace_recovery_codes_tx(&mut tx, "u-1", &hashes, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(recovery_codes_remaining(&pool, "u-1").await.unwrap(), 3);
        // Another user's code consumes nothing.
        assert!(!consume_recovery_code(&pool, "u-2", "hash-0", now)
            .await
            .unwrap());
        assert!(consume_recovery_code(&pool, "u-1", "hash-0", now)
            .await
            .unwrap());
        assert!(!consume_recovery_code(&pool, "u-1", "hash-0", now)
            .await
            .unwrap());
        assert_eq!(recovery_codes_remaining(&pool, "u-1").await.unwrap(), 2);
        // Reissue replaces the whole set.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        replace_recovery_codes_tx(&mut tx, "u-1", &["hash-9".to_string()], now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(recovery_codes_remaining(&pool, "u-1").await.unwrap(), 1);
        assert!(!consume_recovery_code(&pool, "u-1", "hash-1", now)
            .await
            .unwrap());
        // Delete removes enrollment and codes, and reports existence.
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        upsert_pending_tx(&mut tx, "u-1", "sealed", "2026-01-01T00:10:00Z", now)
            .await
            .unwrap();
        assert!(delete_totp_tx(&mut tx, "u-1").await.unwrap());
        assert!(!delete_totp_tx(&mut tx, "u-1").await.unwrap());
        tx.commit().await.unwrap();
        assert_eq!(recovery_codes_remaining(&pool, "u-1").await.unwrap(), 0);
        assert!(load_totp(&pool, "u-1").await.unwrap().is_none());
    }
}
