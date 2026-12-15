//! Login-session repository (Pakem Finding 001, slice 7).
//!
//! The four statements of `persist_login`, the login transaction:
//! upsert the user, read their id and status, upsert their primary
//! mailbox, insert the session. They all take the open transaction:
//! the orchestrator (`apply::persist_login`) owns the tx boundary
//! and the disabled check between the load and the mailbox upsert.
//! There is no `Session` aggregate struct: the only pure decision
//! is the status check, and defining an aggregate for it would be
//! a design decision beyond slice 7 (§15 decision D5).
//!
//! This crate has no auth, clock, or uuid: the token hash, the
//! sealed credential, and every id and timestamp arrive as
//! caller-supplied strings (see `mailbox.rs` and `sending.rs`).

use sqlx::Error as SqlxError;

/// An open SQLite transaction, passed down so several repository
/// calls share one atomic unit (see `sending.rs`).
pub type SqliteTx<'a> = sqlx::Transaction<'a, sqlx::Sqlite>;

/// Upsert the user row for this login: a first login creates the
/// row, a later login only refreshes `updated_at`. The email is
/// UNIQUE (migration 001), so the upsert can never create a
/// second row for the same address.
pub async fn upsert_user(
    tx: &mut SqliteTx<'_>,
    id: &str,
    email: &str,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query("INSERT INTO app_users (id,email,display_name,created_at,updated_at) VALUES (?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET updated_at=excluded.updated_at")
        .bind(id).bind(email).bind(email).bind(now).bind(now)
        .execute(&mut **tx).await?;
    Ok(())
}

/// The user's id, status, and company role, by email. Called
/// inside the login transaction right after the upsert, so the
/// row always exists.
pub async fn load_user_id_status(
    tx: &mut SqliteTx<'_>,
    email: &str,
) -> Result<(String, String, String), SqlxError> {
    sqlx::query_as("SELECT id,status,role FROM app_users WHERE email=?")
        .bind(email)
        .fetch_one(&mut **tx)
        .await
}

/// Owner-bootstrap state for the login transaction: whether the
/// one-time bootstrap marker exists, and whether any active
/// owner row exists. The orchestrator seals the marker the first time an
/// owner exists or is created, so `IRIS_ADMIN_EMAILS` can never
/// raise a role again afterwards.
pub async fn owner_bootstrap_state(
    tx: &mut SqliteTx<'_>,
    marker_key: &str,
) -> Result<(bool, bool), SqlxError> {
    let marker: Option<String> = sqlx::query_scalar("SELECT key FROM app_settings WHERE key=?")
        .bind(marker_key)
        .fetch_optional(&mut **tx)
        .await?;
    let owners: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM app_users WHERE role='owner' AND status='active'")
            .fetch_one(&mut **tx)
            .await?;
    Ok((marker.is_some(), owners > 0))
}

/// Pool version of `owner_bootstrap_state`, used only as a cheap
/// pre-check before taking the write lock in a live session. The
/// decision itself is always rechecked inside `BEGIN IMMEDIATE`.
pub async fn owner_bootstrap_state_pool(
    pool: &sqlx::sqlite::SqlitePool,
    marker_key: &str,
) -> Result<(bool, bool), SqlxError> {
    let marker: Option<String> = sqlx::query_scalar("SELECT key FROM app_settings WHERE key=?")
        .bind(marker_key)
        .fetch_optional(pool)
        .await?;
    let owners: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM app_users WHERE role='owner' AND status='active'")
            .fetch_one(pool)
            .await?;
    Ok((marker.is_some(), owners > 0))
}

/// Seal the one-time owner bootstrap. Insert-or-ignore: a racing
/// login that already sealed it wins, and this login changes no
/// role because the state check ran in the same transaction.
pub async fn seal_owner_bootstrap(
    tx: &mut SqliteTx<'_>,
    marker_key: &str,
    value_json: &str,
    now: &str,
    updated_by: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT OR IGNORE INTO app_settings (key, value_json, updated_at, updated_by) \
         VALUES (?,?,?,?)",
    )
    .bind(marker_key)
    .bind(value_json)
    .bind(now)
    .bind(updated_by)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Promote one user to owner inside the login transaction. Only
/// the bootstrap path calls this, and only before the marker is
/// sealed and while no owner exists.
pub async fn promote_to_owner(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query("UPDATE app_users SET role='owner', updated_at=? WHERE id=?")
        .bind(now)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Upsert the primary mailbox row for this login: first login
/// creates it, later logins refresh the mail-server account id.
/// The `WHERE user_id=excluded.user_id` guard means the upsert
/// never steals an address another user owns (the address is
/// UNIQUE, migration 001); in that case nothing is written.
pub async fn upsert_mailbox(
    tx: &mut SqliteTx<'_>,
    id: &str,
    user_id: &str,
    email: &str,
    account_id: &str,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query("INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,created_at,updated_at) VALUES (?,?,?,?,?,?) ON CONFLICT(email_address) DO UPDATE SET mail_server_account_id=excluded.mail_server_account_id, updated_at=excluded.updated_at WHERE user_id=excluded.user_id")
        .bind(id).bind(user_id).bind(email).bind(account_id).bind(now).bind(now)
        .execute(&mut **tx).await?;
    Ok(())
}

/// Everything one session insert saves: the row's ids, the hashed
/// token and its expiry, and the sealed mail app password (opened
/// only with the session token). One struct, not eight arguments
/// (clippy `too_many_arguments`, same as `integration::NewKey`).
pub struct NewSession<'a> {
    pub id: &'a str,
    pub user_id: &'a str,
    pub token_hash: &'a str,
    pub expires_at: &'a str,
    pub created_at: &'a str,
    pub credential_sealed: &'a str,
    pub credential_id: &'a str,
}

/// Insert the session row: the hashed token, its expiry, and the
/// sealed mail app password (opened only with the session token).
/// The token hash is UNIQUE (migration 001); a collision fails
/// the whole login transaction instead of creating a second
/// session for the same token.
pub async fn insert_session(
    tx: &mut SqliteTx<'_>,
    session: &NewSession<'_>,
) -> Result<(), SqlxError> {
    sqlx::query("INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at,mail_credential_sealed,mail_credential_id) VALUES (?,?,?,?,?,?,?)")
        .bind(session.id).bind(session.user_id).bind(session.token_hash).bind(session.expires_at).bind(session.created_at)
        .bind(session.credential_sealed).bind(session.credential_id)
        .execute(&mut **tx).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    #[tokio::test]
    async fn login_tx_round_trip_and_disabled_rollback() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        // Happy path: user + mailbox + session land together.
        let mut tx = pool.begin().await.unwrap();
        upsert_user(&mut tx, "u1", "alice@example.test", "2026-01-01T00:00:00Z")
            .await
            .unwrap();
        let (user_id, status, role) = load_user_id_status(&mut tx, "alice@example.test")
            .await
            .unwrap();
        assert_eq!(user_id, "u1");
        assert_eq!(status, "active");
        assert_eq!(role, "member");
        upsert_mailbox(
            &mut tx,
            "mb1",
            "u1",
            "alice@example.test",
            "acct-1",
            "2026-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        insert_session(
            &mut tx,
            &NewSession {
                id: "s1",
                user_id: "u1",
                token_hash: "hash-1",
                expires_at: "2026-01-31T00:00:00Z",
                created_at: "2026-01-01T00:00:00Z",
                credential_sealed: "sealed",
                credential_id: "cred-1",
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_sessions WHERE id='s1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // A second login for the same email reuses the user row and
        // refreshes the mailbox account id, without a second user.
        let mut tx = pool.begin().await.unwrap();
        upsert_user(&mut tx, "u2", "alice@example.test", "2026-01-02T00:00:00Z")
            .await
            .unwrap();
        let (user_id, _, _) = load_user_id_status(&mut tx, "alice@example.test")
            .await
            .unwrap();
        assert_eq!(user_id, "u1");
        upsert_mailbox(
            &mut tx,
            "mb2",
            "u1",
            "alice@example.test",
            "acct-2",
            "2026-01-02T00:00:00Z",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(users, 1);
        let account: String = sqlx::query_scalar(
            "SELECT mail_server_account_id FROM permanent_mailboxes WHERE email_address='alice@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(account, "acct-2");
        // Disabled user: the orchestrator returns without commit, so
        // the dropped tx rolls everything back, including a session
        // inserted before the check (which never happens: the check
        // runs before the mailbox upsert, but the rollback must hold
        // for the whole tx either way).
        sqlx::query("UPDATE app_users SET status='disabled' WHERE id='u1'")
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        upsert_user(&mut tx, "u3", "alice@example.test", "2026-01-03T00:00:00Z")
            .await
            .unwrap();
        let (_, status, _) = load_user_id_status(&mut tx, "alice@example.test")
            .await
            .unwrap();
        assert_eq!(status, "disabled");
        insert_session(
            &mut tx,
            &NewSession {
                id: "s2",
                user_id: "u1",
                token_hash: "hash-2",
                expires_at: "2026-01-31T00:00:00Z",
                created_at: "2026-01-03T00:00:00Z",
                credential_sealed: "sealed",
                credential_id: "cred-2",
            },
        )
        .await
        .unwrap();
        drop(tx);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_sessions WHERE id='s2'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }
}
