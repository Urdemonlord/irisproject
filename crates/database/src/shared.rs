//! Shared mailbox repository (Slice 3): the SQLite mirror of a
//! Stalwart Group account plus its `mailbox_access` grants.
//!
//! Stalwart is truth for the group account and for membership
//! (`memberGroupIds` on each user); these rows are what IRIS
//! authorizes against on every request. That split is deliberate:
//! revoking the IRIS row denies the next request at once, even if
//! the Stalwart membership write fails and is only audited for the
//! operator. Granting runs the other way (Stalwart first, IRIS
//! second) in the orchestrator, so IRIS never grants access the
//! mail server would refuse.
//!
//! A shared mailbox has no owner and no credential. Members open
//! it with their own login; the JMAP account id is the group's.
//!
//! Grant roles (migration 032, bug-hunt L3): `viewer` reads only,
//! `editor` also changes mail, `owner` also manages booking pages
//! and grants for this mailbox. The legacy roles map onto them:
//! `member` (the old default) is `editor`, `manager` is `owner`,
//! so a team that worked before keeps working and only booking
//! and grant management move to owner.

use crate::session::SqliteTx;
use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// One shared mailbox mirror row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SharedMailbox {
    pub id: String,
    pub email_address: String,
    pub display_name: String,
    pub mail_server_account_id: String,
    pub status: String,
    pub quota_bytes: i64,
    pub created_at: String,
}

/// One grant row joined with the person, for the admin member list.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SharedMember {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub access_role: String,
    pub created_at: String,
}

const SHARED_COLS: &str = "id, email_address, display_name, mail_server_account_id, \
                           status, quota_bytes, created_at";

/// Canonical access role for a mailbox the caller opens. Legacy
/// `manager` reads as `owner` and legacy `member` as `editor`,
/// matching the migration 032 mapping. Everything else fails
/// closed: migration 032 already rewrote every stored grant to
/// `viewer`/`editor`/`owner`, so a missing or unknown shared
/// role is a corrupt or future row and reads as `viewer`
/// (read-only), never `editor`. A personal mailbox is `owner`
/// for its user only when the role is absent (the normal
/// no-grant load) or explicitly `owner`/`manager`; an explicit
/// `viewer` or `editor` grant on a personal mailbox keeps that
/// lesser role instead of being promoted to `owner`, and an
/// unknown value reads as `viewer`.
pub fn normalize_access_role(kind: &str, role: Option<&str>) -> &'static str {
    match role {
        Some("viewer") => "viewer",
        Some("editor") | Some("member") => "editor",
        Some("owner") | Some("manager") => "owner",
        None if kind != "shared" => "owner",
        _ => "viewer",
    }
}

/// True when the role may change mail: editor and owner. Viewer
/// is read-only. Legacy `manager` counts as owner, as in
/// `normalize_access_role`.
pub fn access_can_write(role: &str) -> bool {
    matches!(role, "editor" | "owner" | "manager" | "member")
}

/// True when the role may manage booking pages and grants for
/// the mailbox: owner only (legacy `manager` included).
pub fn access_can_manage(role: &str) -> bool {
    matches!(role, "owner" | "manager")
}

/// Every shared mailbox, oldest first (the admin list read).
pub async fn list_shared(pool: &SqlitePool) -> Result<Vec<SharedMailbox>, SqlxError> {
    sqlx::query_as(&format!(
        "SELECT {SHARED_COLS} FROM permanent_mailboxes \
         WHERE kind = 'shared' ORDER BY created_at, id"
    ))
    .fetch_all(pool)
    .await
}

/// One shared mailbox by id. `None` when the id is unknown or the
/// mailbox is personal, so the admin API cannot be aimed at a
/// personal mailbox through the shared routes.
pub async fn load_shared(
    pool: &SqlitePool,
    mailbox_id: &str,
) -> Result<Option<SharedMailbox>, SqlxError> {
    sqlx::query_as(&format!(
        "SELECT {SHARED_COLS} FROM permanent_mailboxes \
         WHERE id = ? AND kind = 'shared'"
    ))
    .bind(mailbox_id)
    .fetch_optional(pool)
    .await
}

/// Members of one shared mailbox, oldest grant first.
pub async fn list_members(
    pool: &SqlitePool,
    mailbox_id: &str,
) -> Result<Vec<SharedMember>, SqlxError> {
    let mut members: Vec<SharedMember> = sqlx::query_as(
        "SELECT ma.user_id, u.email, u.display_name, u.role, u.status, \
                ma.access_role, ma.created_at \
         FROM mailbox_access ma JOIN app_users u ON u.id = ma.user_id \
         WHERE ma.mailbox_id = ? ORDER BY ma.created_at, ma.user_id",
    )
    .bind(mailbox_id)
    .fetch_all(pool)
    .await?;
    for member in &mut members {
        member.access_role = normalize_access_role("shared", Some(&member.access_role)).to_string();
    }
    Ok(members)
}

/// True when the user holds a grant for the mailbox. This is the
/// per-request authorization read behind every shared open; there
/// is no cache, so a revoke lands on the next request.
pub async fn has_access(
    pool: &SqlitePool,
    mailbox_id: &str,
    user_id: &str,
) -> Result<bool, SqlxError> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM mailbox_access WHERE mailbox_id = ? AND user_id = ?",
    )
    .bind(mailbox_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Insert the shared mirror row inside the caller's transaction.
/// A UNIQUE violation surfaces as a database error so the
/// orchestrator can compensate the Stalwart group.
#[allow(clippy::too_many_arguments)]
pub async fn insert_shared_tx(
    tx: &mut SqliteTx<'_>,
    mailbox_id: &str,
    email: &str,
    display_name: &str,
    mail_server_account_id: &str,
    quota_bytes: i64,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT INTO permanent_mailboxes \
         (id, user_id, email_address, mail_server_account_id, status, \
          quota_bytes, kind, display_name, created_at, updated_at) \
         VALUES (?, NULL, ?, ?, 'active', ?, 'shared', ?, ?, ?)",
    )
    .bind(mailbox_id)
    .bind(email)
    .bind(mail_server_account_id)
    .bind(quota_bytes)
    .bind(display_name)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Update display name and/or mirrored quota. Only shared rows.
pub async fn update_shared_tx(
    tx: &mut SqliteTx<'_>,
    mailbox_id: &str,
    display_name: Option<&str>,
    quota_bytes: Option<i64>,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE permanent_mailboxes \
         SET display_name = COALESCE(?, display_name), \
             quota_bytes = COALESCE(?, quota_bytes), updated_at = ? \
         WHERE id = ? AND kind = 'shared'",
    )
    .bind(display_name)
    .bind(quota_bytes)
    .bind(now)
    .bind(mailbox_id)
    .execute(&mut **tx)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Insert one grant, or update the role of an existing grant
/// (re-granting is how a member is promoted or demoted between
/// viewer, editor, and owner). Returns true when a new grant row
/// landed, false on a re-grant, so the caller can audit the
/// difference. The existence check runs inside the caller's
/// write transaction, so it cannot race another grant.
pub async fn grant_tx(
    tx: &mut SqliteTx<'_>,
    mailbox_id: &str,
    user_id: &str,
    access_role: &str,
    created_by: &str,
    now: &str,
) -> Result<bool, SqlxError> {
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT access_role FROM mailbox_access WHERE mailbox_id = ? AND user_id = ?",
    )
    .bind(mailbox_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    if existing.is_some() {
        sqlx::query(
            "UPDATE mailbox_access SET access_role = ? \
             WHERE mailbox_id = ? AND user_id = ?",
        )
        .bind(access_role)
        .bind(mailbox_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO mailbox_access \
         (mailbox_id, user_id, access_role, created_at, created_by) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(mailbox_id)
    .bind(user_id)
    .bind(access_role)
    .bind(now)
    .bind(created_by)
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// Delete one grant. Returns false when there was no grant. This
/// delete is the revoke's effective moment: it runs before the
/// Stalwart membership removal, so IRIS denies first.
pub async fn revoke_tx(
    tx: &mut SqliteTx<'_>,
    mailbox_id: &str,
    user_id: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query("DELETE FROM mailbox_access WHERE mailbox_id = ? AND user_id = ?")
        .bind(mailbox_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Shared mailboxes a user may open, for the session mailbox list
/// and the per-session credential map. Active rows only.
pub async fn accessible_shared(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Vec<SharedMailbox>, SqlxError> {
    sqlx::query_as(
        "SELECT pm.id, pm.email_address, pm.display_name, \
                pm.mail_server_account_id, pm.status, pm.quota_bytes, pm.created_at \
         FROM permanent_mailboxes pm \
         JOIN mailbox_access ma ON ma.mailbox_id = pm.id \
         WHERE ma.user_id = ? AND pm.kind = 'shared' AND pm.status = 'active' \
         ORDER BY pm.created_at, pm.id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    async fn seed(pool: &SqlitePool) {
        for (id, email) in [("u-1", "alice@x.id"), ("u-2", "bob@x.id")] {
            sqlx::query(
                "INSERT INTO app_users (id, email, display_name, role, status, created_at, updated_at) \
                 VALUES (?, ?, 'Person', 'member', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(email)
            .execute(pool)
            .await
            .unwrap();
        }
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        insert_shared_tx(
            &mut tx,
            "mb-shared",
            "hello@x.id",
            "Hello",
            "acct-group",
            2048,
            "2026-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn shared_mirror_grant_revoke_and_access() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed(&pool).await;
        let shared = load_shared(&pool, "mb-shared").await.unwrap().unwrap();
        assert_eq!(shared.email_address, "hello@x.id");
        assert_eq!(shared.quota_bytes, 2048);
        assert_eq!(list_shared(&pool).await.unwrap().len(), 1);
        assert!(!has_access(&pool, "mb-shared", "u-1").await.unwrap());

        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(grant_tx(
            &mut tx,
            "mb-shared",
            "u-1",
            "editor",
            "u-2",
            "2026-01-02T00:00:00Z"
        )
        .await
        .unwrap());
        // Re-grant is not an error and updates the role: this is
        // how a member is promoted or demoted.
        assert!(!grant_tx(
            &mut tx,
            "mb-shared",
            "u-1",
            "owner",
            "u-2",
            "2026-01-02T00:00:00Z"
        )
        .await
        .unwrap());
        tx.commit().await.unwrap();

        assert!(has_access(&pool, "mb-shared", "u-1").await.unwrap());
        assert!(!has_access(&pool, "mb-shared", "u-2").await.unwrap());
        let members = list_members(&pool, "mb-shared").await.unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].email, "alice@x.id");
        assert_eq!(members[0].access_role, "owner");
        assert_eq!(accessible_shared(&pool, "u-1").await.unwrap().len(), 1);
        assert!(accessible_shared(&pool, "u-2").await.unwrap().is_empty());

        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(revoke_tx(&mut tx, "mb-shared", "u-1").await.unwrap());
        assert!(!revoke_tx(&mut tx, "mb-shared", "u-1").await.unwrap());
        tx.commit().await.unwrap();
        assert!(!has_access(&pool, "mb-shared", "u-1").await.unwrap());
    }

    #[test]
    fn access_role_gate_matrix() {
        // Viewer reads only, editor changes mail, owner also
        // manages booking pages and grants.
        assert!(!access_can_write("viewer"));
        assert!(!access_can_manage("viewer"));
        assert!(access_can_write("editor"));
        assert!(!access_can_manage("editor"));
        assert!(access_can_write("member"), "legacy member is editor");
        assert!(access_can_write("owner"));
        assert!(access_can_manage("owner"));
    }

    #[test]
    fn legacy_roles_normalize_to_editor_and_owner() {
        // Migration 032 mapping, mirrored in code: the old
        // default 'member' keeps mail write as editor and
        // 'manager' becomes owner. Unknown or missing shared
        // roles fail closed to viewer: migration 032 rewrote
        // every stored grant, so such a row is corrupt or from
        // the future. A personal mailbox is owner only with no
        // grant role or an explicit owner/manager; an explicit
        // viewer/editor grant is never promoted.
        assert_eq!(normalize_access_role("shared", Some("member")), "editor");
        assert_eq!(normalize_access_role("shared", Some("manager")), "owner");
        assert_eq!(normalize_access_role("shared", Some("viewer")), "viewer");
        assert_eq!(normalize_access_role("shared", Some("editor")), "editor");
        assert_eq!(normalize_access_role("shared", Some("owner")), "owner");
        assert_eq!(normalize_access_role("shared", None), "viewer");
        assert_eq!(normalize_access_role("shared", Some("bogus")), "viewer");
        assert_eq!(normalize_access_role("personal", None), "owner");
        assert_eq!(normalize_access_role("personal", Some("viewer")), "viewer");
        assert_eq!(normalize_access_role("personal", Some("editor")), "editor");
        assert_eq!(normalize_access_role("personal", Some("member")), "editor");
        assert_eq!(normalize_access_role("personal", Some("owner")), "owner");
        assert_eq!(normalize_access_role("personal", Some("manager")), "owner");
        assert_eq!(normalize_access_role("personal", Some("bogus")), "viewer");
    }

    #[tokio::test]
    async fn personal_mailbox_is_not_loadable_as_shared() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed(&pool).await;
        sqlx::query(
            "INSERT INTO permanent_mailboxes \
             (id, user_id, email_address, mail_server_account_id, status, created_at, updated_at) \
             VALUES ('mb-own', 'u-1', 'alice@x.id', 'acct-1', 'active', \
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(load_shared(&pool, "mb-own").await.unwrap().is_none());
        // The kind/owner CHECK refuses a shared row with an owner
        // and a personal row without one.
        for sql in [
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,kind,created_at,updated_at) \
             VALUES ('mb-bad1','u-1','bad1@x.id','a','shared','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,kind,created_at,updated_at) \
             VALUES ('mb-bad2',NULL,'bad2@x.id','a','personal','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        ] {
            assert!(sqlx::query(sql).execute(&pool).await.is_err(), "{sql}");
        }
    }
}
