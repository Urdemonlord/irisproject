//! Mailbox aggregate: the Mailbox bounded context's root
//! (Pakem Finding 001, PR 1).
//!
//! The aggregate is the mailbox row plus the rows it owns
//! (`mail_aliases` for PR 1, the linked mailbox's own rows for
//! slice 2). Invariants are decided by pure functions on the loaded
//! snapshot (`Mailbox::plan_create_alias`, `Mailbox::find_alias`):
//! no I/O, no sqlx, no HTTP in the decision, so the rules are
//! unit-testable without a database or a mail server. The repository functions below are the only way the
//! aggregate's rows are read or written: every write runs inside one
//! transaction the repository owns, so a failed mirror write leaves
//! no partial row behind. Single-statement writes are atomic in
//! SQLite by themselves; the explicit transaction is the boundary
//! the repository owns, and the place a multi-statement write set
//! would get its `BEGIN IMMEDIATE`.
//!
//! What this module deliberately does NOT do: it knows nothing about
//! Stalwart. The server-side alias list lives in the orchestrator
//! (`apps/api/src/apply.rs`), which calls the pure decisions here
//! and the repository writes here, in the order the design fixes
//! (snapshot, pure mutate, server first, mirror second, compensate
//! on failure, audit last). The cap value is a parameter, not a
//! constant of this crate: the limit itself lives in `iris-config`
//! (`MAX_ALIASES_PER_USER`) and the caller passes it in, so there is
//! exactly one source of truth for the number.

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// One mirror row of `mail_aliases`: an alias IRIS created on the
/// mail server, mirrored here for ownership checks and the audit
/// trail. Stalwart is delivery truth; this row is the mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailAlias {
    pub id: String,
    pub user_id: String,
    pub mailbox_id: String,
    pub address: String,
    pub stalwart_account_id: String,
    pub enabled: bool,
    pub created_at: String,
}

/// The Mailbox aggregate root: the mailbox row plus the alias rows
/// it owns. Bounded size: aliases are capped per user (20), so a
/// snapshot load stays small.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub id: String,
    pub user_id: String,
    pub email: String,
    pub account_id: String,
    pub status: String,
    pub aliases: Vec<MailAlias>,
}

/// Why a create was refused. Maps one-to-one onto the API errors the
/// alias endpoints have always answered, so migrating the handlers
/// to the aggregate changes no user-visible error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasError {
    /// The mailbox is not the caller's, or not active.
    NotFound,
    /// Domain mismatch, the mailbox's own address, or an address
    /// already mirrored: 409 `alias_taken`.
    AliasTaken,
    /// The per-user cap is reached: 409 `alias_limit_reached`.
    AliasLimitReached,
}

/// What a validated create needs from the server side: the alias's
/// local part and domain, split from the normalized address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasPlan {
    pub local: String,
    pub domain: String,
}

type AliasRow = (String, String, String, String, String, i64, String);

fn alias_from_row(
    (id, user_id, mailbox_id, address, stalwart_account_id, enabled, created_at): AliasRow,
) -> MailAlias {
    MailAlias {
        id,
        user_id,
        mailbox_id,
        address,
        stalwart_account_id,
        enabled: enabled != 0,
        created_at,
    }
}

impl Mailbox {
    /// Pure: decide whether `address` (already normalized to
    /// lowercase and validated as an address by the caller) may be
    /// created as an alias on this mailbox. Checks, in the order the
    /// handler has always applied them: the alias domain matches the
    /// mailbox's domain and the alias is not the mailbox's own
    /// address, the caller is under the cap, and the address is not
    /// already mirrored on this mailbox. The cross-mailbox duplicate
    /// is not this snapshot's job: the address is globally unique,
    /// so the caller also checks the mirror globally
    /// (`is_address_taken`) and the `UNIQUE(address)` constraint is
    /// the backstop either way.
    pub fn plan_create_alias(
        &self,
        address: &str,
        user_alias_count: i64,
        max_aliases_per_user: i64,
    ) -> Result<AliasPlan, AliasError> {
        let domain = address.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        let mb_domain = self.email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        if !domain.eq_ignore_ascii_case(mb_domain) || address.eq_ignore_ascii_case(&self.email) {
            return Err(AliasError::AliasTaken);
        }
        if user_alias_count >= max_aliases_per_user {
            return Err(AliasError::AliasLimitReached);
        }
        if self
            .aliases
            .iter()
            .any(|a| a.address.eq_ignore_ascii_case(address))
        {
            return Err(AliasError::AliasTaken);
        }
        let local = address
            .split_once('@')
            .map(|(local, _)| local.to_string())
            .unwrap_or_default();
        Ok(AliasPlan {
            local,
            domain: domain.to_string(),
        })
    }

    /// Pure: the alias of this mailbox with `alias_id`, if it has one.
    pub fn find_alias(&self, alias_id: &str) -> Option<&MailAlias> {
        self.aliases.iter().find(|a| a.id == alias_id)
    }
}

/// Load the mailbox aggregate the caller owns: the mailbox row plus
/// its alias rows, oldest first. `None` when the mailbox is not
/// theirs or not active, exactly the ownership check the handlers
/// used to run inline.
pub async fn load_mailbox_for_user(
    pool: &SqlitePool,
    mailbox_id: &str,
    user_id: &str,
) -> Result<Option<Mailbox>, SqlxError> {
    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, user_id, email_address, mail_server_account_id, status \
         FROM permanent_mailboxes WHERE id=? AND user_id=? AND status='active'",
    )
    .bind(mailbox_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let Some((id, user_id, email, account_id, status)) = row else {
        return Ok(None);
    };
    let aliases = load_aliases_of_mailbox(pool, &id).await?;
    Ok(Some(Mailbox {
        id,
        user_id,
        email,
        account_id,
        status,
        aliases,
    }))
}

/// Load the mailbox aggregate without an owner check (the admin
/// path: an admin may delete another user's alias, so the load must
/// not filter on the caller). Ownership is the caller's job.
pub async fn load_mailbox(
    pool: &SqlitePool,
    mailbox_id: &str,
) -> Result<Option<Mailbox>, SqlxError> {
    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, user_id, email_address, mail_server_account_id, status \
         FROM permanent_mailboxes WHERE id=?",
    )
    .bind(mailbox_id)
    .fetch_optional(pool)
    .await?;
    let Some((id, user_id, email, account_id, status)) = row else {
        return Ok(None);
    };
    let aliases = load_aliases_of_mailbox(pool, &id).await?;
    Ok(Some(Mailbox {
        id,
        user_id,
        email,
        account_id,
        status,
        aliases,
    }))
}

async fn load_aliases_of_mailbox(
    pool: &SqlitePool,
    mailbox_id: &str,
) -> Result<Vec<MailAlias>, SqlxError> {
    let rows: Vec<AliasRow> = sqlx::query_as(
        "SELECT id, user_id, mailbox_id, address, stalwart_account_id, enabled, created_at \
         FROM mail_aliases WHERE mailbox_id=? ORDER BY created_at",
    )
    .bind(mailbox_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(alias_from_row).collect())
}

/// Load one alias mirror row by id, any owner. The caller
/// authorizes: the owner, or an admin.
pub async fn load_alias_by_id(
    pool: &SqlitePool,
    alias_id: &str,
) -> Result<Option<MailAlias>, SqlxError> {
    let row: Option<AliasRow> = sqlx::query_as(
        "SELECT id, user_id, mailbox_id, address, stalwart_account_id, enabled, created_at \
         FROM mail_aliases WHERE id=?",
    )
    .bind(alias_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(alias_from_row))
}

/// The caller's current alias count: the cap pre-condition read.
/// Read under the same `organize_lock` as the snapshot and the
/// mirror write, so the count cannot go stale between the check and
/// the insert.
pub async fn user_alias_count(pool: &SqlitePool, user_id: &str) -> Result<i64, SqlxError> {
    sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE user_id=?")
        .bind(user_id)
        .fetch_one(pool)
        .await
}

/// True when any mirror row already holds `address`: the global
/// duplicate check. The aggregate snapshot only sees its own
/// mailbox's aliases, and the address is globally unique, so the
/// create path checks here too and fails fast, before any server
/// write, instead of relying on the `UNIQUE(address)` failure after
/// the server change landed.
pub async fn is_address_taken(pool: &SqlitePool, address: &str) -> Result<bool, SqlxError> {
    let taken: Option<String> = sqlx::query_scalar("SELECT id FROM mail_aliases WHERE address=?")
        .bind(address)
        .fetch_optional(pool)
        .await?;
    Ok(taken.is_some())
}

/// True when any mailbox row already holds `email`: the global
/// duplicate check for link. The caller reads it under
/// `organize_lock` (see `apply::link_mailbox`), so two concurrent
/// links of the same address cannot both pass; the
/// `UNIQUE(email_address)` constraint is the backstop either way,
/// and the caller maps its violation to 409.
pub async fn is_mailbox_address_taken(pool: &SqlitePool, email: &str) -> Result<bool, SqlxError> {
    let taken: Option<String> =
        sqlx::query_scalar("SELECT id FROM permanent_mailboxes WHERE email_address=?")
            .bind(email)
            .fetch_optional(pool)
            .await?;
    Ok(taken.is_some())
}

/// The linked mailbox's session credential, sealed and its
/// server-side id, if this session holds one.
pub async fn load_session_credential(
    pool: &SqlitePool,
    session_id: &str,
    mailbox_id: &str,
) -> Result<Option<(String, String)>, SqlxError> {
    sqlx::query_as(
        "SELECT mail_credential_sealed, mail_credential_id FROM session_mailbox_credentials \
         WHERE session_id=? AND mailbox_id=?",
    )
    .bind(session_id)
    .bind(mailbox_id)
    .fetch_optional(pool)
    .await
}

/// The two rows a link writes: the mailbox row and this session's
/// sealed credential for it. Built by the orchestrator (which owns
/// the session secret and mints the ids); the repository only
/// writes, so it never sees a plaintext secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedMailboxMirror {
    pub mailbox_id: String,
    pub user_id: String,
    pub email: String,
    pub account_id: String,
    pub session_id: String,
    pub sealed_credential: String,
    pub credential_id: String,
    pub created_at: String,
}

/// Insert the mailbox row and its session credential for a link
/// whose app password already landed on the server, in one
/// transaction. On error the caller destroys the minted credential:
/// no live app password is ever left without its IRIS rows.
pub async fn insert_linked_mailbox_mirror(
    pool: &SqlitePool,
    mirror: &LinkedMailboxMirror,
) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,created_at,updated_at) \
         VALUES (?,?,?,?,?,?)",
    )
    .bind(&mirror.mailbox_id)
    .bind(&mirror.user_id)
    .bind(&mirror.email)
    .bind(&mirror.account_id)
    .bind(&mirror.created_at)
    .bind(&mirror.created_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO session_mailbox_credentials (session_id,mailbox_id,mail_credential_sealed,mail_credential_id,created_at) \
         VALUES (?,?,?,?,?)",
    )
    .bind(&mirror.session_id)
    .bind(&mirror.mailbox_id)
    .bind(&mirror.sealed_credential)
    .bind(&mirror.credential_id)
    .bind(&mirror.created_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Store (or replace) one session credential for a mailbox: the
/// unlock write. One statement, atomic by itself; the transaction
/// is the boundary the repository owns, as for every write here.
/// On error the caller destroys the minted credential.
pub async fn upsert_session_credential(
    pool: &SqlitePool,
    session_id: &str,
    mailbox_id: &str,
    sealed_credential: &str,
    credential_id: &str,
    now: &str,
) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO session_mailbox_credentials (session_id,mailbox_id,mail_credential_sealed,mail_credential_id,created_at) \
         VALUES (?,?,?,?,?) ON CONFLICT(session_id,mailbox_id) DO UPDATE SET \
         mail_credential_sealed=excluded.mail_credential_sealed, mail_credential_id=excluded.mail_credential_id, \
         created_at=excluded.created_at",
    )
    .bind(session_id)
    .bind(mailbox_id)
    .bind(sealed_credential)
    .bind(credential_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Delete a linked mailbox and every IRIS row it owns, in one
/// transaction: session credentials for all sessions, signatures,
/// labels, filters, DMARC rows, queued sends, then the mailbox row
/// itself. The mail account and its mail on the server are never
/// touched. The caller destroys this session's server-side app
/// password before this runs (best effort); a failed delete leaves
/// every row in place, so the unlink can be retried.
pub async fn delete_linked_mailbox_mirror(
    pool: &SqlitePool,
    user_id: &str,
    mailbox_id: &str,
) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM session_mailbox_credentials WHERE mailbox_id=?")
        .bind(mailbox_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM signatures WHERE user_id=? AND mailbox_id=?")
        .bind(user_id)
        .bind(mailbox_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mailbox_labels WHERE mailbox_id=?")
        .bind(mailbox_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mail_filters WHERE mailbox_id=?")
        .bind(mailbox_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM dmarc_reports WHERE user_id=? AND mailbox_id=?")
        .bind(user_id)
        .bind(mailbox_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM pending_sends WHERE user_id=? AND mailbox_id=? AND status IN ('pending','failed')",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM permanent_mailboxes WHERE id=? AND user_id=?")
        .bind(mailbox_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Insert the mirror row for a server alias that already landed, in
/// one transaction. The caller builds the row (including the id and
/// timestamp it generated), so this crate needs no uuid or clock
/// dependency. On error the caller undoes the server change: no live
/// alias is ever left without its IRIS row.
pub async fn insert_alias_mirror(pool: &SqlitePool, alias: &MailAlias) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
         VALUES (?,?,?,?,?,?,?)",
    )
    .bind(&alias.id)
    .bind(&alias.user_id)
    .bind(&alias.mailbox_id)
    .bind(&alias.address)
    .bind(&alias.stalwart_account_id)
    .bind(i64::from(alias.enabled))
    .bind(&alias.created_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Delete one mirror row, in one transaction. The server entry is
/// already gone when this runs; a failure here makes the caller put
/// it back.
pub async fn delete_alias_mirror(pool: &SqlitePool, alias_id: &str) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM mail_aliases WHERE id=?")
        .bind(alias_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Mirror rows of one user, oldest first (the list endpoint's read).
pub async fn list_aliases_for_user(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Vec<MailAlias>, SqlxError> {
    let rows: Vec<AliasRow> = sqlx::query_as(
        "SELECT id, user_id, mailbox_id, address, stalwart_account_id, enabled, created_at \
         FROM mail_aliases WHERE user_id=? ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(alias_from_row).collect())
}

/// Active mailbox addresses of one user: the domain-ownership read
/// behind catch-all management and the domain list.
pub async fn active_mailbox_emails(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Vec<String>, SqlxError> {
    sqlx::query_scalar(
        "SELECT email_address FROM permanent_mailboxes WHERE user_id=? AND status='active'",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
}

/// Upsert the catch-all mirror row for a target the server already
/// holds, in one transaction. `None` disables catch-all.
pub async fn upsert_catch_all_mirror(
    pool: &SqlitePool,
    domain: &str,
    target: Option<&str>,
    now: &str,
) -> Result<(), SqlxError> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO domain_catch_all (domain,target_address,updated_at) VALUES (?,?,?) \
         ON CONFLICT(domain) DO UPDATE SET target_address=excluded.target_address, updated_at=excluded.updated_at",
    )
    .bind(domain)
    .bind(target)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    fn mailbox_with_aliases(aliases: Vec<MailAlias>) -> Mailbox {
        Mailbox {
            id: "mb1".to_string(),
            user_id: "u1".to_string(),
            email: "me@x.id".to_string(),
            account_id: "acct-me".to_string(),
            status: "active".to_string(),
            aliases,
        }
    }

    fn alias(address: &str) -> MailAlias {
        mirror_row(&format!("al-{address}"), address)
    }

    fn mirror_row(id: &str, address: &str) -> MailAlias {
        MailAlias {
            id: id.to_string(),
            user_id: "u1".to_string(),
            mailbox_id: "mb1".to_string(),
            address: address.to_string(),
            stalwart_account_id: "acct-me".to_string(),
            enabled: true,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn plan_create_alias_accepts_a_fresh_address_on_the_same_domain() {
        let mb = mailbox_with_aliases(vec![alias("sales@x.id")]);
        let plan = mb.plan_create_alias("info@x.id", 1, 20).unwrap();
        assert_eq!(plan.local, "info");
        assert_eq!(plan.domain, "x.id");
    }

    #[test]
    fn plan_create_alias_refuses_wrong_domain_own_address_and_duplicates() {
        let mb = mailbox_with_aliases(vec![alias("sales@x.id")]);
        // Another domain than the mailbox's.
        assert_eq!(
            mb.plan_create_alias("sales@y.id", 0, 20),
            Err(AliasError::AliasTaken)
        );
        // The mailbox's own address is not an alias.
        assert_eq!(
            mb.plan_create_alias("me@x.id", 0, 20),
            Err(AliasError::AliasTaken)
        );
        // Same address twice (case-insensitive: the snapshot holds
        // the lowercased address, the check must not be fooled by
        // case).
        assert_eq!(
            mb.plan_create_alias("SALES@x.id", 1, 20),
            Err(AliasError::AliasTaken)
        );
    }

    #[test]
    fn plan_create_alias_enforces_the_cap_at_twenty() {
        let mb = mailbox_with_aliases(vec![]);
        assert!(mb.plan_create_alias("a@x.id", 19, 20).is_ok());
        assert_eq!(
            mb.plan_create_alias("a@x.id", 20, 20),
            Err(AliasError::AliasLimitReached)
        );
        assert_eq!(
            mb.plan_create_alias("a@x.id", 21, 20),
            Err(AliasError::AliasLimitReached)
        );
    }

    #[test]
    fn find_alias_returns_only_this_mailbox_alias() {
        let mb = mailbox_with_aliases(vec![alias("sales@x.id")]);
        assert!(mb.find_alias("al-sales@x.id").is_some());
        assert!(mb.find_alias("al-other@x.id").is_none());
    }

    async fn seeded_pool() -> SqlitePool {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        sqlx::query(
            "INSERT INTO app_users (id,email,display_name,created_at,updated_at) \
             VALUES ('u1','me@x.id','me','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) \
             VALUES ('mb1','u1','me@x.id','acct-me','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn repository_loads_the_aggregate_and_refuses_other_users() {
        let pool = seeded_pool().await;
        insert_alias_mirror(&pool, &mirror_row("al1", "sales@x.id"))
            .await
            .unwrap();
        let mb = load_mailbox_for_user(&pool, "mb1", "u1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mb.email, "me@x.id");
        assert_eq!(mb.account_id, "acct-me");
        assert_eq!(mb.aliases.len(), 1);
        assert_eq!(mb.aliases[0].address, "sales@x.id");
        assert!(mb.find_alias("al1").is_some());
        // Another user's load finds nothing, never the row.
        assert!(load_mailbox_for_user(&pool, "mb1", "u2")
            .await
            .unwrap()
            .is_none());
        // A missing mailbox loads nothing.
        assert!(load_mailbox_for_user(&pool, "mb-nope", "u1")
            .await
            .unwrap()
            .is_none());
        assert_eq!(user_alias_count(&pool, "u1").await.unwrap(), 1);
        assert!(is_address_taken(&pool, "sales@x.id").await.unwrap());
        assert!(!is_address_taken(&pool, "free@x.id").await.unwrap());
    }

    #[tokio::test]
    async fn repository_mirror_insert_rejects_duplicates_and_keeps_the_row() {
        let pool = seeded_pool().await;
        insert_alias_mirror(&pool, &mirror_row("al1", "sales@x.id"))
            .await
            .unwrap();
        // The same address twice fails on UNIQUE(address), and the
        // failed write leaves the original row exactly as it was.
        let err = insert_alias_mirror(&pool, &mirror_row("al2", "sales@x.id"))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, SqlxError::Database(d) if d.is_unique_violation()),
            "expected a unique violation, got {err}"
        );
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // The mirror delete removes the row, and a second delete is
        // a no-op rather than an error.
        delete_alias_mirror(&pool, "al1").await.unwrap();
        delete_alias_mirror(&pool, "al1").await.unwrap();
        assert_eq!(user_alias_count(&pool, "u1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn repository_catch_all_mirror_upserts() {
        let pool = seeded_pool().await;
        upsert_catch_all_mirror(&pool, "x.id", Some("me@x.id"), "2026-01-01T00:00:00Z")
            .await
            .unwrap();
        upsert_catch_all_mirror(&pool, "x.id", None, "2026-01-02T00:00:00Z")
            .await
            .unwrap();
        let row: (String, Option<String>) = sqlx::query_as(
            "SELECT domain, target_address FROM domain_catch_all WHERE domain='x.id'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, ("x.id".to_string(), None));
    }

    async fn session_row(pool: &SqlitePool) {
        sqlx::query(
            "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) \
             VALUES ('sess-1','u1','h','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    fn linked_mirror() -> LinkedMailboxMirror {
        LinkedMailboxMirror {
            mailbox_id: "mb2".to_string(),
            user_id: "u1".to_string(),
            email: "bob@x.id".to_string(),
            account_id: "acct-bob".to_string(),
            session_id: "sess-1".to_string(),
            sealed_credential: "sealed-1".to_string(),
            credential_id: "cred-1".to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[tokio::test]
    async fn repository_linked_mailbox_mirror_inserts_both_rows_and_refuses_duplicates() {
        let pool = seeded_pool().await;
        session_row(&pool).await;
        insert_linked_mailbox_mirror(&pool, &linked_mirror())
            .await
            .unwrap();
        assert!(is_mailbox_address_taken(&pool, "bob@x.id").await.unwrap());
        assert!(!is_mailbox_address_taken(&pool, "free@x.id").await.unwrap());
        assert_eq!(
            load_session_credential(&pool, "sess-1", "mb2")
                .await
                .unwrap(),
            Some(("sealed-1".to_string(), "cred-1".to_string()))
        );
        // The same address twice fails on UNIQUE(email_address), and
        // the failed write leaves the original rows exactly as they
        // were.
        let mut again = linked_mirror();
        again.mailbox_id = "mb3".to_string();
        again.credential_id = "cred-2".to_string();
        let err = insert_linked_mailbox_mirror(&pool, &again)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, SqlxError::Database(d) if d.is_unique_violation()),
            "expected a unique violation, got {err}"
        );
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM permanent_mailboxes WHERE email_address='bob@x.id'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            load_session_credential(&pool, "sess-1", "mb2")
                .await
                .unwrap(),
            Some(("sealed-1".to_string(), "cred-1".to_string()))
        );
    }

    #[tokio::test]
    async fn repository_upsert_session_credential_replaces() {
        let pool = seeded_pool().await;
        session_row(&pool).await;
        upsert_session_credential(
            &pool,
            "sess-1",
            "mb1",
            "sealed-1",
            "cred-1",
            "2026-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        upsert_session_credential(
            &pool,
            "sess-1",
            "mb1",
            "sealed-2",
            "cred-2",
            "2026-01-02T00:00:00Z",
        )
        .await
        .unwrap();
        assert_eq!(
            load_session_credential(&pool, "sess-1", "mb1")
                .await
                .unwrap(),
            Some(("sealed-2".to_string(), "cred-2".to_string()))
        );
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM session_mailbox_credentials WHERE session_id='sess-1' AND mailbox_id='mb1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
        assert!(load_session_credential(&pool, "sess-1", "mb-nope")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn repository_delete_linked_mailbox_mirror_removes_only_its_rows() {
        let pool = seeded_pool().await;
        session_row(&pool).await;
        insert_linked_mailbox_mirror(&pool, &linked_mirror())
            .await
            .unwrap();
        // IRIS-side state tied to mb2 in every table the delete
        // clears, plus one signature on mb1 that must survive.
        for q in [
            "INSERT INTO signatures (user_id,mailbox_id,text,html,updated_at) VALUES ('u1','mb2','Best','Best','2026-01-01T00:00:00Z')",
            "INSERT INTO signatures (user_id,mailbox_id,text,html,updated_at) VALUES ('u1','mb1','Keep','Keep','2026-01-01T00:00:00Z')",
            "INSERT INTO mailbox_labels (mailbox_id,name,created_at) VALUES ('mb2','receipts','2026-01-01T00:00:00Z')",
            "INSERT INTO mail_filters (id,mailbox_id,field,value,action,target,created_at) VALUES ('f1','mb2','from','a@x.id','label','receipts','2026-01-01T00:00:00Z')",
            "INSERT INTO dmarc_reports (id,user_id,mailbox_id,message_id,report_id,org_name,domain,date_begin,date_end,total_messages,passed_messages,failed_messages,records_stored,created_at) VALUES ('d1','u1','mb2','m1','r1','Example','x.id',20260101,20260102,10,9,1,1,'2026-01-01T00:00:00Z')",
            "INSERT INTO pending_sends (id,user_id,mailbox_id,account_id,email,payload,credential_sealed,send_at,retry_until,created_at) VALUES ('p1','u1','mb2','acct-bob','bob@x.id','{}','sealed','2030-01-01T00:00:00Z','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        ] {
            sqlx::query(q).execute(&pool).await.unwrap();
        }
        delete_linked_mailbox_mirror(&pool, "u1", "mb2")
            .await
            .unwrap();
        for (table, cond) in [
            ("permanent_mailboxes", "id='mb2'"),
            ("session_mailbox_credentials", "mailbox_id='mb2'"),
            ("signatures", "mailbox_id='mb2'"),
            ("mailbox_labels", "mailbox_id='mb2'"),
            ("mail_filters", "mailbox_id='mb2'"),
            ("dmarc_reports", "mailbox_id='mb2'"),
            ("pending_sends", "mailbox_id='mb2'"),
        ] {
            let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE {cond}"))
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(n, 0, "{table} should be empty for the mailbox");
        }
        // The primary mailbox and its signature survive.
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM permanent_mailboxes WHERE id='mb1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signatures WHERE mailbox_id='mb1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // A second delete is a no-op rather than an error.
        delete_linked_mailbox_mirror(&pool, "u1", "mb2")
            .await
            .unwrap();
    }
}
