//! Integration aggregate: the Integration bounded context's root
//! (Pakem Finding 001, slice 6).
//!
//! One root, `IntegrationApp`: an app row plus the templates it
//! owns, plus the keys minted for it. Invariants:
//!
//! - app id and host are unique (checked inside the create /
//!   replace transaction, with the schema PK / UNIQUE as backstop);
//! - a key is minted only for an app that still exists at commit
//!   time (see `insert_key_if_app_exists`);
//! - a delete is refused while a live key exists (see
//!   `delete_app`);
//! - revoke is one conditional UPDATE, so two concurrent revokes
//!   cannot both succeed.
//!
//! The repository functions below are the only way these rows are
//! read or written: every write runs inside one transaction the
//! repository owns, so a failed write leaves no partial row behind.
//!
//! What this module deliberately does NOT do:
//!
//! - It does not own the `IntegrationApp` API type
//!   (`apps/api/src/integration_apps.rs`): that struct derives
//!   `Deserialize` for the env-seed JSON, and this crate has no
//!   serde dependency. The repository works on the plain row
//!   structs below (`StoredApp`, `NewApp`); the API layer converts
//!   between them, the way the mailbox repository's `Filter` and
//!   the API's `Rule` are the same shape in different crates.
//! - It does not own key lookup for sending
//!   (`load_active_key`, `touch_key_last_used` stay in
//!   `sending.rs`, where the send reads them); minting and
//!   revoking live here.
//! - It knows nothing about the in-memory registry
//!   (`AppState::registry`). The orchestrator refreshes that after
//!   the repository transaction commits; the registry cannot join
//!   the transaction because it is process state, not a row.

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// One stored template row (`integration_app_templates`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTemplate {
    pub id: String,
    pub subject: String,
    pub intro: String,
    pub closing: String,
}

/// One stored app row (`integration_apps`) with the templates it
/// owns, ordered by template id. This is the repository's read
/// model; the API layer converts it to `IntegrationApp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredApp {
    pub id: String,
    pub host: String,
    pub created_at: String,
    pub templates: Vec<StoredTemplate>,
}

/// An app to insert, without `created_at`: the caller supplies the
/// timestamp, so tests can pin it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApp {
    pub id: String,
    pub host: String,
    pub templates: Vec<NewTemplate>,
}

/// One template to insert for a new or replaced app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTemplate {
    pub id: String,
    pub subject: String,
    pub intro: String,
    pub closing: String,
}

/// All registered apps, ordered by id, from the database. The JOIN
/// returns one row per template (NULL template columns for an app
/// with no templates, which cannot happen through the API but the
/// LEFT JOIN still allows).
pub async fn load_apps(pool: &SqlitePool) -> Result<Vec<StoredApp>, SqlxError> {
    type AppRow = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<AppRow> = sqlx::query_as(
        "SELECT a.id, a.host, a.created_at, t.template_id, t.subject, t.intro, t.closing \
         FROM integration_apps a LEFT JOIN integration_app_templates t ON t.app_id = a.id \
         ORDER BY a.id, t.template_id",
    )
    .fetch_all(pool)
    .await?;
    let mut apps: Vec<StoredApp> = Vec::new();
    for (id, host, created_at, template_id, subject, intro, closing) in rows {
        if apps.last().is_none_or(|app| app.id != id) {
            apps.push(StoredApp {
                id,
                host,
                created_at,
                templates: Vec::new(),
            });
        }
        if let (Some(template_id), Some(subject), Some(intro), Some(closing)) =
            (template_id, subject, intro, closing)
        {
            apps.last_mut().unwrap().templates.push(StoredTemplate {
                id: template_id,
                subject,
                intro,
                closing,
            });
        }
    }
    Ok(apps)
}

/// What inserting an app left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertAppOutcome {
    /// The app and its templates are stored.
    Inserted,
    /// An app with this id already exists.
    DuplicateId,
    /// Another app already owns this host.
    DuplicateHost,
}

/// Insert an app and its templates. The duplicate checks run inside
/// the same `BEGIN IMMEDIATE` transaction as the inserts, so two
/// concurrent creates cannot both pass the checks: the second
/// blocks on the write lock, then sees the first one's rows.
/// The schema PK / UNIQUE is the backstop behind the checks.
pub async fn insert_app(
    pool: &SqlitePool,
    app: &NewApp,
    now: &str,
) -> Result<InsertAppOutcome, SqlxError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let id_taken: Option<String> = sqlx::query_scalar("SELECT id FROM integration_apps WHERE id=?")
        .bind(&app.id)
        .fetch_optional(&mut *tx)
        .await?;
    if id_taken.is_some() {
        return Ok(InsertAppOutcome::DuplicateId);
    }
    let host_taken: Option<String> =
        sqlx::query_scalar("SELECT id FROM integration_apps WHERE host=?")
            .bind(&app.host)
            .fetch_optional(&mut *tx)
            .await?;
    if host_taken.is_some() {
        return Ok(InsertAppOutcome::DuplicateHost);
    }
    insert_app_in_tx(&mut tx, app, now).await?;
    tx.commit().await?;
    Ok(InsertAppOutcome::Inserted)
}

async fn insert_app_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    app: &NewApp,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query("INSERT INTO integration_apps (id, host, created_at) VALUES (?,?,?)")
        .bind(&app.id)
        .bind(&app.host)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    for template in &app.templates {
        insert_template_in_tx(tx, &app.id, template).await?;
    }
    Ok(())
}

async fn insert_template_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    app_id: &str,
    template: &NewTemplate,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT INTO integration_app_templates (app_id, template_id, subject, intro, closing) VALUES (?,?,?,?,?)",
    )
    .bind(app_id)
    .bind(&template.id)
    .bind(&template.subject)
    .bind(&template.intro)
    .bind(&template.closing)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What replacing an app's host and templates left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaceAppOutcome {
    /// The host and templates are replaced; `created_at` is the
    /// row's original registration time, unchanged by the update.
    Replaced { created_at: String },
    /// No app with this id exists.
    NotFound,
    /// Another app already owns this host.
    DuplicateHost,
}

/// Replace an app's host and templates wholesale. A template the
/// new list omits is gone: keys scoped to it stop authenticating.
/// The existence and duplicate-host checks run inside the same
/// `BEGIN IMMEDIATE` transaction as the writes.
pub async fn replace_app(
    pool: &SqlitePool,
    id: &str,
    host: &str,
    templates: &[NewTemplate],
    _now: &str,
) -> Result<ReplaceAppOutcome, SqlxError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let created_at: Option<String> =
        sqlx::query_scalar("SELECT created_at FROM integration_apps WHERE id=?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(created_at) = created_at else {
        return Ok(ReplaceAppOutcome::NotFound);
    };
    let host_taken: Option<String> =
        sqlx::query_scalar("SELECT id FROM integration_apps WHERE host=? AND id<>?")
            .bind(host)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if host_taken.is_some() {
        return Ok(ReplaceAppOutcome::DuplicateHost);
    }
    sqlx::query("UPDATE integration_apps SET host=? WHERE id=?")
        .bind(host)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM integration_app_templates WHERE app_id=?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for template in templates {
        insert_template_in_tx(&mut tx, id, template).await?;
    }
    tx.commit().await?;
    Ok(ReplaceAppOutcome::Replaced { created_at })
}

/// What deleting an app left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteAppOutcome {
    /// The app is gone; its templates went with it (cascade).
    Deleted,
    /// No app with this id exists.
    NotFound,
    /// A live key still exists for the app: revoke the keys first.
    HasActiveKeys,
}

/// Delete an app. Refused while any key for the app is still live
/// (status `active` and not expired): deleting under a live key
/// would leave a key that authenticates against nothing. The
/// existence check, the live-key count, and the delete run inside
/// one `BEGIN IMMEDIATE` transaction, so a key minted between the
/// count and the delete cannot slip through: the mint's own
/// transaction (see `insert_key_if_app_exists`) serializes behind
/// this one, and whichever commits first wins.
pub async fn delete_app(
    pool: &SqlitePool,
    id: &str,
    now: &str,
) -> Result<DeleteAppOutcome, SqlxError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM integration_apps WHERE id=?")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Ok(DeleteAppOutcome::NotFound);
    }
    let active_keys: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM integration_keys WHERE app_id=? AND status='active' AND (expires_at IS NULL OR expires_at>?)",
    )
    .bind(id)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if active_keys > 0 {
        return Ok(DeleteAppOutcome::HasActiveKeys);
    }
    sqlx::query("DELETE FROM integration_apps WHERE id=?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(DeleteAppOutcome::Deleted)
}

/// A key to mint: the token was already generated and hashed by
/// the caller, the limits and scopes already validated against a
/// registry snapshot. Only the app's existence is still open, and
/// the repository decides that inside the mint transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    pub key_id: String,
    pub app_id: String,
    pub token_hash: String,
    pub scopes_json: String,
    pub created_at: String,
    pub expires_at: String,
    pub daily_limit: i64,
}

/// Mint a key for an app, closing the mint-vs-delete race: the
/// INSERT runs inside `BEGIN IMMEDIATE` and only inserts when the
/// app row still exists at that moment
/// (`INSERT ... SELECT ... WHERE EXISTS`). The delete transaction
/// (see `delete_app`) holds the same write lock, so the two
/// serialize: whichever commits first wins, and the loser sees the
/// winner's effect. Returns `true` when the row was inserted,
/// `false` when the app is gone (the caller answers
/// `unsupported_app`). The caller already validated limits and
/// scopes against a registry snapshot and minted the token; only
/// the existence guard lives here, because only the database can
/// answer it atomically.
///
/// Note the scope check still runs against the snapshot, so a key
/// can be minted for a template removed between the snapshot and
/// this insert. That fails closed: the send path checks scopes
/// against the live registry, so such a key cannot send.
pub async fn insert_key_if_app_exists(pool: &SqlitePool, key: &NewKey) -> Result<bool, SqlxError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let inserted = sqlx::query(
        "INSERT INTO integration_keys (key_id,app_id,token_hash,scopes_json,created_at,expires_at,daily_send_limit) \
         SELECT ?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM integration_apps WHERE id=?)",
    )
    .bind(&key.key_id)
    .bind(&key.app_id)
    .bind(&key.token_hash)
    .bind(&key.scopes_json)
    .bind(&key.created_at)
    .bind(&key.expires_at)
    .bind(key.daily_limit)
    .bind(&key.app_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(inserted == 1)
}

/// Load one key's owning app and status, for the revoke decision.
/// `None` when no such key exists.
pub async fn load_key(
    pool: &SqlitePool,
    key_id: &str,
) -> Result<Option<(String, String)>, SqlxError> {
    sqlx::query_as("SELECT app_id, status FROM integration_keys WHERE key_id=?")
        .bind(key_id)
        .fetch_optional(pool)
        .await
}

/// Revoke an active key. One conditional UPDATE, so two concurrent
/// revokes cannot both succeed: the second sees zero rows.
/// Returns `true` when the key was active and is now revoked.
pub async fn revoke_key(pool: &SqlitePool, key_id: &str, now: &str) -> Result<bool, SqlxError> {
    let result = sqlx::query(
        "UPDATE integration_keys SET status='revoked',revoked_at=? WHERE key_id=? AND status='active'",
    )
    .bind(now)
    .bind(key_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Read back a minted key's stored expiry and scopes, so the
/// response carries exactly what was stored, never a recomputed
/// copy. `None` when no such key exists.
pub async fn load_key_row(
    pool: &SqlitePool,
    key_id: &str,
) -> Result<Option<(String, String)>, SqlxError> {
    sqlx::query_as("SELECT expires_at, scopes_json FROM integration_keys WHERE key_id=?")
        .bind(key_id)
        .fetch_optional(pool)
        .await
}

/// Seed the app tables from a parsed registry. Idempotent: the
/// inserts ignore rows that are already there, so two processes
/// starting against the same empty registry cannot panic on a PK
/// collision (see `seed_registry` in the API layer, which only
/// calls this when the registry reads empty). The caller passes
/// the apps it parsed; when two seeds race with different env
/// values the first committer wins and the second one's apps are
/// silently dropped, which is why the seed runs once at first
/// boot and never again.
pub async fn seed_apps(pool: &SqlitePool, apps: &[NewApp], now: &str) -> Result<(), SqlxError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    for app in apps {
        sqlx::query("INSERT OR IGNORE INTO integration_apps (id, host, created_at) VALUES (?,?,?)")
            .bind(&app.id)
            .bind(&app.host)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        for template in &app.templates {
            sqlx::query(
                "INSERT OR IGNORE INTO integration_app_templates (app_id, template_id, subject, intro, closing) VALUES (?,?,?,?,?)",
            )
            .bind(&app.id)
            .bind(&template.id)
            .bind(&template.subject)
            .bind(&template.intro)
            .bind(&template.closing)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_app(id: &str, host: &str) -> NewApp {
        NewApp {
            id: id.to_string(),
            host: host.to_string(),
            templates: vec![NewTemplate {
                id: "auth.verify".to_string(),
                subject: "Verify".to_string(),
                intro: "Verify.".to_string(),
                closing: "Ignore.".to_string(),
            }],
        }
    }

    async fn seed_alpha(pool: &SqlitePool) {
        insert_app(
            pool,
            &new_app("alpha", "alpha.example.com"),
            "2026-01-01T00:00:00+00:00",
        )
        .await
        .unwrap();
    }

    fn new_key(key_id: &str, app_id: &str, expires_at: &str) -> NewKey {
        NewKey {
            key_id: key_id.to_string(),
            app_id: app_id.to_string(),
            // Distinct per key id: token_hash is UNIQUE, so two keys
            // in one test must not share the hash.
            token_hash: key_id.repeat(2),
            scopes_json: "[\"email:template:auth.verify\"]".to_string(),
            created_at: "2026-01-01T00:00:00+00:00".to_string(),
            expires_at: expires_at.to_string(),
            daily_limit: 100,
        }
    }

    async fn count_keys(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM integration_keys")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn insert_app_reports_duplicates() {
        let pool = crate::init_pool("sqlite::memory:").await.unwrap();
        assert_eq!(
            insert_app(
                &pool,
                &new_app("alpha", "alpha.example.com"),
                "2026-01-01T00:00:00+00:00"
            )
            .await
            .unwrap(),
            InsertAppOutcome::Inserted
        );
        assert_eq!(
            insert_app(
                &pool,
                &new_app("alpha", "other.example.com"),
                "2026-01-01T00:00:00+00:00"
            )
            .await
            .unwrap(),
            InsertAppOutcome::DuplicateId
        );
        assert_eq!(
            insert_app(
                &pool,
                &new_app("beta", "alpha.example.com"),
                "2026-01-01T00:00:00+00:00"
            )
            .await
            .unwrap(),
            InsertAppOutcome::DuplicateHost
        );
        let loaded = load_apps(&pool).await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "alpha");
        assert_eq!(loaded[0].templates.len(), 1);
        assert_eq!(loaded[0].templates[0].id, "auth.verify");
    }

    #[tokio::test]
    async fn replace_app_replaces_host_and_templates() {
        let pool = crate::init_pool("sqlite::memory:").await.unwrap();
        seed_alpha(&pool).await;
        let replacement = vec![NewTemplate {
            id: "auth.recovery".to_string(),
            subject: "Recover".to_string(),
            intro: "Recover.".to_string(),
            closing: "Ignore.".to_string(),
        }];
        let outcome = replace_app(
            &pool,
            "alpha",
            "renamed.example.com",
            &replacement,
            "2026-01-02T00:00:00+00:00",
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            ReplaceAppOutcome::Replaced {
                created_at: "2026-01-01T00:00:00+00:00".to_string()
            }
        );
        let loaded = load_apps(&pool).await.unwrap();
        assert_eq!(loaded[0].host, "renamed.example.com");
        assert_eq!(loaded[0].templates.len(), 1);
        assert_eq!(loaded[0].templates[0].id, "auth.recovery");
        assert_eq!(
            replace_app(
                &pool,
                "nosuchapp",
                "x.example.com",
                &replacement,
                "2026-01-02T00:00:00+00:00"
            )
            .await
            .unwrap(),
            ReplaceAppOutcome::NotFound
        );
        insert_app(
            &pool,
            &new_app("beta", "beta.example.com"),
            "2026-01-01T00:00:00+00:00",
        )
        .await
        .unwrap();
        assert_eq!(
            replace_app(
                &pool,
                "alpha",
                "beta.example.com",
                &replacement,
                "2026-01-02T00:00:00+00:00"
            )
            .await
            .unwrap(),
            ReplaceAppOutcome::DuplicateHost
        );
    }

    #[tokio::test]
    async fn delete_app_refuses_live_keys_and_allows_expired_ones() {
        let pool = crate::init_pool("sqlite::memory:").await.unwrap();
        seed_alpha(&pool).await;
        assert_eq!(
            delete_app(&pool, "nosuchapp", "2026-01-01T00:00:00+00:00")
                .await
                .unwrap(),
            DeleteAppOutcome::NotFound
        );
        let inserted = insert_key_if_app_exists(
            &pool,
            &new_key(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "alpha",
                "2027-01-01T00:00:00+00:00",
            ),
        )
        .await
        .unwrap();
        assert!(inserted);
        assert_eq!(
            delete_app(&pool, "alpha", "2026-01-01T00:00:00+00:00")
                .await
                .unwrap(),
            DeleteAppOutcome::HasActiveKeys
        );
        assert!(revoke_key(
            &pool,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "2026-01-01T00:00:00+00:00"
        )
        .await
        .unwrap());
        assert_eq!(
            delete_app(&pool, "alpha", "2026-01-01T00:00:00+00:00")
                .await
                .unwrap(),
            DeleteAppOutcome::Deleted
        );
        assert!(load_apps(&pool).await.unwrap().is_empty());
        // An expired key does not block: the row stays `active` in
        // the table, but its expiry is past.
        seed_alpha(&pool).await;
        let inserted = insert_key_if_app_exists(
            &pool,
            &new_key(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "alpha",
                "2026-01-02T00:00:00+00:00",
            ),
        )
        .await
        .unwrap();
        assert!(inserted);
        assert_eq!(
            delete_app(&pool, "alpha", "2026-01-03T00:00:00+00:00")
                .await
                .unwrap(),
            DeleteAppOutcome::Deleted
        );
    }

    #[tokio::test]
    async fn insert_key_refuses_a_missing_app() {
        let pool = crate::init_pool("sqlite::memory:").await.unwrap();
        let inserted = insert_key_if_app_exists(
            &pool,
            &new_key(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "nosuchapp",
                "2027-01-01T00:00:00+00:00",
            ),
        )
        .await
        .unwrap();
        assert!(!inserted);
        assert_eq!(count_keys(&pool).await, 0);
    }

    #[tokio::test]
    async fn revoke_key_is_conditional() {
        let pool = crate::init_pool("sqlite::memory:").await.unwrap();
        seed_alpha(&pool).await;
        assert!(insert_key_if_app_exists(
            &pool,
            &new_key(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "alpha",
                "2027-01-01T00:00:00+00:00",
            ),
        )
        .await
        .unwrap());
        assert!(revoke_key(
            &pool,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "2026-01-01T00:00:00+00:00"
        )
        .await
        .unwrap());
        assert!(!revoke_key(
            &pool,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "2026-01-01T00:00:00+00:00"
        )
        .await
        .unwrap());
        assert!(!revoke_key(
            &pool,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "2026-01-01T00:00:00+00:00"
        )
        .await
        .unwrap());
    }

    #[tokio::test]
    async fn seed_apps_is_idempotent() {
        let pool = crate::init_pool("sqlite::memory:").await.unwrap();
        let apps = vec![new_app("alpha", "alpha.example.com")];
        seed_apps(&pool, &apps, "2026-01-01T00:00:00+00:00")
            .await
            .unwrap();
        // A second seed with the same apps changes nothing and
        // errors nothing: the concurrent-first-boot collision the
        // idempotence exists for.
        seed_apps(&pool, &apps, "2026-01-01T00:00:00+00:00")
            .await
            .unwrap();
        let loaded = load_apps(&pool).await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].templates.len(), 1);
    }

    /// The mint-vs-delete race, deterministically: the deleter holds
    /// a `BEGIN IMMEDIATE` transaction with the app already deleted
    /// inside it, the mint runs on a second pool and blocks on the
    /// write lock, the deleter commits, and only then does the mint
    /// proceed. Its `EXISTS` guard must see the post-commit state
    /// (no app) and refuse, leaving no orphan key behind. The
    /// rollback control proves the guard reads committed state, not
    /// a stale snapshot: when the deleter rolls back instead, the
    /// same mint succeeds.
    async fn mint_behind_delete_tx(commit: bool) -> bool {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("iris-mint-race-{nanos}.db"));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let pool_a = crate::init_pool(&url).await.unwrap();
        let pool_b = crate::init_pool(&url).await.unwrap();
        seed_alpha(&pool_a).await;
        let mut tx = pool_a.begin_with("BEGIN IMMEDIATE").await.unwrap();
        sqlx::query("DELETE FROM integration_apps WHERE id=?")
            .bind("alpha")
            .execute(&mut *tx)
            .await
            .unwrap();
        let pool_b2 = pool_b.clone();
        let mint = tokio::spawn(async move {
            insert_key_if_app_exists(
                &pool_b2,
                &new_key(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "alpha",
                    "2027-01-01T00:00:00+00:00",
                ),
            )
            .await
            .unwrap()
        });
        // Give the mint time to reach the blocked INSERT before the
        // deleter resolves: either order still ends at the same
        // answer, but the sleep makes the blocked-behind-the-tx
        // interleaving the one actually exercised.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let inserted = mint.await.unwrap();
        let keys = count_keys(&pool_a).await;
        pool_a.close().await;
        pool_b.close().await;
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        assert_eq!(keys, if inserted { 1 } else { 0 });
        inserted
    }

    #[tokio::test]
    async fn mint_blocked_behind_a_delete_is_refused() {
        assert!(!mint_behind_delete_tx(true).await);
    }

    #[tokio::test]
    async fn mint_blocked_behind_a_rolled_back_delete_succeeds() {
        assert!(mint_behind_delete_tx(false).await);
    }
}
