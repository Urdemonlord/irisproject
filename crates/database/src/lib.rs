use anyhow::Result;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool};
use std::str::FromStr;
use std::time::Duration;

pub mod admin;
pub mod cleanup;
pub mod company;
pub mod contacts;
pub mod dmarc;
pub mod domains;
pub mod import;
pub mod integration;
pub mod mailbox;
pub mod sending;
pub mod session;
pub mod shared;
pub mod temp;
pub mod two_factor;

pub async fn init_pool(database_url: &str) -> Result<SqlitePool> {
    // WAL + busy timeout, applied to every pooled connection:
    // - journal_mode=WAL: readers no longer block the single writer (and
    //   vice versa), so concurrent API requests stop failing with
    //   "database is locked" under the previous DELETE journal mode.
    //   WAL is persistent per database file; for `sqlite::memory:` test
    //   databases SQLite keeps the MEMORY journal mode instead, so the
    //   in-memory tests elsewhere are unaffected.
    // - busy_timeout=5s: a contended writer waits up to 5 seconds for the
    //   lock instead of failing immediately. 5s is also sqlx's default;
    //   it is pinned explicitly here so a sqlx upgrade cannot silently
    //   change it, and 5s bounds how long a request can stall on a lock.
    // No pool sizing is set on purpose: SqlitePool::connect_with keeps
    // sqlx's default (max 10 connections). SQLite serialises writers no
    // matter how large the pool is, so a larger pool would only add lock
    // contention on this single-instance, low-traffic API; WAL already
    // lets readers run concurrently with the writer.
    let opts = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePool::connect_with(opts).await?;
    run_migrations(&pool).await?;
    Ok(pool)
}

/// One `foreign_key_check` row plus a stable identity for the
/// violating child row: its primary-key values and the foreign-key
/// values that dangle. The rowid alone is not stable across a table
/// rebuild (migration 016 copies `mail_aliases` without preserving
/// rowids), so an unchanged pre-existing orphan could look new
/// after the copy. Identity is `None` when it cannot be resolved
/// (no rowid, missing row); matching then falls back to the raw
/// tuple, which is also how baselines stored by older builds
/// (plain tuples, no identity) are read back.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FkViolation {
    table: String,
    rowid: Option<i64>,
    parent: String,
    fk_id: i64,
    identity: Option<String>,
}

impl FkViolation {
    /// Same pre-existing damage, allowing the rowid to have moved
    /// during a rebuild. A different child row, or the same child
    /// row now dangling on a different referenced value, does not
    /// match: both are new damage.
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "table": self.table,
            "rowid": self.rowid,
            "parent": self.parent,
            "fk_id": self.fk_id,
            "identity": self.identity,
        })
    }

    fn same_damage(&self, other: &FkViolation) -> bool {
        if self.table != other.table || self.parent != other.parent || self.fk_id != other.fk_id {
            return false;
        }
        match (&self.identity, &other.identity) {
            (Some(a), Some(b)) => a == b,
            _ => self.rowid == other.rowid,
        }
    }
}

/// Parse a stored baseline. Current builds store objects; the first
/// guard build stored plain `[table, rowid, parent, fk_id]` tuples.
/// A tuple baseline keeps matching by tuple, exactly as it did when
/// it was written.
fn parse_fk_baseline(json: &str) -> Result<Vec<FkViolation>, serde_json::Error> {
    let values: Vec<serde_json::Value> = serde_json::from_str(json)?;
    values
        .into_iter()
        .map(|v| {
            if v.is_array() {
                let (table, rowid, parent, fk_id): (String, Option<i64>, String, i64) =
                    serde_json::from_value(v)?;
                Ok(FkViolation {
                    table,
                    rowid,
                    parent,
                    fk_id,
                    identity: None,
                })
            } else {
                let get = |key: &str| {
                    v.get(key).cloned().ok_or_else(|| {
                        serde_json::from_value::<String>(serde_json::Value::Null).unwrap_err()
                    })
                };
                Ok(FkViolation {
                    table: serde_json::from_value(get("table")?)?,
                    rowid: serde_json::from_value(get("rowid")?)?,
                    parent: serde_json::from_value(get("parent")?)?,
                    fk_id: serde_json::from_value(get("fk_id")?)?,
                    identity: serde_json::from_value(get("identity")?)?,
                })
            }
        })
        .collect()
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Resolve the stable identity of one violating row, or `None` when
/// it cannot be read. Values are captured as (column, typeof, text)
/// so integers and text cannot collide.
async fn fk_violation_identity(
    conn: &mut sqlx::sqlite::SqliteConnection,
    table: &str,
    rowid: Option<i64>,
    fk_id: i64,
) -> Result<Option<String>> {
    let Some(rowid) = rowid else {
        return Ok(None);
    };
    use sqlx::Row;
    let mut fk_cols: Vec<(i64, String)> =
        sqlx::query(&format!("PRAGMA foreign_key_list({})", quote_ident(table)))
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .filter(|r| r.try_get::<i64, _>("id").unwrap_or(-1) == fk_id)
            .filter_map(|r| {
                Some((
                    r.try_get::<i64, _>("seq").ok()?,
                    r.try_get::<String, _>("from").ok()?,
                ))
            })
            .collect();
    if fk_cols.is_empty() {
        return Ok(None);
    }
    fk_cols.sort_by_key(|r| r.0);
    let mut pk_cols: Vec<(i64, String)> =
        sqlx::query(&format!("PRAGMA table_info({})", quote_ident(table)))
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .filter_map(|r| {
                let pk = r.try_get::<i64, _>("pk").ok()?;
                (pk > 0).then(|| Some((pk, r.try_get::<String, _>("name").ok()?)))?
            })
            .collect();
    pk_cols.sort();
    let mut cols: Vec<String> = pk_cols.into_iter().map(|(_, name)| name).collect();
    for (_, from) in &fk_cols {
        if !cols.contains(from) {
            cols.push(from.clone());
        }
    }
    let select = cols
        .iter()
        .map(|c| format!("CAST({0} AS TEXT), typeof({0})", quote_ident(c)))
        .collect::<Vec<_>>()
        .join(", ");
    let row = sqlx::query(&format!(
        "SELECT {select} FROM {} WHERE rowid = ?",
        quote_ident(table)
    ))
    .bind(rowid)
    .fetch_optional(&mut *conn)
    .await?
    .map(|row| {
        (0..cols.len() * 2)
            .map(|i| row.try_get::<Option<String>, _>(i).ok().flatten())
            .collect::<Vec<Option<String>>>()
    });
    let Some(values) = row else {
        return Ok(None);
    };
    let identity: Vec<(&String, Option<&String>, Option<&String>)> = cols
        .iter()
        .enumerate()
        .map(|(i, col)| {
            (
                col,
                values.get(i * 2 + 1).and_then(|v| v.as_ref()),
                values.get(i * 2).and_then(|v| v.as_ref()),
            )
        })
        .collect();
    Ok(Some(serde_json::to_string(&identity)?))
}

async fn foreign_key_violations(
    conn: &mut sqlx::sqlite::SqliteConnection,
) -> Result<Vec<FkViolation>> {
    let rows: Vec<(String, Option<i64>, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut *conn)
        .await?;
    let mut violations = Vec::with_capacity(rows.len());
    for (table, rowid, parent, fk_id) in rows {
        let identity = fk_violation_identity(conn, &table, rowid, fk_id).await?;
        violations.push(FkViolation {
            table,
            rowid,
            parent,
            fk_id,
            identity,
        });
    }
    violations.sort();
    Ok(violations)
}

/// True when the migrator still has a version the database has not
/// applied. A missing `_sqlx_migrations` table means nothing has
/// been applied yet.
async fn has_pending_migrations(
    conn: &mut sqlx::sqlite::SqliteConnection,
    migrator: &sqlx::migrate::Migrator,
) -> Result<bool> {
    let table: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='_sqlx_migrations'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    if table.is_none() {
        return Ok(migrator.iter().next().is_some());
    }
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(&mut *conn)
        .await?;
    Ok(migrator.iter().any(|m| !applied.contains(&m.version)))
}

/// Persistent guard state for the migration FK check.
///
/// The baseline (violations present before the first pending
/// migration runs) is stored in a dedicated table *before* the
/// migrator starts, and the row is deleted only after the migrator
/// finishes and `foreign_key_check` shows no violation beyond that
/// baseline. The row's presence is the failure marker:
///
/// - A migration that introduces an orphan commits and is recorded
///   in `_sqlx_migrations`, so the next startup has nothing pending.
///   The guard row still fails that startup, and every later one,
///   until the orphan is repaired. A restart alone never clears it.
/// - A partial run (one migration commits an orphan, the next one
///   fails) keeps the original baseline, so the orphan cannot become
///   the accepted baseline on the following startup.
/// - An install whose migrations were all applied before this guard
///   existed has no row and nothing pending, so a pre-existing
///   orphan does not brick it. The baseline is first captured when
///   a later upgrade actually has migrations pending.
///
/// A dedicated table, not `app_settings`: `app_settings` only exists
/// after migration 001, so it cannot hold state for a fresh or very
/// old database before the migrator runs. This table has no foreign
/// keys of its own and no migration rebuilds or drops it, so table
/// rebuilds (016, 017) cannot lose it.
async fn fk_guard_baseline(
    conn: &mut sqlx::sqlite::SqliteConnection,
    pending: bool,
) -> Result<Option<Vec<FkViolation>>> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS iris_migration_fk_guard (\
             id INTEGER PRIMARY KEY CHECK (id = 1), \
             baseline_json TEXT NOT NULL, \
             created_at TEXT NOT NULL DEFAULT (datetime('now')))",
    )
    .execute(&mut *conn)
    .await?;
    // Capture-and-store under BEGIN IMMEDIATE so two startups cannot
    // store different baselines for the same upgrade.
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
    let result = async {
        let stored: Option<String> =
            sqlx::query_scalar("SELECT baseline_json FROM iris_migration_fk_guard WHERE id = 1")
                .fetch_optional(&mut *conn)
                .await?;
        if let Some(json) = stored {
            // A corrupt baseline fails startup and keeps the guard;
            // it is never silently reset.
            let baseline: Vec<FkViolation> = parse_fk_baseline(&json).map_err(|e| {
                anyhow::anyhow!(
                    "iris_migration_fk_guard baseline is unreadable ({e}); \
                     restore the pre-upgrade backup, see README, \
                     Upgrading and foreign-key repair"
                )
            })?;
            return Ok::<_, anyhow::Error>(Some(baseline));
        }
        if !pending {
            return Ok(None);
        }
        let baseline = foreign_key_violations(&mut *conn).await?;
        sqlx::query("INSERT INTO iris_migration_fk_guard (id, baseline_json) VALUES (1, ?)")
            .bind(serde_json::to_string(
                &baseline
                    .iter()
                    .map(FkViolation::to_json)
                    .collect::<Vec<_>>(),
            )?)
            .execute(&mut *conn)
            .await?;
        Ok(Some(baseline))
    }
    .await;
    match result {
        Ok(baseline) => {
            sqlx::query("COMMIT").execute(&mut *conn).await?;
            Ok(baseline)
        }
        Err(e) => {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            Err(e)
        }
    }
}

/// Run pending migrations on one dedicated connection with
/// foreign-key enforcement off, then prove the migrations did not
/// create new referential damage.
///
/// Why off: migration 017 rebuilds the parent table `app_users`
/// (SQLite cannot alter a CHECK constraint in place). With FK
/// enforcement on, dropping the old parent cascade-deletes every
/// child row. `PRAGMA foreign_keys` is a no-op inside a transaction
/// and the sqlx migrator wraps each migration in one, so the pragma
/// must be set on the connection before the migrator starts, and the
/// migrator must run on that same connection. This is SQLite's
/// documented table-rebuild procedure.
///
/// The check compares against the persisted pre-migration baseline
/// (see `fk_guard_baseline`): a violation that already existed
/// before the upgrade does not brick restarts, while a violation
/// the migration itself introduces fails startup loudly and keeps
/// failing until repaired. Enforcement is restored before the
/// connection returns to the pool, including on the error path.
async fn run_migrations(pool: &SqlitePool) -> Result<()> {
    run_migrations_with(pool, &sqlx::migrate!("../../migrations")).await
}

async fn run_migrations_with(pool: &SqlitePool, migrator: &sqlx::migrate::Migrator) -> Result<()> {
    let mut conn = pool.acquire().await?;
    sqlx::query("PRAGMA foreign_keys=OFF")
        .execute(&mut *conn)
        .await?;
    let result = async {
        let pending = has_pending_migrations(&mut conn, migrator).await?;
        let baseline = fk_guard_baseline(&mut conn, pending).await?;
        // On migrator error the guard row stays, so the next startup
        // resumes against the original baseline instead of treating
        // whatever the partial run left behind as pre-existing.
        migrator.run(&mut *conn).await?;
        if let Some(baseline) = baseline {
            let mut remaining = baseline;
            let mut introduced = Vec::new();
            for violation in foreign_key_violations(&mut conn).await? {
                if let Some(pos) = remaining.iter().position(|v| v.same_damage(&violation)) {
                    remaining.remove(pos);
                } else {
                    introduced.push(violation);
                }
            }
            if !introduced.is_empty() {
                anyhow::bail!(
                    "foreign_key_check failed after migrations: {} new violation(s), first in table {}. \
                     Startup will keep failing until the orphan rows are repaired; \
                     stop IRIS, restore the pre-upgrade backup or repair the orphans, then restart. \
                     Do not delete the iris_migration_fk_guard row by hand; \
                     see README, Upgrading and foreign-key repair",
                    introduced.len(),
                    introduced[0].table
                );
            }
            // Clean against the baseline: only now may the guard go.
            sqlx::query("DELETE FROM iris_migration_fk_guard WHERE id = 1")
                .execute(&mut *conn)
                .await?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    // Restore enforcement even when migrations failed: the connection
    // goes back to the pool either way.
    let restore = sqlx::query("PRAGMA foreign_keys=ON")
        .execute(&mut *conn)
        .await;
    result?;
    restore?;
    Ok(())
}

/// Every migration this binary knows, as (version, checksum) pairs
/// in version order. Backup validation uses it to refuse a database
/// migrated by a newer binary, or one whose recorded migration
/// checksums do not match the migrations shipped here.
pub fn known_migrations() -> Vec<(i64, Vec<u8>)> {
    sqlx::migrate!("../../migrations")
        .iter()
        .map(|m| (m.version, m.checksum.to_vec()))
        .collect()
}

/// The schema objects a database migrated through the first
/// `applied` shipped migrations must carry, as `(type, name,
/// tbl_name, sql)` rows from `sqlite_master`. Built by running
/// exactly those migrations into a throwaway in-memory database,
/// guard table included, so backup validation can compare a
/// restore file's schema against the real thing instead of an
/// allowlist of names: an expression index, generated column or
/// CHECK constraint planted under a legitimate IRIS name changes
/// the stored SQL and is caught. One connection only, because an
/// in-memory database lives per connection.
///
/// The migration SQL is executed directly instead of through
/// the sqlx migrator: `Migrator::run` over a borrowed migrator
/// is not `Send` for every lifetime (sqlx `Acquire` HRTB), and
/// backup handlers must be. The `_sqlx_migrations` DDL below is
/// sqlx 0.8's own; the backup download test inspects a real
/// migrated database against this schema, so a sqlx upgrade
/// that changes that DDL fails there first.
pub async fn expected_schema_objects(
    applied: usize,
) -> Result<Vec<(String, String, String, Option<String>)>> {
    let shipped = sqlx::migrate!("../../migrations");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(false))
        .await?;
    let result = async {
        sqlx::query(
            r#"
CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
);
                "#,
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS iris_migration_fk_guard (\
                 id INTEGER PRIMARY KEY CHECK (id = 1), \
                 baseline_json TEXT NOT NULL, \
                 created_at TEXT NOT NULL DEFAULT (datetime('now')))",
        )
        .execute(&pool)
        .await?;
        for migration in shipped.iter().take(applied) {
            // Table rebuilds need enforcement off, as in
            // run_migrations_with; a migration may turn it back
            // on (001 does), so reset it before each one.
            sqlx::query("PRAGMA foreign_keys=OFF")
                .execute(&pool)
                .await?;
            sqlx::raw_sql(&migration.sql).execute(&pool).await?;
        }
        let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name",
        )
        .fetch_all(&pool)
        .await?;
        Ok::<_, anyhow::Error>(rows)
    }
    .await;
    pool.close().await;
    result
}

pub async fn health_check(pool: &SqlitePool) -> Result<()> {
    let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Proves the connection config above actually lands on a file-backed
    // database (in-memory databases always report journal_mode=memory,
    // so this test needs a real temp file).
    #[tokio::test]
    async fn pool_uses_wal_and_busy_timeout() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("iris-wal-test-{nanos}.db"));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let pool = init_pool(&url).await.unwrap();
        let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(journal_mode, "wal");
        let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(busy_timeout, 5000);
        pool.close().await;
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    // Migration 016: a mailbox delete must fail while alias rows
    // point at it (ON DELETE RESTRICT), instead of silently deleting
    // the alias rows the way 015's CASCADE did. The unlink handler
    // refuses such a mailbox with 409 first; this is the schema
    // backstop behind it. It checks the final schema only and does
    // not cover the 015 -> 016 rebuild; see
    // `aliases_rebuild_keeps_rows_and_indexes` for that.
    #[tokio::test]
    async fn aliases_mailbox_delete_is_restricted() {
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
        sqlx::query(
            "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
             VALUES ('al1','u1','mb1','sales@x.id','acct-me',1,'2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        // The mailbox delete fails while the alias row exists, and
        // the alias row survives the refused delete.
        let err = sqlx::query("DELETE FROM permanent_mailboxes WHERE id='mb1'")
            .execute(&pool)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, sqlx::Error::Database(d) if d.message().contains("FOREIGN KEY")),
            "expected a foreign key failure, got {err}"
        );
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_aliases WHERE id='al1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        // Once the alias row is gone the mailbox deletes, and the
        // rebuilt table really carries RESTRICT, not CASCADE.
        sqlx::query("DELETE FROM mail_aliases WHERE id='al1'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM permanent_mailboxes WHERE id='mb1'")
            .execute(&pool)
            .await
            .unwrap();
        let sql: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='mail_aliases'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(sql.contains("ON DELETE RESTRICT"), "{sql}");
    }

    // The 015 -> 016 rebuild itself, through the real migration
    // runner: migrations 001-015 first, a row written under 015,
    // then 016 on the same file. The row survives the rebuild with
    // its values intact, both indexes still exist, and the rebuilt
    // table carries RESTRICT, not CASCADE.
    #[tokio::test]
    async fn aliases_rebuild_keeps_rows_and_indexes() {
        // A temp dir holding copies of the migration files: the
        // embedded `migrate!` in `init_pool` always runs all of them,
        // so a partial run needs its own migrator over copies.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-rebuild-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        let copy_upto = |n: u32| {
            for entry in std::fs::read_dir(&src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                let num: u32 = name[..3].parse().unwrap_or(0);
                if num != 0 && num <= n {
                    std::fs::copy(entry.path(), dir.join(&name)).unwrap();
                }
            }
        };
        copy_upto(15);
        let db_path = dir.join("rebuild.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate::Migrator::new(dir.clone())
            .await
            .unwrap()
            .run(&pool)
            .await
            .unwrap();
        for q in [
            "INSERT INTO app_users (id,email,display_name,created_at,updated_at) \
             VALUES ('u1','me@x.id','me','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) \
             VALUES ('mb1','u1','me@x.id','acct-me','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
             VALUES ('al1','u1','mb1','sales@x.id','acct-me',0,'2026-01-01T00:00:00Z')",
        ] {
            sqlx::query(q).execute(&pool).await.unwrap();
        }
        copy_upto(16);
        sqlx::migrate::Migrator::new(dir.clone())
            .await
            .unwrap()
            .run(&pool)
            .await
            .unwrap();
        // The row survives with its values intact — seeded disabled,
        // so a rebuild that resets disabled aliases to enabled fails
        // this assertion instead of passing silently.
        let row: (String, String, String, String, String, i64, String) = sqlx::query_as(
            "SELECT id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at FROM mail_aliases WHERE id='al1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "al1".to_string(),
                "u1".to_string(),
                "mb1".to_string(),
                "sales@x.id".to_string(),
                "acct-me".to_string(),
                0,
                "2026-01-01T00:00:00Z".to_string()
            )
        );
        // The two named indexes survive the rebuild with their
        // indexed columns intact, not just their names.
        for (want, col) in [
            ("idx_mail_aliases_mailbox", "mailbox_id"),
            ("idx_mail_aliases_user", "user_id"),
        ] {
            let got: Vec<String> = sqlx::query_scalar(&format!(
                "SELECT name FROM pragma_index_info('{want}') ORDER BY seqno"
            ))
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(
                got,
                vec![col.to_string()],
                "index {want} columns changed: {got:?}"
            );
        }
        let sql: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='mail_aliases'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            sql.contains(
                "mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE RESTRICT"
            ),
            "{sql}"
        );
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Migration 020: the permanent_mailboxes rebuild keeps every
    // personal row and its FK children (labels, aliases), marks
    // rows personal, and adds mailbox_access + pending auth_email.
    #[tokio::test]
    async fn shared_mailboxes_migration_keeps_personal_rows_and_children() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-shared-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        let copy_upto = |n: u32| {
            for entry in std::fs::read_dir(&src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                let num: u32 = name[..3].parse().unwrap_or(0);
                if num != 0 && num <= n {
                    std::fs::copy(entry.path(), dir.join(&name)).unwrap();
                }
            }
        };
        copy_upto(18);
        let db_path = dir.join("shared.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate::Migrator::new(dir.clone())
            .await
            .unwrap()
            .run(&pool)
            .await
            .unwrap();
        for q in [
            "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
             VALUES ('u1','me@x.id','Me','member','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,quota_bytes,created_at,updated_at) \
             VALUES ('mb1','u1','me@x.id','acct-me','active',4096,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO mailbox_labels (mailbox_id,name,created_at) \
             VALUES ('mb1','Work','2026-01-01T00:00:00Z')",
            "INSERT INTO mail_aliases (id,user_id,mailbox_id,address,stalwart_account_id,enabled,created_at) \
             VALUES ('al1','u1','mb1','sales@x.id','acct-me',1,'2026-01-01T00:00:00Z')",
        ] {
            sqlx::query(q).execute(&pool).await.unwrap();
        }
        copy_upto(20);
        // The real runner: FK off during, guard after.
        run_migrations_with(
            &pool,
            &sqlx::migrate::Migrator::new(dir.clone()).await.unwrap(),
        )
        .await
        .unwrap();
        let row: (Option<String>, String, String, i64) = sqlx::query_as(
            "SELECT user_id, kind, display_name, quota_bytes \
             FROM permanent_mailboxes WHERE id='mb1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                Some("u1".to_string()),
                "personal".to_string(),
                String::new(),
                4096
            )
        );
        for (table, want) in [
            ("mailbox_labels", 1i64),
            ("mail_aliases", 1),
            ("mailbox_access", 0),
        ] {
            let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(n, want, "{table}");
        }
        // auth_email exists and old pending rows read NULL.
        let cols: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('pending_sends')")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(cols.iter().any(|c| c == "auth_email"), "{cols:?}");
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Migration 017: legacy roles become company roles (`user` ->
    // `member`, `admin` stays `admin`), the check constraint accepts
    // exactly owner/admin/member, new rows default to member, and
    // child rows that reference app_users survive the parent rebuild.
    #[tokio::test]
    async fn company_roles_migration_maps_legacy_roles_and_keeps_children() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-roles-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
        let copy_upto = |n: u32| {
            for entry in std::fs::read_dir(&src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                let num: u32 = name[..3].parse().unwrap_or(0);
                if num != 0 && num <= n {
                    std::fs::copy(entry.path(), dir.join(&name)).unwrap();
                }
            }
        };
        copy_upto(16);
        let db_path = dir.join("roles.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        sqlx::migrate::Migrator::new(dir.clone())
            .await
            .unwrap()
            .run(&pool)
            .await
            .unwrap();
        for q in [
            "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
             VALUES ('u-member','member@x.id','Member','user','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
             VALUES ('u-admin','admin@x.id','Admin','admin','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) \
             VALUES ('mb1','u-member','member@x.id','acct-member','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) \
             VALUES ('s1','u-member','hash-s1','2027-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        ] {
            sqlx::query(q).execute(&pool).await.unwrap();
        }
        copy_upto(17);
        // Run 017 through the production entry point: init_pool owns
        // the migration connection setup the parent-table rebuild
        // needs. The embedded migrator reads the real migrations
        // directory, so this also proves the shipped file applies.
        pool.close().await;
        let pool = init_pool(&url).await.unwrap();
        let roles: Vec<(String, String)> =
            sqlx::query_as("SELECT id, role FROM app_users ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            roles,
            vec![
                ("u-admin".to_string(), "admin".to_string()),
                ("u-member".to_string(), "member".to_string()),
            ]
        );
        let children: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM permanent_mailboxes WHERE id='mb1') + \
                    (SELECT COUNT(*) FROM auth_sessions WHERE id='s1')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(children, 2, "child rows must survive the rebuild");
        // Default role is member; owner is accepted; anything else,
        // including the legacy `user`, is rejected by the schema.
        sqlx::query(
            "INSERT INTO app_users (id,email,display_name,created_at,updated_at) \
             VALUES ('u-new','new@x.id','New','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let default_role: String =
            sqlx::query_scalar("SELECT role FROM app_users WHERE id='u-new'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(default_role, "member");
        sqlx::query("UPDATE app_users SET role='owner' WHERE id='u-admin'")
            .execute(&pool)
            .await
            .unwrap();
        for bad in ["user", "root", ""] {
            let err = sqlx::query("UPDATE app_users SET role=? WHERE id='u-new'")
                .bind(bad)
                .execute(&pool)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, sqlx::Error::Database(d) if d.message().contains("CHECK")),
                "role {bad:?} must be rejected, got {err}"
            );
        }
        let fk: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(fk.is_empty(), "foreign_key_check rows: {fk:?}");
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn startup_without_pending_migrations_tolerates_preexisting_orphan() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("iris-orphan-test-{nanos}.db"));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let pool = init_pool(&url).await.unwrap();
        pool.close().await;
        let raw = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .foreign_keys(false),
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) \
             VALUES ('orphan','missing-user','hash','2027-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&raw)
        .await
        .unwrap();
        raw.close().await;
        let pool = init_pool(&url)
            .await
            .expect("old orphan must not brick restart");
        pool.close().await;
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
    #[tokio::test]
    async fn migration_introducing_fk_violation_fails_startup() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-fk-migration-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("001_parent_child.sql"),
            "CREATE TABLE parent (id TEXT PRIMARY KEY); \
             CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id));",
        ).unwrap();
        let db_path = dir.join("fk.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator).await.unwrap();
        std::fs::write(
            dir.join("002_orphan.sql"),
            "INSERT INTO child (id,parent_id) VALUES ('c1','missing');",
        )
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        let err = run_migrations_with(&pool, &migrator)
            .await
            .expect_err("migration-created orphan must fail");
        assert!(err.to_string().contains("new violation"), "{err}");
        // The migration is now recorded as applied, so a restart has
        // nothing pending. The failure must still repeat: the guard
        // state, not the pending list, carries the failure across
        // restarts (systemd Restart=on-failure would otherwise boot
        // straight past the damage on the second try).
        let err = run_migrations_with(&pool, &migrator)
            .await
            .expect_err("restart after FK failure must fail again");
        assert!(err.to_string().contains("new violation"), "{err}");
        // Repair the orphan; the next startup is clean and the guard
        // state is gone.
        sqlx::query("DELETE FROM child WHERE id='c1'")
            .execute(&pool)
            .await
            .unwrap();
        run_migrations_with(&pool, &migrator)
            .await
            .expect("startup after repair must succeed");
        let guard_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iris_migration_fk_guard")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(guard_rows, 0, "guard state must clear after repair");
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Partial migration: the first pending migration creates an
    // orphan and commits, the second fails. On the next startup the
    // orphan must not become the accepted baseline; once the second
    // migration is fixed and applies, the orphan still fails startup
    // until repaired.
    #[tokio::test]
    async fn partial_migration_orphan_never_becomes_baseline() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-fk-partial-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("001_parent_child.sql"),
            "CREATE TABLE parent (id TEXT PRIMARY KEY); \
             CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id));",
        )
        .unwrap();
        let db_path = dir.join("fk.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator).await.unwrap();
        std::fs::write(
            dir.join("002_orphan.sql"),
            "INSERT INTO child (id,parent_id) VALUES ('c1','missing');",
        )
        .unwrap();
        std::fs::write(
            dir.join("003_broken.sql"),
            "INSERT INTO no_such_table (id) VALUES ('x');",
        )
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator)
            .await
            .expect_err("broken third migration must fail startup");
        // Fix the broken migration (it was never recorded, so its
        // contents may change) and restart: 003 applies, but the
        // orphan from 002 is still measured against the baseline
        // captured before 002 ran.
        std::fs::write(dir.join("003_broken.sql"), "SELECT 1;").unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        let err = run_migrations_with(&pool, &migrator)
            .await
            .expect_err("orphan from partial migration must still fail");
        assert!(err.to_string().contains("new violation"), "{err}");
        sqlx::query("DELETE FROM child WHERE id='c1'")
            .execute(&pool)
            .await
            .unwrap();
        run_migrations_with(&pool, &migrator)
            .await
            .expect("startup after repair must succeed");
        let guard_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iris_migration_fk_guard")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(guard_rows, 0);
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // An orphan that already exists before a pending migration is
    // baseline, not damage: the migration applies, startup succeeds,
    // and no guard state is left behind.
    #[tokio::test]
    async fn preexisting_orphan_before_pending_migration_is_tolerated() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-fk-baseline-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("001_parent_child.sql"),
            "CREATE TABLE parent (id TEXT PRIMARY KEY); \
             CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id));",
        )
        .unwrap();
        let db_path = dir.join("fk.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        sqlx::query("PRAGMA foreign_keys=OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("INSERT INTO child (id,parent_id) VALUES ('old','missing')")
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("PRAGMA foreign_keys=ON")
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        std::fs::write(
            dir.join("002_noop.sql"),
            "CREATE TABLE extra (id TEXT PRIMARY KEY);",
        )
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator)
            .await
            .expect("pre-existing orphan must not block the upgrade");
        let guard_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iris_migration_fk_guard")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(guard_rows, 0, "clean upgrade leaves no guard state");
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A table rebuild (migration 016 shape) copies rows without
    // preserving rowids. An orphan that existed before the rebuild
    // is still the same orphan afterwards, even when a rowid gap
    // makes its rowid change during the copy.
    #[tokio::test]
    async fn preexisting_orphan_survives_rebuild_rowid_change() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-fk-rebuild-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("001_parent_child.sql"),
            "CREATE TABLE parent (id TEXT PRIMARY KEY); \
             INSERT INTO parent (id) VALUES ('p1'); \
             CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id));",
        )
        .unwrap();
        let db_path = dir.join("fk.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::from_str(&url)
                .unwrap()
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        sqlx::query("INSERT INTO child (id,parent_id) VALUES ('c0','p1')")
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("PRAGMA foreign_keys=OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("INSERT INTO child (id,parent_id) VALUES ('c1','missing')")
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("DELETE FROM child WHERE id='c0'")
            .execute(&mut *conn)
            .await
            .unwrap();
        let rowid_before: i64 = sqlx::query_scalar("SELECT rowid FROM child WHERE id='c1'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        sqlx::query("PRAGMA foreign_keys=ON")
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        assert_eq!(rowid_before, 2, "test needs a rowid gap before the rebuild");
        std::fs::write(
            dir.join("002_rebuild_child.sql"),
            "CREATE TABLE child_new (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id)); \
             INSERT INTO child_new (id,parent_id) SELECT id,parent_id FROM child; \
             DROP TABLE child; \
             ALTER TABLE child_new RENAME TO child;",
        )
        .unwrap();
        let migrator = sqlx::migrate::Migrator::new(dir.clone()).await.unwrap();
        run_migrations_with(&pool, &migrator)
            .await
            .expect("unchanged pre-existing orphan must not fail after a rebuild");
        let rowid_after: i64 = sqlx::query_scalar("SELECT rowid FROM child WHERE id='c1'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rowid_after, 1, "rebuild must actually change the rowid");
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fk_damage_matching_uses_identity_not_rowid() {
        let base = FkViolation {
            table: "child".into(),
            rowid: Some(2),
            parent: "parent".into(),
            fk_id: 0,
            identity: Some("c1|missing".into()),
        };
        let moved = FkViolation {
            rowid: Some(1),
            ..base.clone()
        };
        assert!(
            base.same_damage(&moved),
            "rowid move alone is the same damage"
        );
        let repointed = FkViolation {
            identity: Some("c1|other-missing".into()),
            ..moved.clone()
        };
        assert!(
            !base.same_damage(&repointed),
            "new dangling value is new damage"
        );
        let other_child = FkViolation {
            identity: Some("c2|missing".into()),
            ..moved
        };
        assert!(
            !base.same_damage(&other_child),
            "different child is new damage"
        );
        // Baselines written by the first guard build are plain tuples.
        let legacy = parse_fk_baseline(r#"[["child",2,"parent",0]]"#).unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].identity, None);
        assert!(
            legacy[0].same_damage(&base),
            "legacy tuple matches its rowid"
        );
        assert!(!legacy[0].same_damage(&FkViolation {
            rowid: Some(1),
            ..base
        }));
    }
}
