//! Backup and restore of the IRIS database (Slice C).
//!
//! Scope, stated plainly: this backs up the IRIS SQLite database
//! only. That database holds people, roles, mailbox links, shared
//! mailbox access, domains, aliases, sessions, two-factor state and
//! the audit trail. It does not hold mailbox content. Messages,
//! folders and attachments live in Stalwart, and this slice has no
//! Stalwart export to call: the management client in `iris-mail`
//! exposes accounts, domains and aliases, no mailbox export. A full
//! recovery therefore also needs a Stalwart data backup taken with
//! Stalwart's own tooling. The Admin UI and the README say so, and
//! the manifest inside every backup file records
//! `mailbox_data_included: false` so the file cannot be mistaken for
//! a full backup later.
//!
//! Backup file format (`.irisbak`), one file the owner downloads:
//! a magic line, one line of manifest JSON (format version, IRIS
//! version, creation time, applied migrations, database size and
//! SHA-256), then the raw SQLite database bytes. The database copy
//! is made with `VACUUM INTO`, SQLite's consistent online copy, so
//! committed WAL state is included and no live file is copied by
//! hand. The manifest is read back from the copied file, not from
//! the live pool, so it always describes the bytes in the file.
//!
//! Restore is staged, never swapped under the running process. The
//! pool holds the database open and other tasks write through it,
//! so replacing the file live would corrupt state or silently keep
//! serving the old database. Instead the owner uploads the file,
//! gets a dry-run report, and confirms explicitly. Confirm
//! re-validates the whole file, writes an automatic backup of the
//! current database beside it, and stages the uploaded database as
//! `<db>.restore-pending.db` with a checksum sidecar. The next
//! server start, before the pool opens and while holding the
//! single-instance lock, re-verifies the staged file and swaps it
//! in atomically by rename, moving the replaced database and its
//! WAL sidecars aside instead of deleting them. A staged restore
//! can be cancelled from Admin before restarting. Nothing is ever
//! overwritten silently: a second confirm while one restore is
//! staged answers 409 until the staged one is cancelled.
//!
//! Every endpoint is owner-only, checked against a fresh role read
//! from the database, and audited. The owner gate runs before the
//! upload body is read; the body then streams to a temp file under
//! a byte cap, never into a full in-memory buffer. Uploaded file
//! names are never used: every path is derived from `DATABASE_URL`
//! plus a fixed suffix, so path traversal through a crafted name
//! has nowhere to land. Treat a backup file like a password: it
//! contains session token hashes, sealed two-factor secrets, and
//! `pending_sends` rows whose payload is outgoing mail in
//! plaintext (subject, body, base64 attachments) waiting out the
//! undo window.
//!
//! A restore file is untrusted input even with a matching
//! checksum: whoever holds the file can recompute the checksum.
//! Validation therefore opens the database read-only and reads
//! `sqlite_master` before anything else. Only the tables and
//! indexes the IRIS migrations create are accepted, and the
//! stored schema SQL must match a fresh database migrated
//! through the same prefix, so an expression index, generated
//! column or CHECK constraint planted under a legitimate name
//! refuses the file too. Any trigger, view, virtual table or
//! foreign object refuses the file, so no
//! SQL planted in the file can run at confirm time (the audit
//! insert into the staged copy) or persist past the swap. The
//! database must also carry at least one active owner, or the
//! restored install would lock everyone out of Admin. Writes made
//! after a restore is confirmed are lost at the restart that
//! applies it; the API, the Admin UI and the README say so.

use crate::admin::require_owner;
use crate::single_instance::database_path_for_url;
use crate::{audit, ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use iris_config::limits::MAX_BACKUP_UPLOAD_BYTES;
use iris_database::admin as admin_db;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tokio_stream::StreamExt;

const MAGIC: &[u8] = b"IRIS-BACKUP-1\n";
const FORMAT_VERSION: u32 = 1;
const KIND: &str = "iris-database-backup";
const SCOPE: &str = "iris_database_only";
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
/// The manifest line is small JSON; anything longer is not ours.
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Tables a restorable IRIS database must carry. Checked against
/// the uploaded file so a random SQLite database is refused even
/// with a forged manifest and checksum.
const REQUIRED_TABLES: [&str; 5] = [
    "app_users",
    "auth_sessions",
    "permanent_mailboxes",
    "audit_events",
    "_sqlx_migrations",
];
/// Every table the IRIS migrations create, plus the migration FK
/// guard table the database crate creates at startup. A restore
/// file carrying any other table is refused: the checksum in the
/// manifest proves nothing about who wrote the file, and a planted
/// trigger or view would otherwise run inside IRIS after the swap.
/// `sqlite_`-prefixed names (autoindexes, `sqlite_sequence`,
/// `sqlite_stat1`) are SQLite's own and cannot be created by a
/// crafted file under that prefix, so they pass by prefix. When a
/// migration adds a table or index, add it here in the same change;
/// the download test inspects a fully migrated database and fails
/// until this list matches.
const ALLOWED_TABLES: &[&str] = &[
    "_sqlx_migrations",
    "account_invites",
    "agent_drafts",
    "agent_key_events",
    "agent_keys",
    "app_settings",
    "app_users",
    "audit_events",
    "auth_sessions",
    "booking_credential_orphans",
    "booking_pages",
    "bookings",
    "company_domains",
    "compose_draft_keys",
    "compose_send_keys",
    "contacts",
    "dmarc_records",
    "dmarc_reports",
    "domain_catch_all",
    "import_job_folders",
    "import_jobs",
    "imported_messages",
    "integration_app_templates",
    "integration_apps",
    "integration_email_requests",
    "integration_keys",
    "iris_migration_fk_guard",
    "mail_aliases",
    "mail_filters",
    "mailbox_access",
    "mailbox_labels",
    "pending_sends",
    "permanent_mailboxes",
    "rate_limit_events",
    "session_mailbox_credentials",
    "signatures",
    "temporary_inboxes",
    "totp_recovery_codes",
    "user_totp",
];
const ALLOWED_INDEXES: &[&str] = &[
    "idx_account_invites_live",
    "idx_account_invites_user",
    "idx_agent_drafts_key",
    "idx_agent_key_events_key_created",
    "idx_agent_keys_mailbox",
    "idx_agent_keys_user",
    "idx_audit_events_action_created",
    "idx_audit_events_actor",
    "idx_audit_events_time",
    "idx_auth_sessions_expiry",
    "idx_auth_sessions_user",
    "idx_booking_credential_orphans_created",
    "idx_booking_credential_orphans_credential",
    "idx_booking_pages_mailbox",
    "idx_booking_pages_owner",
    "idx_bookings_calendar_start",
    "idx_bookings_calendar_start_confirmed",
    "idx_bookings_created",
    "idx_bookings_guest_cancel_token_hash",
    "idx_bookings_guest_email_created",
    "idx_bookings_page_start",
    "idx_bookings_page_start_confirmed",
    "idx_compose_draft_keys_created",
    "idx_compose_send_keys_created",
    "idx_contacts_user_email",
    "idx_contacts_user_name",
    "idx_dmarc_records_ip",
    "idx_dmarc_records_report",
    "idx_dmarc_reports_user_created",
    "idx_dmarc_reports_user_domain",
    "idx_import_jobs_one_active_per_user",
    "idx_import_jobs_user_created",
    "idx_integration_email_requests_created",
    "idx_integration_keys_app_status",
    "idx_mail_aliases_mailbox",
    "idx_mail_aliases_user",
    "idx_mail_filters_mailbox",
    "idx_mailbox_access_user",
    "idx_mailboxes_kind",
    "idx_mailboxes_user",
    "idx_pending_sends_due",
    "idx_rate_limit_subject_time",
    "idx_session_mailbox_creds_session",
    "idx_temp_inboxes_created",
    "idx_temp_inboxes_expiry",
    "idx_totp_recovery_codes_user",
];
/// Shown wherever a restore is staged or reported. The staged
/// database replaces the live one at restart, so every write in
/// between (people, roles, sessions, audit rows) is discarded.
const PENDING_RESTORE_WARNING: &str = "A restore is staged and applies on the next IRIS restart. \
    Every change made in IRIS from the moment the restore was confirmed until that restart \
    will be lost. Restart soon, or cancel the staged restore.";
/// Typed by the owner in the UI and sent as a header, so a restore
/// confirm is an explicit act, never a stray click or a replayed
/// dry-run request.
const CONFIRM_WORD: &str = "RESTORE";

/// Serializes confirm and cancel so two requests cannot stage over
/// each other. One process serves this API (single-instance lock),
/// so a process-local mutex is enough.
fn restore_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    format_version: u32,
    kind: String,
    iris_version: String,
    created_at: String,
    scope: String,
    mailbox_data_included: bool,
    migrations: Vec<i64>,
    latest_migration: i64,
    db_bytes: u64,
    db_sha256: String,
}

/// Sidecar written next to the staged database. Startup trusts
/// nothing in it until the checksum over the staged file matches.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingSidecar {
    db_sha256: String,
    db_bytes: u64,
    latest_migration: i64,
    backup_created_at: String,
    staged_at: String,
    staged_by: String,
    pre_restore_backup: String,
}

#[derive(Debug)]
struct Inspect {
    migrations: Vec<i64>,
    latest_migration: i64,
    fk_violations: i64,
    active_owners: i64,
    users: i64,
    mailboxes: i64,
    domains: Option<i64>,
}

fn err(status: StatusCode, code: &'static str) -> ApiError {
    ApiError(status, code)
}

fn invalid(code: &'static str) -> ApiError {
    err(StatusCode::UNPROCESSABLE_ENTITY, code)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn timestamp() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

/// Owner gate with a fresh role read: a demotion landing after the
/// session snapshot must not ride into a backup download or a
/// restore. Mirrors the fresh check in `two_factor::owner_reset`.
async fn require_owner_now(s: &AppState, u: &CurrentUser) -> Result<(), ApiError> {
    require_owner(u)?;
    match admin_db::load_user_status(&s.pool, &u.user_id).await? {
        Some((_, status, role)) if status == "active" && role == "owner" => Ok(()),
        _ => Err(err(StatusCode::FORBIDDEN, "forbidden")),
    }
}

fn sibling(db_path: &Path, suffix: &str) -> PathBuf {
    let mut name = db_path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// A temporary file removed when the guard drops, on every path
/// out of a handler: normal return, error, and cancellation when
/// the client disconnects mid-upload or while waiting on the
/// restore lock. Cleanup written after an `.await` never runs on
/// cancellation, and a leaked upload can be as large as the
/// upload cap and holds session hashes and sealed secrets, so
/// every temp file in this module is held in a guard. Removing
/// an already-removed or renamed-away path is a silent no-op.
#[derive(Debug)]
struct TempFile(PathBuf);

impl TempFile {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(sibling(&self.0, "-wal"));
        let _ = std::fs::remove_file(sibling(&self.0, "-shm"));
    }
}

fn pending_paths(db_path: &Path) -> (PathBuf, PathBuf) {
    (
        sibling(db_path, ".restore-pending.db"),
        sibling(db_path, ".restore-pending.json"),
    )
}

fn db_path(s: &AppState) -> Result<PathBuf, ApiError> {
    database_path_for_url(&s.config.database_url)
        .map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "backup_unavailable"))
}

/// Directory for upload temp files: beside the database when there
/// is one, so the sensitive upload stays in the database directory
/// (and the confirm rename stays on one filesystem). An in-memory
/// database can still dry-run, so fall back to the system temp dir.
fn upload_dir(s: &AppState) -> PathBuf {
    match db_path(s) {
        Ok(path) => path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".")),
        Err(_) => std::env::temp_dir(),
    }
}

/// Write `bytes` to `path` atomically: temp file in the same
/// directory, mode 0600, fsync, rename, fsync the directory. The
/// temp name is ours, never client input.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".iris-backup-tmp-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Normalize stored schema SQL for comparison: identifier
/// quoting and whitespace layout outside literals are not
/// schema, everything else is. String and blob literal contents
/// are copied byte-exact, `''` escapes included, so a planted
/// CHECK or default literal cannot change meaning under
/// normalization: `'a  b'` never reads as `'a b'`, and a quote
/// character inside a literal is never stripped. Case is kept.
fn normalize_schema_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut pending_space = false;
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        match c {
            // String literal, or the quoted part of a blob
            // literal X'..' (the X was copied as a plain char).
            // Copy verbatim through the closing quote.
            '\'' => {
                out.push(c);
                while let Some(next) = chars.next() {
                    out.push(next);
                    if next == '\'' {
                        if chars.peek() == Some(&'\'') {
                            out.push(chars.next().unwrap());
                        } else {
                            break;
                        }
                    }
                }
            }
            // Quoted identifier: unescape a doubled delimiter and
            // keep the content byte-exact. Delimiters are dropped
            // only for a plain identifier, where quoting carries no
            // meaning. An identifier holding spaces or SQL tokens
            // keeps canonical double quotes, so `"a b"` can never
            // normalize into the two tokens `a b` and pass as a
            // different schema.
            '"' | '`' | '[' => {
                let close = if c == '[' { ']' } else { c };
                let mut ident = String::new();
                while let Some(next) = chars.next() {
                    if next == close {
                        if c != '[' && chars.peek() == Some(&close) {
                            chars.next();
                            ident.push(close);
                        } else {
                            break;
                        }
                    } else {
                        ident.push(next);
                    }
                }
                let plain = !ident.is_empty()
                    && ident
                        .chars()
                        .next()
                        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
                    && ident.chars().all(|f| f.is_ascii_alphanumeric() || f == '_');
                if plain {
                    out.push_str(&ident);
                } else {
                    out.push('"');
                    out.push_str(&ident.replace('"', "\"\""));
                    out.push('"');
                }
            }
            _ => out.push(c),
        }
    }
    while out.ends_with(';') {
        out.pop();
        while out.ends_with(' ') {
            out.pop();
        }
    }
    out
}

/// Open a database file read-only on one connection and inspect it:
/// integrity, foreign keys, required tables, applied migrations
/// against the ones this binary ships, and headline counts for the
/// dry-run report. Read-only, so inspecting an upload can never
/// mutate it (no WAL replay into the staged copy, no journal file).
async fn inspect_db_file(path: &Path) -> Result<Inspect, ApiError> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .foreign_keys(false);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .map_err(|e| {
            tracing::warn!("backup inspect open failed: {e}");
            invalid("backup_not_sqlite")
        })?;
    let result = inspect_pool(&pool).await;
    pool.close().await;
    result
}

type SchemaObject = (String, String, String, Option<String>);

fn normalize_objects(
    objects: &[SchemaObject],
) -> HashSet<(String, String, String, Option<String>)> {
    objects
        .iter()
        .filter(|(_, name, _, _)| name != "sqlite_stat1" && name != "sqlite_stat4")
        .map(|(kind, name, tbl_name, sql)| {
            (
                kind.clone(),
                name.clone(),
                tbl_name.clone(),
                sql.as_deref().map(normalize_schema_sql),
            )
        })
        .collect()
}

/// Names alone do not prove the schema: an expression index,
/// generated column or CHECK constraint planted under a
/// legitimate IRIS name passes the allowlist and would run its
/// expression on writes after the swap. Compare the full stored
/// schema SQL against a fresh database migrated through the
/// same prefix. Two artifacts are exempt: `sqlite_stat1` and
/// `sqlite_stat4` from ANALYZE, inert planner statistics under
/// a reserved name, and the migration FK guard table, which a
/// database from before the guard existed legitimately lacks;
/// when present it must match.
async fn check_schema_matches_migrations(
    objects: &[SchemaObject],
    applied: usize,
) -> Result<(), ApiError> {
    let expected = iris_database::expected_schema_objects(applied)
        .await
        .map_err(|e| {
            tracing::error!("backup expected schema build failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
    let mut expected_set = normalize_objects(&expected);
    let actual_set = normalize_objects(objects);
    if !actual_set
        .iter()
        .any(|(_, name, _, _)| name == "iris_migration_fk_guard")
    {
        expected_set.retain(|(_, name, _, _)| name != "iris_migration_fk_guard");
    }
    if actual_set != expected_set {
        let differing: Vec<&str> = actual_set
            .symmetric_difference(&expected_set)
            .map(|(_, name, _, _)| name.as_str())
            .collect();
        tracing::warn!("backup refused: schema differs from IRIS migrations at {differing:?}");
        return Err(invalid("backup_foreign_object"));
    }
    Ok(())
}

async fn inspect_pool(pool: &sqlx::SqlitePool) -> Result<Inspect, ApiError> {
    // Object inventory first, before any other query touches the
    // file. Reading sqlite_master runs no planted SQL; querying a
    // table could fire a trigger on write paths later, and a view
    // could shadow a name the app trusts. Only the tables and
    // indexes IRIS migrations create may exist. Any trigger, view,
    // virtual table or foreign object refuses the file outright.
    let objects: Vec<(String, String, String, Option<String>)> =
        sqlx::query_as("SELECT type, name, tbl_name, sql FROM sqlite_master")
            .fetch_all(pool)
            .await
            .map_err(|_| invalid("backup_not_sqlite"))?;
    let mut tables: HashSet<String> = HashSet::new();
    for (kind, name, _tbl_name, sql) in &objects {
        let sqlite_own = name.starts_with("sqlite_");
        let allowed = match kind.as_str() {
            "table" => {
                tables.insert(name.clone());
                (sqlite_own || ALLOWED_TABLES.contains(&name.as_str()))
                    && !sql
                        .as_deref()
                        .unwrap_or_default()
                        .trim_start()
                        .to_ascii_uppercase()
                        .starts_with("CREATE VIRTUAL")
            }
            "index" => sqlite_own || ALLOWED_INDEXES.contains(&name.as_str()),
            // Triggers and views are executable SQL planted in the
            // file. There is no legitimate one in an IRIS database.
            _ => false,
        };
        if !allowed {
            tracing::warn!("backup refused: foreign {kind} object {name}");
            return Err(invalid("backup_foreign_object"));
        }
    }
    if REQUIRED_TABLES.iter().any(|t| !tables.contains(*t)) {
        return Err(invalid("backup_schema_invalid"));
    }
    // The applied migrations decide which schema prefix to expect,
    // so this one table is read before the full-schema comparison.
    // Reading an untrusted table is only safe once its definition
    // is pinned: a planted generated column would be evaluated by
    // the SELECT, and a planted expression index could be chosen
    // by the planner. Pin the stored DDL to sqlx's own first (the
    // full comparison below already requires exactly this DDL, so
    // no legitimate backup is newly refused), then read with
    // NOT INDEXED, a row cap, and a truncated checksum so a
    // crafted table cannot make this query evaluate planted SQL
    // or pull unbounded data.
    let migrations_ddl_ok = objects.iter().any(|(kind, name, _, sql)| {
        kind == "table"
            && name == "_sqlx_migrations"
            && sql.as_deref().map(normalize_schema_sql).as_deref()
                == Some(
                    "CREATE TABLE _sqlx_migrations ( version BIGINT PRIMARY KEY, \
                     description TEXT NOT NULL, installed_on TIMESTAMP NOT NULL \
                     DEFAULT CURRENT_TIMESTAMP, success BOOLEAN NOT NULL, \
                     checksum BLOB NOT NULL, execution_time BIGINT NOT NULL )",
                )
    });
    if !migrations_ddl_ok {
        tracing::warn!("backup refused: _sqlx_migrations definition differs");
        return Err(invalid("backup_foreign_object"));
    }
    let known_count = iris_database::known_migrations().len() as i64;
    let applied: Vec<(i64, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT version, substr(checksum, 1, 64), success \
         FROM _sqlx_migrations NOT INDEXED ORDER BY version LIMIT ?",
    )
    .bind(known_count + 1)
    .fetch_all(pool)
    .await
    .map_err(|_| invalid("backup_schema_invalid"))?;
    if applied.is_empty() || applied.iter().any(|(_, _, success)| !success) {
        return Err(invalid("backup_schema_invalid"));
    }
    let known = iris_database::known_migrations();
    let known_latest = known.last().map(|(v, _)| *v).unwrap_or(0);
    for (version, checksum, _) in &applied {
        if *version > known_latest {
            return Err(invalid("backup_migration_too_new"));
        }
        match known.iter().find(|(v, _)| v == version) {
            Some((_, known_checksum)) if known_checksum == checksum => {}
            Some(_) => return Err(invalid("backup_migration_checksum_mismatch")),
            None => return Err(invalid("backup_migration_unknown")),
        }
    }
    // The applied set must be an exact prefix of the shipped
    // migrations. A gap means the schema does not match the
    // recorded versions, whatever the checksums say.
    let applied_versions: Vec<i64> = applied.iter().map(|(v, _, _)| *v).collect();
    let expected_prefix: Vec<i64> = known.iter().take(applied.len()).map(|(v, _)| *v).collect();
    if applied_versions != expected_prefix {
        return Err(invalid("backup_schema_invalid"));
    }
    check_schema_matches_migrations(&objects, applied.len()).await?;
    // Integrity only now: integrity_check evaluates expression
    // indexes and generated columns, so running it before the
    // schema comparison would execute planted SQL from the file
    // before the comparison could refuse it.
    let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(pool)
        .await
        .map_err(|e| {
            tracing::warn!("backup integrity check failed: {e}");
            invalid("backup_not_sqlite")
        })?;
    if integrity != ["ok"] {
        return Err(invalid("backup_integrity_failed"));
    }
    // A restored database with no active owner locks everyone out
    // of Admin, including the owner who staged the restore. Refuse
    // it at dry-run time, while refusing is still free.
    let active_owners: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM app_users WHERE role='owner' AND status='active'")
            .fetch_one(pool)
            .await
            .map_err(|_| invalid("backup_schema_invalid"))?;
    if active_owners == 0 {
        return Err(invalid("backup_no_active_owner"));
    }
    let fk_violations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_foreign_key_check")
        .fetch_one(pool)
        .await
        .map_err(|_| invalid("backup_schema_invalid"))?;
    let tables = &tables;
    let count = |table: &'static str| async move {
        if tables.contains(table) {
            sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(pool)
                .await
                .map(Some)
                .map_err(|_| invalid("backup_schema_invalid"))
        } else {
            Ok(None)
        }
    };
    let migrations: Vec<i64> = applied.iter().map(|(v, _, _)| *v).collect();
    Ok(Inspect {
        latest_migration: *migrations.last().unwrap_or(&0),
        migrations,
        fk_violations,
        active_owners,
        users: count("app_users").await?.unwrap_or(0),
        mailboxes: count("permanent_mailboxes").await?.unwrap_or(0),
        domains: count("company_domains").await?,
    })
}

/// Consistent copy of the live database as container bytes, plus
/// the manifest describing it. `VACUUM INTO` a temp file, then read
/// the manifest facts back from that copy.
async fn create_backup(
    pool: &sqlx::SqlitePool,
    work_dir: &Path,
) -> Result<(Manifest, Vec<u8>), ApiError> {
    // Beside the database, not the shared temp dir: the copy holds
    // session hashes and sealed secrets while it exists.
    let tmp = TempFile(work_dir.join(format!(".iris-backup-{}.db", uuid::Uuid::new_v4())));
    let vacuum = sqlx::query("VACUUM INTO ?")
        .bind(tmp.path().to_string_lossy().into_owned())
        .execute(pool)
        .await;
    let result = async {
        vacuum.map_err(|e| {
            tracing::error!("backup vacuum failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600));
        }
        let inspect = inspect_db_file(tmp.path()).await?;
        let db_bytes = tokio::fs::read(tmp.path()).await.map_err(|e| {
            tracing::error!("backup read failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            kind: KIND.to_string(),
            iris_version: env!("CARGO_PKG_VERSION").to_string(),
            created_at: iris_auth::now(),
            scope: SCOPE.to_string(),
            mailbox_data_included: false,
            migrations: inspect.migrations,
            latest_migration: inspect.latest_migration,
            db_bytes: db_bytes.len() as u64,
            db_sha256: sha256_hex(&db_bytes),
        };
        let mut out = Vec::with_capacity(MAGIC.len() + 512 + db_bytes.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(
            serde_json::to_string(&manifest)
                .unwrap_or_default()
                .as_bytes(),
        );
        out.push(b'\n');
        out.extend_from_slice(&db_bytes);
        Ok((manifest, out))
    }
    .await;
    drop(tmp);
    result
}

#[derive(Debug)]
struct Validated {
    manifest: Manifest,
    /// Extracted database file, byte-identical to the upload's
    /// database part. The guard removes it when the caller drops
    /// the validated upload, including on cancellation.
    db_file: TempFile,
    inspect: Inspect,
}

/// A temp file beside the database (mode 0600, our name, never
/// client input). The upload holds session hashes and sealed
/// secrets while it exists, so it does not go to a shared temp dir
/// when a database directory is known.
fn temp_file(dir: &Path, tag: &str) -> std::io::Result<(TempFile, std::fs::File)> {
    let path = dir.join(format!(".iris-{tag}-{}", uuid::Uuid::new_v4()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    Ok((TempFile(path), file))
}

/// Stream an upload body to a temp file under a hard byte cap.
/// Called only after the owner gate, so a non-owner body is never
/// read at all, and an owner body is never buffered whole in
/// memory. Over the cap: stop reading, remove the temp, 413.
async fn stream_body_to_temp(
    body: Body,
    dir: &Path,
    max_bytes: usize,
) -> Result<TempFile, ApiError> {
    let (path, mut file) = temp_file(dir, "restore-upload").map_err(|e| {
        tracing::error!("restore upload temp create failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
    })?;
    let result = async {
        let mut stream = body.into_data_stream();
        let mut total: usize = 0;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                tracing::warn!("restore upload body read failed: {e}");
                err(StatusCode::BAD_REQUEST, "backup_invalid_format")
            })?;
            total = total.saturating_add(chunk.len());
            if total > max_bytes {
                return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "backup_too_large"));
            }
            file.write_all(&chunk).map_err(|e| {
                tracing::error!("restore upload temp write failed: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
            })?;
        }
        file.sync_all().map_err(|e| {
            tracing::error!("restore upload temp sync failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        Ok::<(), ApiError>(())
    }
    .await;
    drop(file);
    // On error or cancellation the guard removes the partial
    // upload; on success the caller holds the guard.
    result.map(|()| path)
}

/// Full validation of an uploaded container file: size, framing,
/// manifest shape, checksum, SQLite magic, then a read-only
/// inspection of the database itself, cross-checked against the
/// manifest. The database part is extracted to `work_dir` in one
/// streaming pass that also hashes it; nothing loads the whole
/// upload into memory. Any mismatch is a refusal with a specific
/// code; there is no partial accept, and the extracted file is
/// removed on every refusal.
async fn validate_upload_file(
    upload: &Path,
    work_dir: &Path,
    max_bytes: usize,
) -> Result<Validated, ApiError> {
    let size = std::fs::metadata(upload).map(|m| m.len()).unwrap_or(0);
    if size > max_bytes as u64 {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "backup_too_large"));
    }
    let mut file = std::fs::File::open(upload).map_err(|e| {
        tracing::error!("restore upload open failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
    })?;
    // Framing: magic, then one manifest line, both bounded.
    let mut head = vec![0u8; MAGIC.len() + MAX_MANIFEST_BYTES];
    let mut head_len = 0;
    while head_len < head.len() {
        match file.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(e) => {
                tracing::error!("restore upload read failed: {e}");
                return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed"));
            }
        }
    }
    head.truncate(head_len);
    let Some(rest) = head.strip_prefix(MAGIC) else {
        return Err(invalid("backup_invalid_format"));
    };
    let Some(newline) = rest.iter().position(|b| *b == b'\n') else {
        return Err(invalid("backup_invalid_format"));
    };
    let manifest: Manifest =
        serde_json::from_slice(&rest[..newline]).map_err(|_| invalid("backup_invalid_format"))?;
    if manifest.format_version != FORMAT_VERSION
        || manifest.kind != KIND
        || manifest.scope != SCOPE
        || manifest.mailbox_data_included
    {
        return Err(invalid("backup_invalid_format"));
    }
    // Extract the database part, hashing as it streams past. The
    // bytes already read past the manifest line are its first chunk.
    let (db_file, mut out) = temp_file(work_dir, "restore-check").map_err(|e| {
        tracing::error!("restore check temp create failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
    })?;
    let extract = (|| -> Result<(u64, String, Vec<u8>), ApiError> {
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut prefix: Vec<u8> = Vec::new();
        let feed = |chunk: &[u8],
                    out: &mut std::fs::File,
                    hasher: &mut Sha256,
                    total: &mut u64,
                    prefix: &mut Vec<u8>|
         -> Result<(), ApiError> {
            if prefix.len() < SQLITE_MAGIC.len() {
                let take = (SQLITE_MAGIC.len() - prefix.len()).min(chunk.len());
                prefix.extend_from_slice(&chunk[..take]);
            }
            hasher.update(chunk);
            *total += chunk.len() as u64;
            out.write_all(chunk).map_err(|e| {
                tracing::error!("restore check temp write failed: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
            })
        };
        feed(
            &rest[newline + 1..],
            &mut out,
            &mut hasher,
            &mut total,
            &mut prefix,
        )?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => feed(&buf[..n], &mut out, &mut hasher, &mut total, &mut prefix)?,
                Err(e) => {
                    tracing::error!("restore upload read failed: {e}");
                    return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed"));
                }
            }
        }
        out.sync_all().map_err(|e| {
            tracing::error!("restore check temp sync failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        let digest = hasher.finalize();
        Ok((
            total,
            digest.iter().map(|b| format!("{b:02x}")).collect(),
            prefix,
        ))
    })();
    drop(out);
    // Every refusal below drops the db_file guard, removing the
    // extracted database, including cancellation during inspect.
    let (db_len, db_sha256, prefix) = extract?;
    if manifest.db_bytes != db_len {
        return Err(invalid("backup_manifest_mismatch"));
    }
    if db_sha256 != manifest.db_sha256.to_lowercase() {
        return Err(invalid("backup_checksum_mismatch"));
    }
    if prefix != SQLITE_MAGIC {
        return Err(invalid("backup_not_sqlite"));
    }
    let inspect = inspect_db_file(db_file.path()).await?;
    if inspect.migrations != manifest.migrations
        || inspect.latest_migration != manifest.latest_migration
    {
        return Err(invalid("backup_manifest_mismatch"));
    }
    Ok(Validated {
        manifest,
        db_file,
        inspect,
    })
}

/// Bytes wrapper for tests and small in-memory containers. The
/// HTTP handlers stream to a file and call `validate_upload_file`.
#[cfg(test)]
async fn validate_upload(bytes: &[u8], max_bytes: usize) -> Result<Validated, ApiError> {
    if bytes.len() > max_bytes {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "backup_too_large"));
    }
    let dir = std::env::temp_dir();
    let (path, mut file) = temp_file(&dir, "restore-test-upload").unwrap();
    file.write_all(bytes).unwrap();
    drop(file);
    validate_upload_file(path.path(), &dir, max_bytes).await
}

fn report_json(v: &Validated) -> serde_json::Value {
    json!({
        "ok": true,
        "scope": SCOPE,
        "mailbox_data_included": false,
        "backup_created_at": v.manifest.created_at,
        "backup_iris_version": v.manifest.iris_version,
        "db_bytes": v.manifest.db_bytes,
        "db_sha256": v.manifest.db_sha256,
        "migrations": v.manifest.migrations,
        "latest_migration": v.manifest.latest_migration,
        "integrity": "ok",
        "foreign_key_violations": v.inspect.fk_violations,
        "counts": {
            "users": v.inspect.users,
            "mailboxes": v.inspect.mailboxes,
            "domains": v.inspect.domains,
        },
        "restart_required": true,
        "active_owners": v.inspect.active_owners,
        "warnings": [
            "This backup holds the IRIS database only. Mailbox content lives in Stalwart and is not in this file.",
            "Confirming stages the restore. It applies on the next IRIS restart, not at once.",
            "Every change made in IRIS after you confirm, until that restart, will be lost when the restore applies. Confirm only when you can restart soon after.",
            "Sessions and sign-in state in the backup become live after the restart.",
        ],
    })
}

/// `GET /api/v1/company/backup/status`: scope, limits and whether
/// a restore is already staged. Owner only.
pub(crate) async fn status(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    require_owner_now(&s, &u).await?;
    let path = db_path(&s)?;
    let (pending_db, pending_json) = pending_paths(&path);
    let pending = if pending_db.exists() {
        let sidecar: Option<PendingSidecar> = std::fs::read(&pending_json)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok());
        Some(json!({
            "staged_at": sidecar.as_ref().map(|p| p.staged_at.clone()),
            "staged_by": sidecar.as_ref().map(|p| p.staged_by.clone()),
            "latest_migration": sidecar.as_ref().map(|p| p.latest_migration),
            "backup_created_at": sidecar.as_ref().map(|p| p.backup_created_at.clone()),
            "pre_restore_backup": sidecar.as_ref().map(|p| p.pre_restore_backup.clone()),
            "restart_required": true,
            "writes_since_staged_will_be_lost": true,
            "warning": PENDING_RESTORE_WARNING,
        }))
    } else {
        None
    };
    let current_latest: Option<i64> =
        sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(&s.pool)
            .await?;
    Ok(Json(json!({
        "scope": SCOPE,
        "mailbox_data_included": false,
        "max_upload_bytes": MAX_BACKUP_UPLOAD_BYTES,
        "current_latest_migration": current_latest,
        "pending_restore": pending,
    }))
    .into_response())
}

/// `POST /api/v1/company/backup/download`: one container file.
/// POST, not GET, so CSRF protection covers it and the audit row
/// records a deliberate act.
pub(crate) async fn download(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    require_owner_now(&s, &u).await?;
    // A backup is a copy of the database file; an in-memory
    // database has nothing durable to copy, so refuse instead of
    // handing out a file that pretends otherwise.
    let path = db_path(&s)?;
    let work_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let (manifest, bytes) = create_backup(&s.pool, work_dir).await?;
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::BACKUP_DOWNLOAD,
        Some("backup"),
        None,
        json!({
            "db_bytes": manifest.db_bytes,
            "latest_migration": manifest.latest_migration,
            "scope": SCOPE,
        }),
        Some(&u.ip),
    )
    .await;
    let filename = format!("iris-backup-{}.irisbak", timestamp());
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response())
}

/// `POST /api/v1/company/backup/restore/dry-run`: validate an
/// uploaded container and report what confirming would stage.
/// Changes nothing. The owner gate runs before the body is read;
/// the body then streams to a temp file under the upload cap.
pub(crate) async fn dry_run(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    body: Body,
) -> ApiResult {
    require_owner_now(&s, &u).await?;
    let dir = upload_dir(&s);
    let upload = stream_body_to_temp(body, &dir, MAX_BACKUP_UPLOAD_BYTES).await?;
    let validated = validate_upload_file(upload.path(), &dir, MAX_BACKUP_UPLOAD_BYTES).await;
    drop(upload);
    let validated = validated?;
    let report = report_json(&validated);
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::BACKUP_RESTORE_DRY_RUN,
        Some("backup"),
        None,
        json!({
            "db_bytes": validated.manifest.db_bytes,
            "latest_migration": validated.manifest.latest_migration,
            "backup_created_at": validated.manifest.created_at,
        }),
        Some(&u.ip),
    )
    .await;
    Ok(Json(report).into_response())
}

/// Insert the restore audit row into the staged copy, so the trail
/// survives the swap and shows who staged it. Safe to write here
/// only because validation already refused any database carrying a
/// trigger, view or foreign object: no planted SQL can fire on
/// this insert. Best effort: if the insert fails, the sidecar and
/// the pre-restore backup still record the act.
async fn audit_into_staged(path: &Path, u: &CurrentUser, detail: serde_json::Value) {
    let opts = SqliteConnectOptions::new().filename(path);
    let pool = match SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
    {
        Ok(pool) => pool,
        Err(e) => {
            tracing::warn!("staged restore audit open failed: {e}");
            return;
        }
    };
    let detail = serde_json::to_string(&detail).unwrap_or_else(|_| "{}".to_string());
    let result = sqlx::query(
        "INSERT INTO audit_events (id,actor_user_id,actor_email,action,target_type,target_id,detail,ip,created_at) \
         VALUES (?,?,?,?,?,?,?,?,?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&u.user_id)
    .bind(&u.email)
    .bind(audit::BACKUP_RESTORE_STAGED)
    .bind("backup")
    .bind(Option::<String>::None)
    .bind(detail)
    .bind(Some(u.ip.as_str()).filter(|ip| !ip.is_empty()))
    .bind(iris_auth::now())
    .execute(&pool)
    .await;
    if let Err(e) = result {
        tracing::warn!("staged restore audit insert failed: {e}");
    }
    pool.close().await;
    // The insert may have left WAL sidecars beside the staged file;
    // fold them in so the staged file alone is the whole database.
    let _ = std::fs::remove_file(sibling(path, "-wal"));
    let _ = std::fs::remove_file(sibling(path, "-shm"));
}

/// `POST /api/v1/company/backup/restore/confirm`: re-validate the
/// uploaded container, back up the current database beside it, and
/// stage the restore for the next restart. Requires the explicit
/// confirm header. Never touches the live database file. Owner
/// gate and confirm header run before the body is read; the body
/// then streams to a temp file under the upload cap, never into a
/// full in-memory buffer, and without holding the restore lock, so
/// a slow upload cannot block cancelling a staged restore.
pub(crate) async fn confirm(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    require_owner_now(&s, &u).await?;
    let confirmed = headers
        .get("x-iris-restore-confirm")
        .and_then(|v| v.to_str().ok())
        == Some(CONFIRM_WORD);
    if !confirmed {
        return Err(err(StatusCode::BAD_REQUEST, "restore_confirm_required"));
    }
    let path = db_path(&s)?;
    let work_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let upload = stream_body_to_temp(body, work_dir, MAX_BACKUP_UPLOAD_BYTES).await?;
    let _guard = restore_lock().lock().await;
    let (pending_db, pending_json) = pending_paths(&path);
    if pending_db.exists() || pending_json.exists() {
        return Err(err(StatusCode::CONFLICT, "restore_already_pending"));
    }
    let validated = validate_upload_file(upload.path(), work_dir, MAX_BACKUP_UPLOAD_BYTES).await;
    drop(upload);
    let validated = validated?;
    // Recheck ownership after the upload: the gate before the
    // body streamed cannot see a demotion that landed during a
    // slow upload, and the restore lock does not block role
    // changes. Stage only for someone who is still owner now.
    // (A demotion committing during stage_restore itself remains
    // a narrow window; closing it needs coordination with
    // set_company_role.)
    require_owner_now(&s, &u).await?;

    // Automatic backup of the current state first. If this fails,
    // nothing is staged. The extracted upload guard removes its
    // temp on every path out, including cancellation.
    let pre_name = stage_restore(&s, &u, &path, &pending_db, &pending_json, &validated).await?;
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::BACKUP_RESTORE_STAGED,
        Some("backup"),
        None,
        json!({
            "backup_created_at": validated.manifest.created_at,
            "latest_migration": validated.manifest.latest_migration,
            "pre_restore_backup": pre_name,
            "restart_required": true,
            "writes_after_confirm_will_be_lost": true,
        }),
        Some(&u.ip),
    )
    .await;
    Ok(Json(json!({
        "staged": true,
        "restart_required": true,
        "pre_restore_backup": pre_name,
        "latest_migration": validated.manifest.latest_migration,
        "backup_created_at": validated.manifest.created_at,
        "pending_restore": {
            "staged_by": u.email,
            "backup_created_at": validated.manifest.created_at,
            "pre_restore_backup": pre_name,
            "restart_required": true,
            "writes_since_staged_will_be_lost": true,
            "warning": PENDING_RESTORE_WARNING,
        },
        "writes_after_confirm_will_be_lost": true,
        "warning": PENDING_RESTORE_WARNING,
        "message": "Restore staged. Restart IRIS to apply it. The current database was backed up first. Every change made in IRIS from now until that restart will be lost.",
    }))
    .into_response())
}

/// Write the automatic pre-restore backup and stage the validated
/// database beside the live one. Returns the pre-restore backup
/// file name. The validated database file is copied, not moved, so
/// the caller can remove its temp on every path.
async fn stage_restore(
    s: &AppState,
    u: &CurrentUser,
    path: &Path,
    pending_db: &Path,
    pending_json: &Path,
    validated: &Validated,
) -> Result<String, ApiError> {
    let work_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let (_current_manifest, current_bytes) = create_backup(&s.pool, work_dir).await?;
    let pre_name = format!(
        "{}.pre-restore-{}-{}.irisbak",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "iris.db".to_string()),
        timestamp(),
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let pre_path = path.with_file_name(&pre_name);
    write_atomic(&pre_path, &current_bytes).map_err(|e| {
        tracing::error!("pre-restore backup write failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
    })?;

    // Stage beside the database: same directory, so the startup
    // swap is a rename on one filesystem.
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let staging = TempFile(dir.join(format!(".iris-restore-staging-{}.db", uuid::Uuid::new_v4())));
    let staged = async {
        std::fs::copy(validated.db_file.path(), staging.path()).map_err(|e| {
            tracing::error!("restore staging copy failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o600));
        }
        audit_into_staged(
            staging.path(),
            u,
            json!({
                "backup_created_at": validated.manifest.created_at,
                "latest_migration": validated.manifest.latest_migration,
                "pre_restore_backup": pre_name,
            }),
        )
        .await;
        // The audit insert changed the bytes; checksum what will
        // actually be swapped in, streaming so a large database is
        // not buffered whole.
        let (final_len, final_sha) = hash_file(staging.path()).map_err(|e| {
            tracing::error!("restore staging read failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        let sidecar = PendingSidecar {
            db_sha256: final_sha,
            db_bytes: final_len,
            latest_migration: validated.manifest.latest_migration,
            backup_created_at: validated.manifest.created_at.clone(),
            staged_at: iris_auth::now(),
            staged_by: u.email.clone(),
            pre_restore_backup: pre_name.clone(),
        };
        std::fs::rename(staging.path(), pending_db).map_err(|e| {
            tracing::error!("restore staging rename failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        let sidecar_json = serde_json::to_vec(&sidecar).unwrap_or_default();
        if let Err(e) = write_atomic(pending_json, &sidecar_json) {
            // No sidecar, no restore: startup would refuse the
            // orphan staged file, so remove it now instead.
            let _ = std::fs::remove_file(pending_db);
            tracing::error!("restore sidecar write failed: {e}");
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed"));
        }
        let _ = sync_dir(dir);
        Ok::<(), ApiError>(())
    }
    .await;
    // On success the staging file was renamed to pending_db and
    // the guard's removal is a no-op; on error or cancellation
    // it removes the partial staging copy.
    drop(staging);
    staged?;
    Ok(pre_name)
}

/// Streaming SHA-256 and length of a file.
fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    Ok((total, digest.iter().map(|b| format!("{b:02x}")).collect()))
}

/// `DELETE /api/v1/company/backup/restore/pending`: cancel a staged
/// restore before restarting. The pre-restore backup file stays.
pub(crate) async fn cancel_pending(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    require_owner_now(&s, &u).await?;
    let _guard = restore_lock().lock().await;
    let path = db_path(&s)?;
    let (pending_db, pending_json) = pending_paths(&path);
    if !pending_db.exists() && !pending_json.exists() {
        return Err(err(StatusCode::NOT_FOUND, "restore_not_pending"));
    }
    for file in [&pending_db, &pending_json] {
        if file.exists() {
            std::fs::remove_file(file).map_err(|e| {
                tracing::error!("restore cancel failed: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
            })?;
        }
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::BACKUP_RESTORE_CANCELLED,
        Some("backup"),
        None,
        json!({}),
        Some(&u.ip),
    )
    .await;
    Ok(Json(json!({ "cancelled": true })).into_response())
}

/// Apply a staged restore at server startup, before the pool opens
/// and under the single-instance lock. Re-verifies the sidecar
/// checksum and the database itself; any failure is an error the
/// caller turns into a refused start, with the staged files left
/// in place for the operator. On success the replaced database and
/// its WAL sidecars are renamed aside, never deleted, so no WAL
/// from the old database can replay into the restored one and the
/// old state stays recoverable by hand.
pub(crate) async fn apply_staged_restore(database_url: &str) -> Result<bool, String> {
    let path = database_path_for_url(database_url).map_err(|e| e.to_string())?;
    let (pending_db, pending_json) = pending_paths(&path);
    if !pending_db.exists() {
        if pending_json.exists() {
            return Err(format!(
                "staged restore sidecar {} exists without its database file; \
                 remove the sidecar to start on the current database",
                pending_json.display()
            ));
        }
        return Ok(false);
    }
    let sidecar: PendingSidecar = std::fs::read(&pending_json)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .ok_or_else(|| {
            format!(
                "staged restore sidecar {} is missing or unreadable; \
                 remove {} and {} to start on the current database",
                pending_json.display(),
                pending_db.display(),
                pending_json.display()
            )
        })?;
    let (staged_len, staged_sha) = hash_file(&pending_db)
        .map_err(|e| format!("cannot read staged restore {}: {e}", pending_db.display()))?;
    if staged_len != sidecar.db_bytes || staged_sha != sidecar.db_sha256 {
        return Err(format!(
            "staged restore {} does not match its checksum; refusing to swap it in. \
             Remove {} and {} to start on the current database",
            pending_db.display(),
            pending_db.display(),
            pending_json.display()
        ));
    }
    let mut magic = [0u8; SQLITE_MAGIC.len()];
    let magic_ok = std::fs::File::open(&pending_db)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == SQLITE_MAGIC;
    if !magic_ok {
        return Err(format!(
            "staged restore {} is not a SQLite database; refusing to swap it in",
            pending_db.display()
        ));
    }
    inspect_db_file(&pending_db).await.map_err(|e| {
        format!(
            "staged restore {} failed validation ({}); refusing to swap it in",
            pending_db.display(),
            e.1
        )
    })?;

    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let stamp = format!("{}-{}", timestamp(), &uuid::Uuid::new_v4().to_string()[..8]);
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let from = sibling(&path, suffix);
        if from.exists() {
            let to = sibling(&path, &format!(".replaced-{stamp}{suffix}"));
            std::fs::rename(&from, &to).map_err(|e| {
                format!("cannot move replaced database file {}: {e}", from.display())
            })?;
            moved.push((from, to));
        }
    }
    if let Err(e) = std::fs::rename(&pending_db, &path) {
        // Put the old database back before giving up.
        for (from, to) in moved.iter().rev() {
            let _ = std::fs::rename(to, from);
        }
        return Err(format!(
            "cannot swap staged restore into {}: {e}",
            path.display()
        ));
    }
    let _ = std::fs::remove_file(&pending_json);
    let _ = sync_dir(dir);
    tracing::warn!(
        "staged restore applied: database replaced from backup created {} (staged by {}); \
         replaced files kept beside the database, pre-restore backup is {}",
        sidecar.backup_created_at,
        sidecar.staged_by,
        sidecar.pre_restore_backup
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Creds, CurrentUser};
    use axum::body::{to_bytes, Body, Bytes};

    fn actor(id: &str, email: &str, role: &str) -> CurrentUser {
        CurrentUser {
            user_id: id.into(),
            email: email.into(),
            role: role.into(),
            creds: Creds {
                user: email.into(),
                pass: "app".into(),
            },
            session_id: "sess".into(),
            session_token: "token".into(),
            mailbox_creds: vec![],
            ip: "127.0.0.1".into(),
        }
    }
    fn owner() -> CurrentUser {
        actor("u-owner", "owner@x.id", "owner")
    }
    fn admin() -> CurrentUser {
        actor("u-admin", "admin@x.id", "admin")
    }
    fn member() -> CurrentUser {
        actor("u-member", "member@x.id", "member")
    }

    async fn seed_users(pool: &sqlx::SqlitePool) {
        for (id, email, role) in [
            ("u-owner", "owner@x.id", "owner"),
            ("u-admin", "admin@x.id", "admin"),
            ("u-member", "member@x.id", "member"),
        ] {
            sqlx::query(
                "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
                 VALUES (?,?,?,?, 'active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(email)
            .bind(id)
            .bind(role)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    fn config(database_url: String) -> iris_config::Config {
        iris_config::Config {
            env: "test".into(),
            host: "127.0.0.1".into(),
            port: 8000,
            database_url,
            session_secret: "test-secret".into(),
            turnstile_secret_key: String::new(),
            turnstile_hostnames: Vec::new(),
            turnstile_siteverify_url: String::new(),
            stalwart_api_url: "http://127.0.0.1:9".into(),
            stalwart_management_url: "http://127.0.0.1:9".into(),
            stalwart_admin_user: String::new(),
            stalwart_admin_password: String::new(),
            heartbeat_mailbox_user: String::new(),
            heartbeat_mailbox_password: String::new(),
            heartbeat_token: String::new(),
            temp_inbox_domain: "example.test".into(),
            temp_inbox_default_expiry_hours: 1,
            temp_inbox_mail_user: String::new(),
            temp_inbox_mail_password: String::new(),
            send_local_domains: vec![],
            send_external: false,
            resend_api_key: String::new(),
            brevo_api_key: String::new(),
            integration_email_from: "no-reply@example.com".into(),
            integration_email_enabled: false,
            password_reset_service_token: String::new(),
            password_reset_email_from: String::new(),
            password_reset_email_to: String::new(),
            password_reset_public_origin: String::new(),
            resend_api_url: String::new(),
            brevo_api_url: String::new(),
            mail_content_origin: String::new(),
            admin_emails: vec![],
        }
    }

    fn state(pool: sqlx::SqlitePool, database_url: String) -> std::sync::Arc<AppState> {
        std::sync::Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: config(database_url),
        })
    }

    async fn memory_state() -> std::sync::Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        seed_users(&pool).await;
        state(pool, "sqlite::memory:".into())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-backup-test-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn file_state(dir: &Path) -> (std::sync::Arc<AppState>, PathBuf, String) {
        let db = dir.join("iris.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        let pool = iris_database::init_pool(&url).await.unwrap();
        seed_users(&pool).await;
        (state(pool, url.clone()), db, url)
    }

    async fn download_bytes(s: &std::sync::Arc<AppState>, u: CurrentUser) -> Vec<u8> {
        let resp = download(State(s.clone()), Extension(u)).await.unwrap();
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    fn confirm_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-iris-restore-confirm", CONFIRM_WORD.parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn download_is_owner_only_and_audited() {
        let dir = temp_dir("download");
        let (s, _db, _url) = file_state(&dir).await;
        for u in [admin(), member()] {
            let err = download(State(s.clone()), Extension(u)).await.unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
            assert_eq!(err.1, "forbidden");
        }
        let resp = download(State(s.clone()), Extension(owner()))
            .await
            .unwrap();
        assert_eq!(
            resp.headers()[header::CACHE_CONTROL],
            "no-store",
            "backup download must not be cached"
        );
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(bytes.starts_with(MAGIC));
        let validated = validate_upload(&bytes, MAX_BACKUP_UPLOAD_BYTES)
            .await
            .unwrap();
        assert_eq!(validated.manifest.scope, SCOPE);
        assert!(!validated.manifest.mailbox_data_included);
        assert_eq!(
            validated.manifest.latest_migration,
            iris_database::known_migrations().last().unwrap().0
        );
        assert_eq!(validated.inspect.users, 3);
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action='backup.download' AND actor_email='owner@x.id'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(audits, 1);
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn demoted_owner_loses_backup_access() {
        let s = memory_state().await;
        sqlx::query("UPDATE app_users SET role='admin' WHERE id='u-owner'")
            .execute(&s.pool)
            .await
            .unwrap();
        // Session snapshot still says owner; the fresh read refuses.
        let err = download(State(s.clone()), Extension(owner()))
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn dry_run_reports_and_rejects_tampering() {
        let dir = temp_dir("dry-run");
        let (s, _db, _url) = file_state(&dir).await;
        let bytes = download_bytes(&s, owner()).await;
        let resp = dry_run(
            State(s.clone()),
            Extension(owner()),
            Body::from(bytes.clone()),
        )
        .await
        .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["mailbox_data_included"], false);
        assert_eq!(body["counts"]["users"], 3);
        assert_eq!(body["restart_required"], true);
        assert_eq!(body["active_owners"], 1);
        assert!(body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("will be lost")));

        // Admin and member cannot even dry-run.
        for u in [admin(), member()] {
            let err = dry_run(State(s.clone()), Extension(u), Body::from(bytes.clone()))
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
        }
        // One flipped byte in the database part breaks the checksum.
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        let err = validate_upload(&tampered, MAX_BACKUP_UPLOAD_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.1, "backup_checksum_mismatch");
        // Plain garbage is not a container at all.
        let err = validate_upload(b"not a backup", MAX_BACKUP_UPLOAD_BYTES)
            .await
            .unwrap_err();
        assert_eq!(err.1, "backup_invalid_format");
        // Oversize is refused before parsing.
        let err = validate_upload(&bytes, 16).await.unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.1, "backup_too_large");
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rebuild a container around arbitrary database bytes with a
    /// manifest that honestly describes them, so rejection must
    /// come from the database checks, not the framing.
    fn container_for(db: &[u8], migrations: Vec<i64>) -> Vec<u8> {
        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            kind: KIND.to_string(),
            iris_version: "0.0.0".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            scope: SCOPE.to_string(),
            mailbox_data_included: false,
            latest_migration: *migrations.last().unwrap_or(&0),
            migrations,
            db_bytes: db.len() as u64,
            db_sha256: sha256_hex(db),
        };
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(serde_json::to_string(&manifest).unwrap().as_bytes());
        out.push(b'\n');
        out.extend_from_slice(db);
        out
    }

    #[tokio::test]
    async fn non_sqlite_and_foreign_sqlite_are_rejected() {
        let err = validate_upload(
            &container_for(b"hello world, not sqlite", vec![1]),
            usize::MAX,
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "backup_not_sqlite");

        // A real SQLite database that is not an IRIS database.
        let dir = temp_dir("foreign");
        let path = dir.join("foreign.db");
        let pool = sqlx::SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
        sqlx::query("CREATE TABLE stuff (id INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let db = std::fs::read(&path).unwrap();
        let err = validate_upload(&container_for(&db, vec![1]), usize::MAX)
            .await
            .unwrap_err();
        assert_eq!(err.1, "backup_foreign_object");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn newer_migration_and_manifest_lies_are_rejected() {
        let dir0 = temp_dir("newer-src");
        let (s, _db, _url) = file_state(&dir0).await;
        let bytes = download_bytes(&s, owner()).await;
        let validated = validate_upload(&bytes, usize::MAX).await.unwrap();

        // Manifest claims a migration the database does not have.
        let mut lying = validated.manifest.migrations.clone();
        lying.push(999);
        let err = validate_upload(
            &container_for(&std::fs::read(validated.db_file.path()).unwrap(), lying),
            usize::MAX,
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "backup_manifest_mismatch");

        // Database migrated by a newer binary: a recorded version
        // past everything this binary ships.
        let dir = temp_dir("newer");
        let path = dir.join("newer.db");
        std::fs::copy(validated.db_file.path(), &path).unwrap();
        let pool = sqlx::SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) \
             VALUES (999, 'future', '2026-01-01 00:00:00', 1, X'00', 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
        let db = std::fs::read(&path).unwrap();
        let mut migrations = validated.manifest.migrations.clone();
        migrations.push(999);
        let err = validate_upload(&container_for(&db, migrations), usize::MAX)
            .await
            .unwrap_err();
        assert_eq!(err.1, "backup_migration_too_new");
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir0);
    }

    #[tokio::test]
    async fn confirm_stages_with_pre_backup_and_cancel_clears() {
        let dir = temp_dir("confirm");
        let (s, db, _url) = file_state(&dir).await;
        let bytes = download_bytes(&s, owner()).await;

        // No explicit confirm header, no staging.
        let err = confirm(
            State(s.clone()),
            Extension(owner()),
            HeaderMap::new(),
            Body::from(bytes.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "restore_confirm_required");
        // Admin cannot confirm even with the header.
        let err = confirm(
            State(s.clone()),
            Extension(admin()),
            confirm_headers(),
            Body::from(bytes.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        // A traversal file name changes nothing: paths are fixed
        // siblings of the database, derived server-side.
        let mut headers = confirm_headers();
        headers.insert("x-filename", "../../etc/evil.irisbak".parse().unwrap());
        let resp = confirm(
            State(s.clone()),
            Extension(owner()),
            headers,
            Body::from(bytes.clone()),
        )
        .await
        .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["staged"], true);
        assert_eq!(body["restart_required"], true);
        assert_eq!(body["writes_after_confirm_will_be_lost"], true);
        assert_eq!(
            body["pending_restore"]["writes_since_staged_will_be_lost"],
            true
        );
        assert!(body["warning"].as_str().unwrap().contains("will be lost"));
        let (pending_db, pending_json) = pending_paths(&db);
        assert!(pending_db.exists() && pending_json.exists());
        assert_eq!(pending_db.parent(), Some(dir.as_path()));
        // The automatic pre-restore backup exists and validates.
        let pre = dir.join(body["pre_restore_backup"].as_str().unwrap());
        let pre_bytes = std::fs::read(&pre).unwrap();
        validate_upload(&pre_bytes, usize::MAX).await.unwrap();
        // Live database untouched: owner still there, no swap yet.
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_users")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(users, 3);

        // Second confirm while staged: 409, never silent overwrite.
        let err = confirm(
            State(s.clone()),
            Extension(owner()),
            confirm_headers(),
            Body::from(bytes.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "restore_already_pending");

        // Status shows the staged restore; cancel clears it.
        let resp = status(State(s.clone()), Extension(owner())).await.unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["pending_restore"]["staged_by"], "owner@x.id");
        assert_eq!(body["pending_restore"]["restart_required"], true);
        assert_eq!(
            body["pending_restore"]["writes_since_staged_will_be_lost"],
            true
        );
        assert!(body["pending_restore"]["warning"]
            .as_str()
            .unwrap()
            .contains("will be lost"));
        cancel_pending(State(s.clone()), Extension(owner()))
            .await
            .unwrap();
        assert!(!pending_db.exists() && !pending_json.exists());
        let err = cancel_pending(State(s.clone()), Extension(owner()))
            .await
            .unwrap_err();
        assert_eq!(err.1, "restore_not_pending");
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action IN ('backup.restore_staged','backup.restore_cancelled')",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(audits, 2);
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn staged_restore_applies_on_restart_and_keeps_replaced() {
        let dir = temp_dir("apply");
        let (s, db, url) = file_state(&dir).await;
        // Backup with a marker user, then remove the marker live.
        sqlx::query(
            "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
             VALUES ('u-marker','marker@x.id','Marker','member','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let bytes = download_bytes(&s, owner()).await;
        sqlx::query("DELETE FROM app_users WHERE id='u-marker'")
            .execute(&s.pool)
            .await
            .unwrap();
        confirm(
            State(s.clone()),
            Extension(owner()),
            confirm_headers(),
            Body::from(bytes),
        )
        .await
        .unwrap();
        s.pool.close().await;

        // Restart: apply, then open the pool on the restored file.
        assert!(apply_staged_restore(&url).await.unwrap());
        assert!(
            !apply_staged_restore(&url).await.unwrap(),
            "second start is a no-op"
        );
        let pool = iris_database::init_pool(&url).await.unwrap();
        let marker: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_users WHERE id='u-marker'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(marker, 1, "restored database must carry the marker");
        // The staged audit row travelled with the restored database.
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action='backup.restore_staged'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(audits >= 1);
        pool.close().await;
        // Replaced database kept beside the live one, not deleted.
        let replaced: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".replaced-"))
            .collect();
        assert!(!replaced.is_empty(), "replaced files must be kept");
        assert!(db.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tampered_staged_restore_refuses_to_swap() {
        let dir = temp_dir("tamper");
        let (s, db, url) = file_state(&dir).await;
        let bytes = download_bytes(&s, owner()).await;
        confirm(
            State(s.clone()),
            Extension(owner()),
            confirm_headers(),
            Body::from(bytes),
        )
        .await
        .unwrap();
        s.pool.close().await;
        let (pending_db, _pending_json) = pending_paths(&db);
        let mut staged = std::fs::read(&pending_db).unwrap();
        let last = staged.len() - 1;
        staged[last] ^= 0xff;
        std::fs::write(&pending_db, staged).unwrap();
        let err = apply_staged_restore(&url).await.unwrap_err();
        assert!(err.contains("checksum"), "{err}");
        // Current database still opens with its users.
        let pool = iris_database::init_pool(&url).await.unwrap();
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(users, 3);
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Download a real backup, apply `sql` to the database inside
    /// it, and rebuild the container with an honest manifest and
    /// checksum, the way an attacker holding the file would. Any
    /// refusal must come from validation of the database itself.
    async fn mutated_container(s: &std::sync::Arc<AppState>, dir: &Path, sql: &str) -> Vec<u8> {
        let bytes = download_bytes(s, owner()).await;
        let validated = validate_upload(&bytes, usize::MAX).await.unwrap();
        let path = dir.join(format!("mutated-{}.db", uuid::Uuid::new_v4()));
        std::fs::copy(validated.db_file.path(), &path).unwrap();
        let _ = std::fs::remove_file(validated.db_file.path());
        let pool = sqlx::SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        sqlx::query(sql).execute(&pool).await.unwrap();
        pool.close().await;
        let db = std::fs::read(&path).unwrap();
        container_for(&db, validated.manifest.migrations.clone())
    }

    #[tokio::test]
    async fn planted_trigger_view_and_foreign_table_are_refused() {
        let dir = temp_dir("planted");
        let (s, _db, _url) = file_state(&dir).await;
        // A trigger that fires on the audit insert confirm performs
        // into the staged copy, and would persist past the swap.
        let trigger = mutated_container(
            &s,
            &dir,
            "CREATE TRIGGER evil AFTER INSERT ON audit_events BEGIN \
             UPDATE app_users SET role='owner' WHERE email='member@x.id'; END",
        )
        .await;
        let err = dry_run(
            State(s.clone()),
            Extension(owner()),
            Body::from(trigger.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "backup_foreign_object");
        let err = confirm(
            State(s.clone()),
            Extension(owner()),
            confirm_headers(),
            Body::from(trigger),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "backup_foreign_object");
        // The member was not promoted: nothing planted ran.
        let role: String = sqlx::query_scalar("SELECT role FROM app_users WHERE id='u-member'")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(role, "member");

        for sql in [
            "CREATE VIEW evil_view AS SELECT * FROM app_users",
            "CREATE TABLE evil_table (id INTEGER)",
            "CREATE INDEX evil_index ON app_users(email)",
        ] {
            let container = mutated_container(&s, &dir, sql).await;
            let err = validate_upload(&container, usize::MAX).await.unwrap_err();
            assert_eq!(err.1, "backup_foreign_object", "{sql}");
        }
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn planted_schema_under_legitimate_names_is_refused() {
        let dir = temp_dir("planted-schema");
        let (s, _db, _url) = file_state(&dir).await;
        // Each mutation keeps every object name on the allowlist;
        // only the stored schema SQL changes. A name-only check
        // passes all three.
        for sql in [
            // Expression index under a legitimate index name.
            "DROP INDEX idx_auth_sessions_user; \
             CREATE INDEX idx_auth_sessions_user ON auth_sessions(lower(user_id))",
            // Generated column on a legitimate table.
            "ALTER TABLE app_users ADD COLUMN evil TEXT \
             GENERATED ALWAYS AS (email) VIRTUAL",
            // CHECK constraint on a legitimate table.
            "ALTER TABLE app_users ADD COLUMN evil TEXT \
             CHECK (evil <> 'x')",
            // A legitimate index quietly repointed at other columns.
            "DROP INDEX idx_auth_sessions_user; \
             CREATE INDEX idx_auth_sessions_user ON auth_sessions(token_hash)",
        ] {
            let container = mutated_container(&s, &dir, sql).await;
            let err = validate_upload(&container, usize::MAX).await.unwrap_err();
            assert_eq!(err.1, "backup_foreign_object", "{sql}");
        }
        // The unmutated backup still validates: the comparison
        // accepts the real schema, guard table included.
        let bytes = download_bytes(&s, owner()).await;
        validate_upload(&bytes, usize::MAX).await.unwrap();
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_schema_sql_preserves_literals() {
        // Whitespace and quote characters inside a string literal
        // are schema. Collapsing or stripping them would let a
        // planted CHECK/default pass as the legitimate schema.
        assert_ne!(
            normalize_schema_sql("CHECK (x = 'a  b')"),
            normalize_schema_sql("CHECK (x = 'a b')")
        );
        assert_ne!(
            normalize_schema_sql("DEFAULT ''"),
            normalize_schema_sql("DEFAULT '\"'")
        );
        assert_ne!(
            normalize_schema_sql("DEFAULT 'it''s  here'"),
            normalize_schema_sql("DEFAULT 'it''s here'")
        );
        assert_ne!(
            normalize_schema_sql("DEFAULT X'00 11'"),
            normalize_schema_sql("DEFAULT X'0011'")
        );
        // Identifier quoting and layout outside literals are not
        // schema, including escaped quotes inside an identifier.
        assert_eq!(
            normalize_schema_sql("CREATE TABLE \"app_users\" (\n  `id` TEXT,\n  [email] TEXT\n);"),
            normalize_schema_sql("CREATE TABLE app_users ( id TEXT, email TEXT )")
        );
        assert_eq!(
            normalize_schema_sql("CREATE TABLE \"a\"\"b\" (id TEXT)"),
            "CREATE TABLE \"a\"\"b\" (id TEXT)"
        );
        // A quoted identifier with spaces or SQL tokens is not
        // the same schema as those tokens unquoted.
        assert_ne!(
            normalize_schema_sql("CREATE TABLE t (\"a b\" TEXT)"),
            normalize_schema_sql("CREATE TABLE t (a b TEXT)")
        );
        assert_ne!(
            normalize_schema_sql("CREATE TABLE t (\"x TEXT, y\" TEXT)"),
            normalize_schema_sql("CREATE TABLE t (x TEXT, y TEXT)")
        );
    }

    #[tokio::test]
    async fn planted_literal_and_integrity_evaluated_schema_are_refused() {
        let dir = temp_dir("planted-literal");
        let (s, _db, _url) = file_state(&dir).await;
        // Literal-only change under a legitimate table: the empty
        // signature default becomes a double-quote character. A
        // normalization that strips quote characters everywhere
        // reads this as the legitimate schema.
        let container = mutated_container(
            &s,
            &dir,
            "PRAGMA writable_schema=ON; \
             UPDATE sqlite_master SET sql=replace(sql, '''''', '''\"''') \
             WHERE name='signatures'",
        )
        .await;
        let err = validate_upload(&container, usize::MAX).await.unwrap_err();
        assert_eq!(err.1, "backup_foreign_object");
        // Expression index under a legitimate name whose expression
        // errors on the stored rows. integrity_check evaluates it,
        // so the schema comparison must refuse the file first and
        // the error must be the foreign-object one.
        let container = mutated_container(
            &s,
            &dir,
            "PRAGMA writable_schema=ON; \
             UPDATE sqlite_master SET sql='CREATE INDEX idx_audit_events_time \
             ON audit_events(json_extract(created_at, ''$''))' \
             WHERE name='idx_audit_events_time'",
        )
        .await;
        let err = validate_upload(&container, usize::MAX).await.unwrap_err();
        assert_eq!(err.1, "backup_foreign_object");
        // The unmutated backup still validates.
        let bytes = download_bytes(&s, owner()).await;
        validate_upload(&bytes, usize::MAX).await.unwrap();
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A body stream gated by the test: pending until released,
    /// then the whole payload at once. Lets a test land a role
    /// change while the upload is still in flight.
    struct Gate {
        state: std::sync::Arc<std::sync::Mutex<GateState>>,
        payload: Option<Bytes>,
    }
    struct GateState {
        released: bool,
        polled: bool,
        waker: Option<std::task::Waker>,
    }
    impl tokio_stream::Stream for Gate {
        type Item = Result<Bytes, std::io::Error>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            let mut state = self.state.lock().unwrap();
            state.polled = true;
            if !state.released {
                state.waker = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            drop(state);
            std::task::Poll::Ready(self.payload.take().map(Ok))
        }
    }

    #[tokio::test]
    async fn owner_demoted_during_upload_cannot_stage_restore() {
        let dir = temp_dir("demote-upload");
        let (s, db, _url) = file_state(&dir).await;
        let bytes = download_bytes(&s, owner()).await;
        let state = std::sync::Arc::new(std::sync::Mutex::new(GateState {
            released: false,
            polled: false,
            waker: None,
        }));
        let body = Body::from_stream(Gate {
            state: state.clone(),
            payload: Some(Bytes::from(bytes)),
        });
        let task = tokio::spawn(confirm(
            State(s.clone()),
            Extension(owner()),
            confirm_headers(),
            body,
        ));
        // Wait until the upload is in flight, then demote.
        loop {
            if state.lock().unwrap().polled {
                break;
            }
            tokio::task::yield_now().await;
        }
        sqlx::query("UPDATE app_users SET role='admin' WHERE id='u-owner'")
            .execute(&s.pool)
            .await
            .unwrap();
        {
            let mut state = state.lock().unwrap();
            state.released = true;
            if let Some(waker) = state.waker.take() {
                waker.wake();
            }
        }
        let err = task.await.unwrap().unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::FORBIDDEN, "forbidden"));
        let (pending_db, pending_json) = pending_paths(&db);
        assert!(
            !pending_db.exists() && !pending_json.exists(),
            "demoted owner must not stage a restore"
        );
        // No temp upload left behind either.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".iris-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancelled_confirm_removes_its_temp_upload() {
        let dir = temp_dir("cancel-confirm");
        let (s, _db, _url) = file_state(&dir).await;
        let bytes = download_bytes(&s, owner()).await;
        // Hold the restore lock so the confirm parks after its
        // upload lands, the exact await a disconnect drops.
        let guard = restore_lock().lock().await;
        let task = tokio::spawn(confirm(
            State(s.clone()),
            Extension(owner()),
            confirm_headers(),
            Body::from(bytes),
        ));
        // Wait for the upload temp to appear beside the database.
        let mut upload_seen = false;
        for _ in 0..1000 {
            upload_seen = std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .any(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".iris-restore-upload-")
                });
            if upload_seen {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(upload_seen, "upload temp never appeared");
        task.abort();
        let _ = task.await;
        drop(guard);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".iris-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "cancelled confirm left temp files: {leftovers:?}"
        );
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn database_without_active_owner_is_refused() {
        let dir = temp_dir("no-owner");
        let (s, _db, _url) = file_state(&dir).await;
        for sql in [
            "UPDATE app_users SET role='admin' WHERE role='owner'",
            "UPDATE app_users SET status='disabled' WHERE role='owner'",
        ] {
            let container = mutated_container(&s, &dir, sql).await;
            let err = dry_run(State(s.clone()), Extension(owner()), Body::from(container))
                .await
                .unwrap_err();
            assert_eq!(err.1, "backup_no_active_owner", "{sql}");
        }
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn migration_gap_is_refused() {
        let dir = temp_dir("migration-gap");
        let (s, _db, _url) = file_state(&dir).await;
        // Checksums still match; the recorded set is not a prefix.
        let container =
            mutated_container(&s, &dir, "DELETE FROM _sqlx_migrations WHERE version = 2").await;
        // The prefix check inside inspection fires before the
        // manifest cross-check, so the code is the schema refusal.
        let validated_err = validate_upload(&container, usize::MAX).await.unwrap_err();
        assert_eq!(validated_err.1, "backup_schema_invalid");
        s.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A body stream that records whether it was ever polled, so a
    /// test can prove the owner gate answered before any body read.
    struct PollWatch {
        polled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl tokio_stream::Stream for PollWatch {
        type Item = Result<Bytes, std::io::Error>;
        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.polled.store(true, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn non_owner_upload_body_is_never_read() {
        let s = memory_state().await;
        for u in [admin(), member()] {
            let polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let body = Body::from_stream(PollWatch {
                polled: polled.clone(),
            });
            let err = dry_run(State(s.clone()), Extension(u.clone()), body)
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
            assert!(
                !polled.load(std::sync::atomic::Ordering::SeqCst),
                "dry-run read a non-owner body"
            );
            let polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let body = Body::from_stream(PollWatch {
                polled: polled.clone(),
            });
            let err = confirm(State(s.clone()), Extension(u), confirm_headers(), body)
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
            assert!(
                !polled.load(std::sync::atomic::Ordering::SeqCst),
                "confirm read a non-owner body"
            );
        }
    }

    #[tokio::test]
    async fn upload_streaming_enforces_cap_and_cleans_up() {
        let dir = temp_dir("stream-cap");
        // Two chunks, cap between them: refused, temp removed.
        let body = Body::from_stream(tokio_stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'a'; 64])),
            Ok(Bytes::from(vec![b'b'; 64])),
        ]));
        let err = stream_body_to_temp(body, &dir, 100).await.unwrap_err();
        assert_eq!(err.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.1, "backup_too_large");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "over-cap upload temp must be removed"
        );
        // Under the cap the chunks land in order in one file.
        let body = Body::from_stream(tokio_stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ]));
        let path = stream_body_to_temp(body, &dir, 100).await.unwrap();
        assert_eq!(std::fs::read(path.path()).unwrap(), b"hello world");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
