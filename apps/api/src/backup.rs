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
//! from the database, and audited. Uploaded file names are never
//! used: every path is derived from `DATABASE_URL` plus a fixed
//! suffix, so path traversal through a crafted name has nowhere to
//! land. Treat a backup file like a password: it contains session
//! token hashes and sealed two-factor secrets.

use crate::admin::require_owner;
use crate::single_instance::database_path_for_url;
use crate::{audit, ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    body::Bytes,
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
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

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

async fn inspect_pool(pool: &sqlx::SqlitePool) -> Result<Inspect, ApiError> {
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
    let tables: HashSet<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table'")
            .fetch_all(pool)
            .await
            .map_err(|_| invalid("backup_not_sqlite"))?
            .into_iter()
            .collect();
    if REQUIRED_TABLES.iter().any(|t| !tables.contains(*t)) {
        return Err(invalid("backup_schema_invalid"));
    }
    let applied: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version")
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
    let tmp = work_dir.join(format!(".iris-backup-{}.db", uuid::Uuid::new_v4()));
    let vacuum = sqlx::query("VACUUM INTO ?")
        .bind(tmp.to_string_lossy().into_owned())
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
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        let inspect = inspect_db_file(&tmp).await?;
        let db_bytes = tokio::fs::read(&tmp).await.map_err(|e| {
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
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(sibling(&tmp, "-wal"));
    let _ = std::fs::remove_file(sibling(&tmp, "-shm"));
    result
}

#[derive(Debug)]
struct Validated {
    manifest: Manifest,
    db_bytes: Vec<u8>,
    inspect: Inspect,
}

/// Full validation of an uploaded container: size, framing,
/// manifest shape, checksum, SQLite magic, then a read-only
/// inspection of the database itself, cross-checked against the
/// manifest. Any mismatch is a refusal with a specific code; there
/// is no partial accept.
async fn validate_upload(bytes: &[u8], max_bytes: usize) -> Result<Validated, ApiError> {
    if bytes.len() > max_bytes {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "backup_too_large"));
    }
    let Some(rest) = bytes.strip_prefix(MAGIC) else {
        return Err(invalid("backup_invalid_format"));
    };
    let Some(newline) = rest
        .iter()
        .take(MAX_MANIFEST_BYTES)
        .position(|b| *b == b'\n')
    else {
        return Err(invalid("backup_invalid_format"));
    };
    let manifest: Manifest =
        serde_json::from_slice(&rest[..newline]).map_err(|_| invalid("backup_invalid_format"))?;
    let db_bytes = &rest[newline + 1..];
    if manifest.format_version != FORMAT_VERSION
        || manifest.kind != KIND
        || manifest.scope != SCOPE
        || manifest.mailbox_data_included
    {
        return Err(invalid("backup_invalid_format"));
    }
    if manifest.db_bytes != db_bytes.len() as u64 {
        return Err(invalid("backup_manifest_mismatch"));
    }
    if sha256_hex(db_bytes) != manifest.db_sha256.to_lowercase() {
        return Err(invalid("backup_checksum_mismatch"));
    }
    if !db_bytes.starts_with(SQLITE_MAGIC) {
        return Err(invalid("backup_not_sqlite"));
    }
    // Inspect from a temp file: SQLite needs a file (or a URI) and
    // the upload must stay byte-identical for staging.
    let tmp = std::env::temp_dir().join(format!("iris-restore-check-{}.db", uuid::Uuid::new_v4()));
    let write = write_atomic(&tmp, db_bytes);
    let inspect = match write {
        Ok(()) => inspect_db_file(&tmp).await,
        Err(e) => {
            tracing::error!("restore check temp write failed: {e}");
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed"))
        }
    };
    let _ = std::fs::remove_file(&tmp);
    let inspect = inspect?;
    if inspect.migrations != manifest.migrations
        || inspect.latest_migration != manifest.latest_migration
    {
        return Err(invalid("backup_manifest_mismatch"));
    }
    Ok(Validated {
        manifest,
        db_bytes: db_bytes.to_vec(),
        inspect,
    })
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
        "warnings": [
            "This backup holds the IRIS database only. Mailbox content lives in Stalwart and is not in this file.",
            "Confirming stages the restore. It applies on the next IRIS restart, not at once.",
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
/// Changes nothing.
pub(crate) async fn dry_run(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    body: Bytes,
) -> ApiResult {
    require_owner_now(&s, &u).await?;
    let validated = validate_upload(&body, MAX_BACKUP_UPLOAD_BYTES).await?;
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
    Ok(Json(report_json(&validated)).into_response())
}

/// Insert the restore audit row into the staged copy, so the trail
/// survives the swap and shows who staged it. Best effort: a
/// backup from before the audit reshaping (migration 014) has no
/// matching columns, and refusing that restore over an audit row
/// would be worse than a missing row. The sidecar and the
/// pre-restore backup still record the act.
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
/// confirm header. Never touches the live database file.
pub(crate) async fn confirm(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    require_owner_now(&s, &u).await?;
    let confirmed = headers
        .get("x-iris-restore-confirm")
        .and_then(|v| v.to_str().ok())
        == Some(CONFIRM_WORD);
    if !confirmed {
        return Err(err(StatusCode::BAD_REQUEST, "restore_confirm_required"));
    }
    let _guard = restore_lock().lock().await;
    let path = db_path(&s)?;
    let (pending_db, pending_json) = pending_paths(&path);
    if pending_db.exists() || pending_json.exists() {
        return Err(err(StatusCode::CONFLICT, "restore_already_pending"));
    }
    let validated = validate_upload(&body, MAX_BACKUP_UPLOAD_BYTES).await?;

    // Automatic backup of the current state first. If this fails,
    // nothing is staged.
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
    let staging = dir.join(format!(".iris-restore-staging-{}.db", uuid::Uuid::new_v4()));
    let staged = async {
        write_atomic(&staging, &validated.db_bytes).map_err(|e| {
            tracing::error!("restore staging write failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        audit_into_staged(
            &staging,
            &u,
            json!({
                "backup_created_at": validated.manifest.created_at,
                "latest_migration": validated.manifest.latest_migration,
                "pre_restore_backup": pre_name,
            }),
        )
        .await;
        // The audit insert changed the bytes; checksum what will
        // actually be swapped in.
        let final_bytes = std::fs::read(&staging).map_err(|e| {
            tracing::error!("restore staging read failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        let sidecar = PendingSidecar {
            db_sha256: sha256_hex(&final_bytes),
            db_bytes: final_bytes.len() as u64,
            latest_migration: validated.manifest.latest_migration,
            backup_created_at: validated.manifest.created_at.clone(),
            staged_at: iris_auth::now(),
            staged_by: u.email.clone(),
            pre_restore_backup: pre_name.clone(),
        };
        std::fs::rename(&staging, &pending_db).map_err(|e| {
            tracing::error!("restore staging rename failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed")
        })?;
        let sidecar_json = serde_json::to_vec(&sidecar).unwrap_or_default();
        if let Err(e) = write_atomic(&pending_json, &sidecar_json) {
            // No sidecar, no restore: startup would refuse the
            // orphan staged file, so remove it now instead.
            let _ = std::fs::remove_file(&pending_db);
            tracing::error!("restore sidecar write failed: {e}");
            return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed"));
        }
        let _ = sync_dir(dir);
        Ok::<(), ApiError>(())
    }
    .await;
    if staged.is_err() {
        let _ = std::fs::remove_file(&staging);
    }
    staged?;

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
        "message": "Restore staged. Restart IRIS to apply it. The current database was backed up first.",
    }))
    .into_response())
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
    let bytes = std::fs::read(&pending_db)
        .map_err(|e| format!("cannot read staged restore {}: {e}", pending_db.display()))?;
    if bytes.len() as u64 != sidecar.db_bytes || sha256_hex(&bytes) != sidecar.db_sha256 {
        return Err(format!(
            "staged restore {} does not match its checksum; refusing to swap it in. \
             Remove {} and {} to start on the current database",
            pending_db.display(),
            pending_db.display(),
            pending_json.display()
        ));
    }
    if !bytes.starts_with(SQLITE_MAGIC) {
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
    use axum::body::to_bytes;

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
            Bytes::from(bytes.clone()),
        )
        .await
        .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["mailbox_data_included"], false);
        assert_eq!(body["counts"]["users"], 3);
        assert_eq!(body["restart_required"], true);

        // Admin and member cannot even dry-run.
        for u in [admin(), member()] {
            let err = dry_run(State(s.clone()), Extension(u), Bytes::from(bytes.clone()))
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
        assert_eq!(err.1, "backup_schema_invalid");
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
        let err = validate_upload(&container_for(&validated.db_bytes, lying), usize::MAX)
            .await
            .unwrap_err();
        assert_eq!(err.1, "backup_manifest_mismatch");

        // Database migrated by a newer binary: a recorded version
        // past everything this binary ships.
        let dir = temp_dir("newer");
        let path = dir.join("newer.db");
        std::fs::write(&path, &validated.db_bytes).unwrap();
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
            Bytes::from(bytes.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "restore_confirm_required");
        // Admin cannot confirm even with the header.
        let err = confirm(
            State(s.clone()),
            Extension(admin()),
            confirm_headers(),
            Bytes::from(bytes.clone()),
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
            Bytes::from(bytes.clone()),
        )
        .await
        .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["staged"], true);
        assert_eq!(body["restart_required"], true);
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
            Bytes::from(bytes.clone()),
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
            Bytes::from(bytes),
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
            Bytes::from(bytes),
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
}
