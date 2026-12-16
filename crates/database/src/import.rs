//! IMAP import rows (Slice B): jobs, per-folder progress and the
//! dedupe ledger (migration 023). The source app password never
//! reaches this layer; it lives only in the API worker's memory.
//! Error codes stored here are fixed strings chosen by the API,
//! never raw text from the source server.

use sqlx::{Error as SqlxError, FromRow, SqlitePool};

/// One `import_jobs` row.
#[derive(Debug, Clone, FromRow)]
pub struct ImportJobRow {
    pub id: String,
    pub user_id: String,
    pub mailbox_id: String,
    pub host: String,
    pub port: i64,
    pub tls_mode: String,
    pub username: String,
    pub status: String,
    pub cancel_requested: i64,
    pub limit_reached: i64,
    pub total_messages: i64,
    pub imported: i64,
    pub skipped_duplicates: i64,
    pub skipped_too_large: i64,
    pub failed_messages: i64,
    pub bytes_imported: i64,
    pub error_code: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

/// One `import_job_folders` row.
#[derive(Debug, Clone, FromRow)]
pub struct ImportFolderRow {
    pub job_id: String,
    pub source_name: String,
    pub target_name: String,
    pub status: String,
    pub total: i64,
    pub imported: i64,
    pub skipped: i64,
    pub failed: i64,
    pub error_code: Option<String>,
}

/// Live counters the worker writes as it goes. One struct so a
/// progress write is one statement for the job and one for the
/// folder, never a column at a time.
#[derive(Debug, Clone, Copy, Default)]
pub struct JobCounters {
    pub total_messages: i64,
    pub imported: i64,
    pub skipped_duplicates: i64,
    pub skipped_too_large: i64,
    pub failed_messages: i64,
    pub bytes_imported: i64,
}

/// Per-folder counters, same shape as the folder row.
#[derive(Debug, Clone, Copy, Default)]
pub struct FolderCounters {
    pub total: i64,
    pub imported: i64,
    pub skipped: i64,
    pub failed: i64,
}

const JOB_COLUMNS: &str = "id, user_id, mailbox_id, host, port, tls_mode, username, \
    status, cancel_requested, limit_reached, total_messages, imported, \
    skipped_duplicates, skipped_too_large, failed_messages, bytes_imported, \
    error_code, created_at, started_at, finished_at";

/// Insert a queued job. The partial unique index (one active job
/// per user) is the guard; a second active job for the same user
/// fails here with a constraint error and the handler maps it to
/// 409. Returns the row as stored.
#[allow(clippy::too_many_arguments)]
pub async fn create_job(
    pool: &SqlitePool,
    id: &str,
    user_id: &str,
    mailbox_id: &str,
    host: &str,
    port: i64,
    tls_mode: &str,
    username: &str,
    now: &str,
) -> Result<ImportJobRow, SqlxError> {
    sqlx::query(
        "INSERT INTO import_jobs \
         (id, user_id, mailbox_id, host, port, tls_mode, username, status, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?)",
    )
    .bind(id)
    .bind(user_id)
    .bind(mailbox_id)
    .bind(host)
    .bind(port)
    .bind(tls_mode)
    .bind(username)
    .bind(now)
    .execute(pool)
    .await?;
    load_job(pool, id).await?.ok_or(SqlxError::RowNotFound)
}

/// One job by id, whoever owns it. Callers check ownership before
/// showing it; the worker loads its own job this way.
pub async fn load_job(pool: &SqlitePool, id: &str) -> Result<Option<ImportJobRow>, SqlxError> {
    sqlx::query_as(&format!(
        "SELECT {JOB_COLUMNS} FROM import_jobs WHERE id = ?"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// A user's recent jobs for one mailbox, newest first.
pub async fn list_jobs(
    pool: &SqlitePool,
    user_id: &str,
    mailbox_id: &str,
    limit: i64,
) -> Result<Vec<ImportJobRow>, SqlxError> {
    sqlx::query_as(&format!(
        "SELECT {JOB_COLUMNS} FROM import_jobs \
         WHERE user_id = ? AND mailbox_id = ? ORDER BY created_at DESC, id DESC LIMIT ?"
    ))
    .bind(user_id)
    .bind(mailbox_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Folder progress rows for one job, in walk order (rowid order is
/// insertion order, which is the order the worker walks them).
pub async fn list_folders(
    pool: &SqlitePool,
    job_id: &str,
) -> Result<Vec<ImportFolderRow>, SqlxError> {
    sqlx::query_as(
        "SELECT job_id, source_name, target_name, status, total, imported, \
         skipped, failed, error_code FROM import_job_folders \
         WHERE job_id = ? ORDER BY rowid",
    )
    .bind(job_id)
    .fetch_all(pool)
    .await
}

/// Jobs active right now across all users (the global cap check).
pub async fn count_active_jobs(pool: &SqlitePool) -> Result<i64, SqlxError> {
    sqlx::query_scalar("SELECT COUNT(*) FROM import_jobs WHERE status IN ('queued', 'running')")
        .fetch_one(pool)
        .await
}

/// Jobs this user started since `since` (RFC3339), for the start
/// rate limit.
pub async fn count_jobs_started_since(
    pool: &SqlitePool,
    user_id: &str,
    since: &str,
) -> Result<i64, SqlxError> {
    sqlx::query_scalar("SELECT COUNT(*) FROM import_jobs WHERE user_id = ? AND created_at > ?")
        .bind(user_id)
        .bind(since)
        .fetch_one(pool)
        .await
}

/// Mark a queued job running. Returns false when the job is no
/// longer queued (cancelled before the worker picked it up, or
/// interrupted by a restart), so the worker stops instead of
/// resurrecting it.
pub async fn mark_running(pool: &SqlitePool, id: &str, now: &str) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE import_jobs SET status = 'running', started_at = ? \
         WHERE id = ? AND status = 'queued'",
    )
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Ask a job to cancel. Only an active job can be asked; returns
/// false for a finished or missing job. The worker polls the flag
/// between messages and lands the job in `cancelled` itself, so
/// counters stay consistent with what was actually copied.
pub async fn request_cancel(pool: &SqlitePool, id: &str) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE import_jobs SET cancel_requested = 1 \
         WHERE id = ? AND status IN ('queued', 'running')",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Whether cancellation was requested for this job.
pub async fn cancel_requested(pool: &SqlitePool, id: &str) -> Result<bool, SqlxError> {
    let flag: Option<i64> =
        sqlx::query_scalar("SELECT cancel_requested FROM import_jobs WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(flag == Some(1))
}

/// Write live job counters. Called by the worker as it goes; the
/// UI polls the row, so progress needs no other channel.
pub async fn update_job_counters(
    pool: &SqlitePool,
    id: &str,
    counters: &JobCounters,
) -> Result<(), SqlxError> {
    sqlx::query(
        "UPDATE import_jobs SET total_messages = ?, imported = ?, \
         skipped_duplicates = ?, skipped_too_large = ?, failed_messages = ?, \
         bytes_imported = ? WHERE id = ?",
    )
    .bind(counters.total_messages)
    .bind(counters.imported)
    .bind(counters.skipped_duplicates)
    .bind(counters.skipped_too_large)
    .bind(counters.failed_messages)
    .bind(counters.bytes_imported)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Land a job in its final status with final counters. Only an
/// active job can land; a job already landed (or interrupted by a
/// restart while this worker was finishing) keeps its status and
/// this returns false.
#[allow(clippy::too_many_arguments)]
pub async fn finish_job(
    pool: &SqlitePool,
    id: &str,
    status: &str,
    error_code: Option<&str>,
    limit_reached: bool,
    counters: &JobCounters,
    now: &str,
) -> Result<bool, SqlxError> {
    let done = sqlx::query(
        "UPDATE import_jobs SET status = ?, error_code = ?, limit_reached = ?, \
         total_messages = ?, imported = ?, skipped_duplicates = ?, \
         skipped_too_large = ?, failed_messages = ?, bytes_imported = ?, \
         finished_at = ? \
         WHERE id = ? AND status IN ('queued', 'running')",
    )
    .bind(status)
    .bind(error_code)
    .bind(i64::from(limit_reached))
    .bind(counters.total_messages)
    .bind(counters.imported)
    .bind(counters.skipped_duplicates)
    .bind(counters.skipped_too_large)
    .bind(counters.failed_messages)
    .bind(counters.bytes_imported)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Startup sweep: a job left queued or running by a previous
/// process can never resume, because its password lived only in
/// that process's memory. Mark it interrupted so the user sees an
/// honest state and can start again. Returns rows changed.
pub async fn mark_interrupted(pool: &SqlitePool, now: &str) -> Result<u64, SqlxError> {
    let done = sqlx::query(
        "UPDATE import_jobs SET status = 'interrupted', \
         error_code = 'import_interrupted', finished_at = ? \
         WHERE status IN ('queued', 'running')",
    )
    .bind(now)
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

/// Insert one folder progress row (pending). A duplicate source
/// name in the same job is ignored: LIST should not repeat a
/// folder, and if it does, walking it twice would double-count.
pub async fn create_folder(
    pool: &SqlitePool,
    job_id: &str,
    source_name: &str,
    target_name: &str,
    status: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT OR IGNORE INTO import_job_folders \
         (job_id, source_name, target_name, status) VALUES (?, ?, ?, ?)",
    )
    .bind(job_id)
    .bind(source_name)
    .bind(target_name)
    .bind(status)
    .execute(pool)
    .await?;
    Ok(())
}

/// Write one folder's status and counters.
pub async fn update_folder(
    pool: &SqlitePool,
    job_id: &str,
    source_name: &str,
    status: &str,
    counters: &FolderCounters,
    error_code: Option<&str>,
) -> Result<(), SqlxError> {
    sqlx::query(
        "UPDATE import_job_folders SET status = ?, total = ?, imported = ?, \
         skipped = ?, failed = ?, error_code = ? \
         WHERE job_id = ? AND source_name = ?",
    )
    .bind(status)
    .bind(counters.total)
    .bind(counters.imported)
    .bind(counters.skipped)
    .bind(counters.failed)
    .bind(error_code)
    .bind(job_id)
    .bind(source_name)
    .execute(pool)
    .await?;
    Ok(())
}

/// Whether this mailbox already holds a message with this dedupe
/// key (imported through IRIS, or found by the JMAP header lookup
/// and recorded).
pub async fn already_imported(
    pool: &SqlitePool,
    mailbox_id: &str,
    message_key_hash: &str,
) -> Result<bool, SqlxError> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM imported_messages \
         WHERE mailbox_id = ? AND message_key_hash = ?",
    )
    .bind(mailbox_id)
    .bind(message_key_hash)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Record a message in the dedupe ledger. Insert-or-ignore: the
/// same key recorded twice (two folders holding one message in a
/// single job, checked before either insert lands) is one row.
pub async fn record_imported(
    pool: &SqlitePool,
    mailbox_id: &str,
    message_key_hash: &str,
    job_id: &str,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT OR IGNORE INTO imported_messages \
         (mailbox_id, message_key_hash, job_id, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(mailbox_id)
    .bind(message_key_hash)
    .bind(job_id)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}
