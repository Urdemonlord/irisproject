//! IMAP import (Slice B): copy mail from a user-supplied IMAP
//! server (Gmail with an app password, or any IMAP host) into the
//! user's own personal mailbox, as a background job.
//!
//! The source password exists only in the worker task's memory.
//! It is never written to the database, the audit trail or a log;
//! job rows hold host, port, TLS mode and username for the user's
//! own history, and fixed error codes instead of server text. A
//! restart therefore cannot resume a job: startup marks active
//! rows `interrupted` and the user starts again, with dedupe
//! skipping everything already copied.
//!
//! Destination is the user's own personal mailbox only. Shared
//! mailboxes are refused: a shared mailbox is a Stalwart Group
//! with no credential of its own, members hold grants that can be
//! revoked mid-job, and imported mail would land in a team inbox
//! under one member's source credentials. That needs its own
//! design (who may import into a team mailbox, what happens on
//! revoke), so it is not smuggled into this slice.
//!
//! Dedupe is idempotent per destination mailbox. The ledger
//! (`imported_messages`) keys on the Message-ID hash, or on the
//! source identity (host, username hash, folder, UIDVALIDITY,
//! UID) when a message has no Message-ID. A message already in
//! the mailbox but never imported through IRIS is caught by a
//! JMAP header lookup before its body is downloaded. One copy
//! wins: a message sitting in several source folders (Gmail
//! labels) lands in the first folder walked, canonical folders
//! first, and later copies count as skipped duplicates.
//!
//! SSRF rules live in `iris_mail::imap`: public addresses only,
//! resolved once and pinned, ports 993/143 only, LOGIN only
//! inside TLS. The handler resolves once up front so a blocked
//! host fails fast; the worker resolves again and validates its
//! own answer, which is the check that counts.

use crate::{
    audit, mailbox_creds, owned_mailbox, ApiError, ApiResult, AppState, Creds, CurrentUser, S,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_auth as auth;
use iris_config::limits::{
    IMPORT_HEADER_BATCH, MAX_CONCURRENT_IMPORT_JOBS, MAX_IMPORT_FOLDERS,
    MAX_IMPORT_MESSAGES_PER_JOB, MAX_IMPORT_MESSAGE_BYTES, MAX_IMPORT_STARTS_PER_HOUR,
    MAX_IMPORT_TOTAL_BYTES,
};
use iris_database::import as import_db;
use iris_mail::imap::{
    self, CancelSignal, FolderTarget, ImapClient, ImapError, MessageMeta, RemoteFolder, TlsMode,
};
use iris_mail::{Folder, MailError, CUSTOM_ROLE};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartBody {
    host: String,
    port: u16,
    tls: String,
    username: String,
    password: String,
}

fn job_json(
    job: &import_db::ImportJobRow,
    folders: &[import_db::ImportFolderRow],
) -> serde_json::Value {
    json!({
        "id": job.id,
        "mailbox_id": job.mailbox_id,
        "host": job.host,
        "port": job.port,
        "tls": job.tls_mode,
        "username": job.username,
        "status": job.status,
        "cancel_requested": job.cancel_requested != 0,
        "limit_reached": job.limit_reached != 0,
        "total_messages": job.total_messages,
        "imported": job.imported,
        "skipped_duplicates": job.skipped_duplicates,
        "skipped_too_large": job.skipped_too_large,
        "failed_messages": job.failed_messages,
        "bytes_imported": job.bytes_imported,
        "error_code": job.error_code,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
        "folders": folders.iter().map(|f| json!({
            "source_name": f.source_name,
            "target_name": f.target_name,
            "status": f.status,
            "total": f.total,
            "imported": f.imported,
            "skipped": f.skipped,
            "failed": f.failed,
            "error_code": f.error_code,
        })).collect::<Vec<_>>(),
    })
}

async fn job_with_folders(
    s: &AppState,
    job: &import_db::ImportJobRow,
) -> Result<serde_json::Value, ApiError> {
    let folders = import_db::list_folders(&s.pool, &job.id).await?;
    Ok(job_json(job, &folders))
}

/// The job must belong to this user and this mailbox. Anything
/// else is the same 404 as a missing job, so job ids cannot be
/// probed across users.
async fn owned_job(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    job_id: &str,
) -> Result<import_db::ImportJobRow, ApiError> {
    import_db::load_job(&s.pool, job_id)
        .await?
        .filter(|job| job.user_id == u.user_id && job.mailbox_id == mailbox_id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))
}

pub(crate) async fn start(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
    Json(body): Json<StartBody>,
) -> ApiResult {
    let mailbox = owned_mailbox(&s, &u, &mailbox_id).await?;
    if mailbox.is_shared() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "import_shared_not_supported",
        ));
    }
    let creds = mailbox_creds(&u, &mailbox_id)?.clone();
    let host = body.host.trim().to_lowercase();
    let username = body.username.trim().to_string();
    let tls = TlsMode::parse(body.tls.trim())
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "import_invalid_tls"))?;
    let invalid = |code| ApiError(StatusCode::BAD_REQUEST, code);
    imap::validate_host(&host).map_err(|_| invalid("import_host_blocked"))?;
    imap::validate_port_tls(body.port, tls).map_err(|_| invalid("import_invalid_port"))?;
    if username.is_empty() || username.len() > 254 || username.chars().any(|c| c.is_control()) {
        return Err(invalid("import_invalid_username"));
    }
    if body.password.is_empty()
        || body.password.len() > 512
        || body.password.chars().any(|c| c.is_control())
    {
        return Err(invalid("import_invalid_password"));
    }
    // Fail fast on a blocked or unresolvable host. This lookup is
    // only for the error message; the worker resolves again and
    // validates the answer it actually dials.
    imap::resolve_public(&host, body.port)
        .await
        .map_err(|err| match err {
            ImapError::Blocked(_) => invalid("import_host_blocked"),
            _ => invalid("import_host_unreachable"),
        })?;
    let since = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    if import_db::count_jobs_started_since(&s.pool, &u.user_id, &since).await?
        >= MAX_IMPORT_STARTS_PER_HOUR
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "import_too_many_starts",
        ));
    }
    if import_db::count_active_jobs(&s.pool).await? >= MAX_CONCURRENT_IMPORT_JOBS {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "import_busy"));
    }
    let job_id = uuid::Uuid::new_v4().to_string();
    let job = import_db::create_job(
        &s.pool,
        &job_id,
        &u.user_id,
        &mailbox_id,
        &host,
        i64::from(body.port),
        tls.as_str(),
        &username,
        &auth::now(),
    )
    .await
    .map_err(|err| {
        // The partial unique index is the one-active-job guard.
        if err
            .as_database_error()
            .is_some_and(|db| db.is_unique_violation())
        {
            ApiError(StatusCode::CONFLICT, "import_already_running")
        } else {
            ApiError::from(err)
        }
    })?;
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::IMPORT_START,
        Some("mailbox"),
        Some(&mailbox_id),
        json!({ "host": host, "port": body.port, "tls": tls.as_str() }),
        Some(&u.ip),
    )
    .await;
    let run = JobRun {
        state: s.clone(),
        job_id: job.id.clone(),
        user_id: u.user_id.clone(),
        actor_email: u.email.clone(),
        ip: u.ip.clone(),
        mailbox_id: mailbox_id.clone(),
        account_id: mailbox.account_id,
        creds,
        host,
        port: body.port,
        tls,
        username,
        password: body.password.into_bytes(),
        download_limit_bytes: MAX_IMPORT_TOTAL_BYTES,
    };
    tokio::spawn(run_job(
        run,
        |host, port, tls, username, password| async move {
            imap::connect(&host, port, tls, &username, &password).await
        },
    ));
    let value = job_with_folders(&s, &job).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "job": value }))).into_response())
}

pub(crate) async fn list_jobs(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
) -> ApiResult {
    owned_mailbox(&s, &u, &mailbox_id).await?;
    let jobs = import_db::list_jobs(&s.pool, &u.user_id, &mailbox_id, 20).await?;
    let mut out = Vec::with_capacity(jobs.len());
    for job in &jobs {
        out.push(job_with_folders(&s, job).await?);
    }
    Ok(Json(json!({ "jobs": out })).into_response())
}

pub(crate) async fn get_job(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, job_id)): Path<(String, String)>,
) -> ApiResult {
    owned_mailbox(&s, &u, &mailbox_id).await?;
    let job = owned_job(&s, &u, &mailbox_id, &job_id).await?;
    Ok(Json(json!({ "job": job_with_folders(&s, &job).await? })).into_response())
}

pub(crate) async fn cancel_job(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, job_id)): Path<(String, String)>,
) -> ApiResult {
    crate::owned_mailbox_write(&s, &u, &mailbox_id).await?;
    let job = owned_job(&s, &u, &mailbox_id, &job_id).await?;
    if !import_db::request_cancel(&s.pool, &job.id).await? {
        return Err(ApiError(StatusCode::CONFLICT, "import_not_running"));
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::IMPORT_CANCEL,
        Some("mailbox"),
        Some(&mailbox_id),
        json!({ "job_id": job.id }),
        Some(&u.ip),
    )
    .await;
    let job = owned_job(&s, &u, &mailbox_id, &job_id).await?;
    Ok(Json(json!({ "job": job_with_folders(&s, &job).await? })).into_response())
}

/// Startup sweep, called once before serving: jobs a previous
/// process left active can never resume (their passwords died
/// with it), so they land as `interrupted` instead of running
/// forever in the UI.
pub(crate) async fn mark_interrupted(s: &AppState) {
    match import_db::mark_interrupted(&s.pool, &auth::now()).await {
        Ok(0) => {}
        Ok(n) => tracing::info!("import: marked {n} interrupted job(s) from a previous run"),
        Err(err) => tracing::warn!("import: interrupted sweep failed: {err}"),
    }
}

/// Everything the worker needs. The password is bytes so it can
/// be overwritten after LOGIN; the String copy handed to the
/// connector is dropped when connect returns.
struct JobRun {
    state: Arc<AppState>,
    job_id: String,
    user_id: String,
    actor_email: String,
    ip: String,
    mailbox_id: String,
    account_id: String,
    creds: Creds,
    host: String,
    port: u16,
    tls: TlsMode,
    username: String,
    password: Vec<u8>,
    /// Total bytes this job may download from the source server,
    /// every socket byte counted. Production sets
    /// MAX_IMPORT_TOTAL_BYTES; tests set a small cap so the
    /// limit path runs without moving 500 MB.
    download_limit_bytes: u64,
}

fn imap_error_code(err: &ImapError) -> &'static str {
    match err {
        ImapError::Blocked(_) => "import_host_blocked",
        ImapError::Auth => "import_auth_failed",
        ImapError::Unavailable(_) => "import_unreachable",
        ImapError::Protocol(_) => "import_protocol_error",
        ImapError::TooLarge => "import_message_too_large",
        // Neither lands as a failed job: cancel and the download
        // cap are mapped to their own outcomes before this code
        // is used. The arms keep the match honest if a new call
        // site forgets.
        ImapError::DownloadLimit => "import_limit_reached",
        ImapError::Cancelled => "import_cancelled",
    }
}

/// Dedupe key for one message. Message-ID when there is one;
/// otherwise the source identity, which is stable across reruns
/// as long as UIDVALIDITY holds. Only the hash is stored.
fn dedupe_key(
    run: &JobRun,
    folder: &RemoteFolder,
    uid_validity: Option<u64>,
    meta: &MessageMeta,
) -> String {
    match &meta.message_id {
        Some(message_id) => auth::hash_token(&format!("mid:{message_id}")),
        None => auth::hash_token(&format!(
            "uid:{}:{}:{}:{}:{}:{}",
            run.host,
            auth::hash_token(&run.username),
            folder.raw_name,
            uid_validity.unwrap_or(0),
            meta.uid.unwrap_or(u64::from(meta.seq)),
            meta.size
        )),
    }
}

fn keywords_for(meta: &MessageMeta, target: &FolderTarget) -> Vec<&'static str> {
    let mut keywords = Vec::new();
    for flag in &meta.flags {
        match flag.to_lowercase().as_str() {
            "\\seen" => keywords.push("$seen"),
            "\\flagged" => keywords.push("$flagged"),
            "\\draft" => keywords.push("$draft"),
            "\\answered" => keywords.push("$answered"),
            _ => {}
        }
    }
    if matches!(target, FolderTarget::Role("drafts")) && !keywords.contains(&"$draft") {
        keywords.push("$draft");
    }
    keywords
}

/// How a job ended, for the final row and audit detail.
struct Outcome {
    status: &'static str,
    error_code: Option<&'static str>,
    limit_reached: bool,
}

fn cancelled_outcome(limit_reached: bool) -> Outcome {
    Outcome {
        status: "cancelled",
        error_code: None,
        limit_reached,
    }
}

/// The download cap is spent. Like the message and imported-byte
/// caps, this is a clean stop the user resumes by running import
/// again, not a failure.
fn download_limit_outcome() -> Outcome {
    Outcome {
        status: "completed",
        error_code: None,
        limit_reached: true,
    }
}

async fn run_job<S, F, Fut>(mut run: JobRun, connect: F)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(String, u16, TlsMode, String, String) -> Fut,
    Fut: Future<Output = Result<ImapClient<S>, ImapError>>,
{
    let s = run.state.clone();
    let mut counters = import_db::JobCounters::default();
    let outcome = run_job_inner(&mut run, connect, &mut counters).await;
    // The password copy in this task dies here, overwritten first.
    run.password.iter_mut().for_each(|b| *b = 0);
    let landed = import_db::finish_job(
        &s.pool,
        &run.job_id,
        outcome.status,
        outcome.error_code,
        outcome.limit_reached,
        &counters,
        &auth::now(),
    )
    .await;
    match landed {
        Ok(true) => {
            audit::record(
                &s.pool,
                Some(&run.user_id),
                &run.actor_email,
                audit::IMPORT_FINISH,
                Some("mailbox"),
                Some(&run.mailbox_id),
                json!({
                    "job_id": run.job_id,
                    "status": outcome.status,
                    "imported": counters.imported,
                    "skipped_duplicates": counters.skipped_duplicates,
                    "skipped_too_large": counters.skipped_too_large,
                    "failed_messages": counters.failed_messages,
                    "limit_reached": outcome.limit_reached,
                }),
                Some(&run.ip),
            )
            .await;
        }
        Ok(false) => {
            // Already landed, for example interrupted by a restart
            // sweep while this worker was finishing. Keep that.
            tracing::warn!("import job {} already landed", run.job_id);
        }
        Err(err) => tracing::error!("import job {} finish write failed: {err}", run.job_id),
    }
}

async fn run_job_inner<S, F, Fut>(
    run: &mut JobRun,
    connect: F,
    counters: &mut import_db::JobCounters,
) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(String, u16, TlsMode, String, String) -> Fut,
    Fut: Future<Output = Result<ImapClient<S>, ImapError>>,
{
    let s = run.state.clone();
    let failed = |error_code| Outcome {
        status: "failed",
        error_code: Some(error_code),
        limit_reached: false,
    };
    match import_db::mark_running(&s.pool, &run.job_id, &auth::now()).await {
        Ok(true) => {}
        Ok(false) => return failed("import_interrupted"),
        Err(_) => return failed("import_internal_error"),
    }
    if import_db::cancel_requested(&s.pool, &run.job_id)
        .await
        .unwrap_or(false)
    {
        return Outcome {
            status: "cancelled",
            error_code: None,
            limit_reached: false,
        };
    }
    // Destination folders first: if JMAP is down, fail before
    // asking the source server for anything.
    let dest_folders = match s
        .jmap
        .folders(&run.creds.user, &run.creds.pass, &run.account_id)
        .await
    {
        Ok(folders) => folders,
        Err(err) => {
            tracing::warn!(
                "import job {} destination folders failed: {err}",
                run.job_id
            );
            return failed("import_mail_server_error");
        }
    };
    let password = String::from_utf8_lossy(&run.password).into_owned();
    let mut client = match connect(
        run.host.clone(),
        run.port,
        run.tls,
        run.username.clone(),
        password,
    )
    .await
    {
        Ok(client) => client,
        Err(err) => return failed(imap_error_code(&err)),
    };
    // Charge every byte read from the socket against the job
    // cap, greeting and LOGIN included, and let the client see
    // a cancel while it is blocked reading a slow or hostile
    // server. The poller is the only bridge between the cancel
    // row in the database and the socket; it dies with the walk.
    client.set_download_limit(run.download_limit_bytes);
    let cancel_signal = Arc::new(CancelSignal::new());
    client.set_cancel_signal(cancel_signal.clone());
    let poller = {
        let pool = s.pool.clone();
        let job_id = run.job_id.clone();
        let signal = cancel_signal.clone();
        tokio::spawn(async move {
            loop {
                if import_db::cancel_requested(&pool, &job_id)
                    .await
                    .unwrap_or(false)
                {
                    signal.cancel();
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        })
    };
    let outcome = walk_folders(run, &mut client, &dest_folders, counters).await;
    poller.abort();
    // LOGOUT only on a clean, in-sync finish. After cancel, the
    // download cap or a protocol error the connection may be
    // desynced and the server may never answer; dropping it
    // frees the job slot now instead of at the read timeout.
    if outcome.status == "completed" && !outcome.limit_reached {
        client.logout().await;
    }
    outcome
}

/// One mapped source folder ready to walk.
struct WalkFolder {
    remote: RemoteFolder,
    target: FolderTarget,
    exists: u32,
    uid_validity: Option<u64>,
}

async fn walk_folders<S: AsyncRead + AsyncWrite + Unpin>(
    run: &mut JobRun,
    client: &mut ImapClient<S>,
    dest_folders: &[Folder],
    counters: &mut import_db::JobCounters,
) -> Outcome {
    let s = run.state.clone();
    let failed = |error_code| Outcome {
        status: "failed",
        error_code: Some(error_code),
        limit_reached: false,
    };
    let remote_folders = match client.list_folders().await {
        Ok(folders) => folders,
        Err(ImapError::Cancelled) => return cancelled_outcome(false),
        Err(ImapError::DownloadLimit) => return download_limit_outcome(),
        Err(err) => return failed(imap_error_code(&err)),
    };
    // Map, record skipped views, sort canonical first, cap.
    let mut mapped: Vec<(RemoteFolder, FolderTarget)> = Vec::new();
    for folder in remote_folders {
        match imap::map_folder(&folder) {
            Some(target) => mapped.push((folder, target)),
            None => {
                let noselect = folder
                    .flags
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case("\\Noselect"));
                if !noselect {
                    let _ = import_db::create_folder(
                        &s.pool,
                        &run.job_id,
                        &folder.name,
                        &folder.name,
                        "skipped",
                    )
                    .await;
                }
            }
        }
    }
    mapped.sort_by(|a, b| {
        a.1.walk_order()
            .cmp(&b.1.walk_order())
            .then_with(|| a.0.name.to_lowercase().cmp(&b.0.name.to_lowercase()))
    });
    let mut limit_reached = false;
    if mapped.len() > MAX_IMPORT_FOLDERS {
        mapped.truncate(MAX_IMPORT_FOLDERS);
        limit_reached = true;
    }
    // Phase one: EXAMINE each folder for its count, so progress
    // has a real total before bodies start moving.
    let mut walk: Vec<WalkFolder> = Vec::new();
    for (remote, target) in mapped {
        if import_db::cancel_requested(&s.pool, &run.job_id)
            .await
            .unwrap_or(false)
        {
            return cancelled_outcome(limit_reached);
        }
        let _ = import_db::create_folder(
            &s.pool,
            &run.job_id,
            &remote.name,
            &target.display_name(),
            "pending",
        )
        .await;
        match client.examine(&remote.raw_name).await {
            Ok(info) => {
                counters.total_messages += i64::from(info.exists);
                let folder_counters = import_db::FolderCounters {
                    total: i64::from(info.exists),
                    ..Default::default()
                };
                let _ = import_db::update_folder(
                    &s.pool,
                    &run.job_id,
                    &remote.name,
                    "pending",
                    &folder_counters,
                    None,
                )
                .await;
                walk.push(WalkFolder {
                    remote,
                    target,
                    exists: info.exists,
                    uid_validity: info.uid_validity,
                });
            }
            Err(ImapError::Cancelled) => return cancelled_outcome(limit_reached),
            Err(ImapError::DownloadLimit) => return download_limit_outcome(),
            Err(ImapError::Protocol(_)) => {
                // One unopenable folder does not fail the job. A
                // folder claiming an impossible EXISTS lands here
                // too: marked failed, never walked.
                let _ = import_db::update_folder(
                    &s.pool,
                    &run.job_id,
                    &remote.name,
                    "failed",
                    &import_db::FolderCounters::default(),
                    Some("import_folder_failed"),
                )
                .await;
            }
            Err(err) => return failed(imap_error_code(&err)),
        }
    }
    let _ = import_db::update_job_counters(&s.pool, &run.job_id, counters).await;
    // Destination folder ids, resolved lazily and cached. Custom
    // folders are created on first use.
    let mut dest_ids: HashMap<String, String> = HashMap::new();
    for folder in dest_folders {
        if folder.role != CUSTOM_ROLE {
            dest_ids.insert(format!("role:{}", folder.role), folder.id.clone());
        } else {
            dest_ids.insert(
                format!("custom:{}", folder.name.to_lowercase()),
                folder.id.clone(),
            );
        }
    }
    // Phase two: walk each folder.
    for folder in &walk {
        if import_db::cancel_requested(&s.pool, &run.job_id)
            .await
            .unwrap_or(false)
        {
            return Outcome {
                status: "cancelled",
                error_code: None,
                limit_reached,
            };
        }
        match walk_one_folder(run, client, folder, &mut dest_ids, counters).await {
            Ok(FolderEnd::Done) => {}
            Ok(FolderEnd::Cancelled) => {
                return Outcome {
                    status: "cancelled",
                    error_code: None,
                    limit_reached,
                }
            }
            Ok(FolderEnd::LimitReached) => {
                return Outcome {
                    status: "completed",
                    error_code: None,
                    limit_reached: true,
                }
            }
            Err(code) => return failed(code),
        }
    }
    Outcome {
        status: "completed",
        error_code: None,
        limit_reached,
    }
}

enum FolderEnd {
    Done,
    Cancelled,
    LimitReached,
}

/// Walk one folder. `Err(code)` is job-fatal (connection lost,
/// quota, mail server down); per-message and per-folder failures
/// are counted and the walk continues.
async fn walk_one_folder<S: AsyncRead + AsyncWrite + Unpin>(
    run: &mut JobRun,
    client: &mut ImapClient<S>,
    folder: &WalkFolder,
    dest_ids: &mut HashMap<String, String>,
    counters: &mut import_db::JobCounters,
) -> Result<FolderEnd, &'static str> {
    let s = run.state.clone();
    let mut folder_counters = import_db::FolderCounters {
        total: i64::from(folder.exists),
        ..Default::default()
    };
    let save_pool = s.pool.clone();
    let save_job_id = run.job_id.clone();
    let save_source = folder.remote.name.clone();
    let save = move |status: &'static str,
                     folder_counters: import_db::FolderCounters,
                     error_code: Option<&'static str>| {
        let pool = save_pool.clone();
        let job_id = save_job_id.clone();
        let source = save_source.clone();
        async move {
            let _ = import_db::update_folder(
                &pool,
                &job_id,
                &source,
                status,
                &folder_counters,
                error_code,
            )
            .await;
        }
    };
    // The destination folder resolves lazily on the first message
    // that actually imports, so a folder whose mail is all
    // duplicates does not create an empty custom folder.
    let mut dest_id: Option<String> = None;
    match client.examine(&folder.remote.raw_name).await {
        Ok(_) => {}
        Err(ImapError::Cancelled) => return Ok(FolderEnd::Cancelled),
        Err(ImapError::DownloadLimit) => return Ok(FolderEnd::LimitReached),
        Err(err) => return Err(imap_error_code(&err)),
    }
    save("running", folder_counters, None).await;
    let mut seq = 1u32;
    while seq <= folder.exists {
        // Cancel is evaluated every batch, not only inside the
        // per-message loop: an empty batch must not be able to
        // keep the job (and its slot) walking.
        if import_db::cancel_requested(&s.pool, &run.job_id)
            .await
            .unwrap_or(false)
        {
            save("running", folder_counters, None).await;
            return Ok(FolderEnd::Cancelled);
        }
        let end = seq
            .saturating_add(IMPORT_HEADER_BATCH - 1)
            .min(folder.exists);
        let metas = match client.fetch_headers(seq, end).await {
            Ok(metas) => metas,
            Err(ImapError::Cancelled) => {
                save("running", folder_counters, None).await;
                return Ok(FolderEnd::Cancelled);
            }
            Err(ImapError::DownloadLimit) => {
                save("running", folder_counters, None).await;
                return Ok(FolderEnd::LimitReached);
            }
            Err(err) => {
                save("failed", folder_counters, Some(imap_error_code(&err))).await;
                return Err(imap_error_code(&err));
            }
        };
        if metas.is_empty() {
            // EXISTS promised messages in this range and FETCH
            // returned none. Advancing to the next batch would
            // walk toward the claimed count batch by batch,
            // holding the job slot for as long as the server
            // cares to keep answering empty; claiming the folder
            // done would silently drop mail. It is a protocol
            // error: the job fails clean and a rerun resumes by
            // dedupe if the server recovers.
            save("failed", folder_counters, Some("import_protocol_error")).await;
            return Err("import_protocol_error");
        }
        for meta in &metas {
            if import_db::cancel_requested(&s.pool, &run.job_id)
                .await
                .unwrap_or(false)
            {
                save("running", folder_counters, None).await;
                return Ok(FolderEnd::Cancelled);
            }
            let examined = counters.imported
                + counters.skipped_duplicates
                + counters.skipped_too_large
                + counters.failed_messages;
            if examined >= MAX_IMPORT_MESSAGES_PER_JOB as i64
                || counters.bytes_imported >= MAX_IMPORT_TOTAL_BYTES as i64
            {
                save("running", folder_counters, None).await;
                return Ok(FolderEnd::LimitReached);
            }
            match import_one(run, client, folder, dest_ids, &mut dest_id, meta, counters).await {
                Ok(MessageEnd::Imported) => folder_counters.imported += 1,
                Ok(MessageEnd::SkippedDuplicate) => folder_counters.skipped += 1,
                Ok(MessageEnd::SkippedTooLarge) => folder_counters.skipped += 1,
                Ok(MessageEnd::Failed) => folder_counters.failed += 1,
                Ok(MessageEnd::LimitReached) => {
                    save("running", folder_counters, None).await;
                    return Ok(FolderEnd::LimitReached);
                }
                Ok(MessageEnd::Cancelled) => {
                    save("running", folder_counters, None).await;
                    return Ok(FolderEnd::Cancelled);
                }
                Err(code) => {
                    save("failed", folder_counters, Some(code)).await;
                    return Err(code);
                }
            }
            save("running", folder_counters, None).await;
            let _ = import_db::update_job_counters(&s.pool, &run.job_id, counters).await;
        }
        seq = end + 1;
    }
    save("completed", folder_counters, None).await;
    Ok(FolderEnd::Done)
}

enum MessageEnd {
    Imported,
    SkippedDuplicate,
    SkippedTooLarge,
    Failed,
    LimitReached,
    Cancelled,
}

/// Import one message, or skip it with a counted reason. Job
/// counters are updated here; folder counters by the caller.
async fn import_one<S: AsyncRead + AsyncWrite + Unpin>(
    run: &mut JobRun,
    client: &mut ImapClient<S>,
    folder: &WalkFolder,
    dest_ids: &mut HashMap<String, String>,
    dest_id: &mut Option<String>,
    meta: &MessageMeta,
    counters: &mut import_db::JobCounters,
) -> Result<MessageEnd, &'static str> {
    let s = run.state.clone();
    if meta.size > MAX_IMPORT_MESSAGE_BYTES {
        counters.skipped_too_large += 1;
        return Ok(MessageEnd::SkippedTooLarge);
    }
    if counters.bytes_imported + meta.size as i64 > MAX_IMPORT_TOTAL_BYTES as i64 {
        return Ok(MessageEnd::LimitReached);
    }
    let key = dedupe_key(run, &folder.remote, folder.uid_validity, meta);
    if already_known(run, &key, meta.message_id.as_deref()).await {
        counters.skipped_duplicates += 1;
        return Ok(MessageEnd::SkippedDuplicate);
    }
    let raw = match client
        .fetch_message(meta.seq, MAX_IMPORT_MESSAGE_BYTES as usize)
        .await
    {
        Ok(raw) => raw,
        // The server understated the size; the connection is
        // desynced, so the job stops and a rerun resumes. This
        // message counts as too large on the rerun's size check
        // only if the server then reports honestly.
        Err(ImapError::TooLarge) => {
            counters.skipped_too_large += 1;
            return Err("import_message_too_large");
        }
        Err(ImapError::DownloadLimit) => return Ok(MessageEnd::LimitReached),
        Err(ImapError::Cancelled) => return Ok(MessageEnd::Cancelled),
        Err(err) => return Err(imap_error_code(&err)),
    };
    // Header fetch can miss a Message-ID the raw message has.
    // Recheck dedupe with it before importing a second copy.
    let raw_message_id = if meta.message_id.is_none() {
        imap::extract_message_id(&raw)
    } else {
        None
    };
    let key = match &raw_message_id {
        Some(message_id) => {
            let raw_key = auth::hash_token(&format!("mid:{message_id}"));
            if already_known(run, &raw_key, Some(message_id)).await {
                counters.skipped_duplicates += 1;
                return Ok(MessageEnd::SkippedDuplicate);
            }
            raw_key
        }
        None => key,
    };
    if dest_id.is_none() {
        match resolve_dest(run, &folder.target, dest_ids).await {
            Ok(id) => *dest_id = Some(id),
            Err(()) => {
                counters.failed_messages += 1;
                return Ok(MessageEnd::Failed);
            }
        }
    }
    let dest_id = dest_id.as_deref().unwrap_or_default();
    let keywords = keywords_for(meta, &folder.target);
    let size = raw.len() as i64;
    match s
        .jmap
        .import_email(
            &run.creds.user,
            &run.creds.pass,
            &run.account_id,
            dest_id,
            &keywords,
            meta.internal_date.as_deref(),
            raw,
        )
        .await
    {
        Ok(_) => {
            let _ = import_db::record_imported(
                &s.pool,
                &run.mailbox_id,
                &key,
                &run.job_id,
                &auth::now(),
            )
            .await;
            counters.imported += 1;
            counters.bytes_imported += size;
            Ok(MessageEnd::Imported)
        }
        Err(MailError::OverQuota) => Err("import_over_quota"),
        Err(MailError::Rejected(_)) => {
            counters.failed_messages += 1;
            Ok(MessageEnd::Failed)
        }
        Err(err) => {
            tracing::warn!("import job {} mail import failed: {err}", run.job_id);
            Err("import_mail_server_error")
        }
    }
}

/// Dedupe check: ledger first, then the JMAP header lookup for
/// mail that arrived without IRIS import. A lookup error is not
/// fatal; the ledger still guards reruns, and a real JMAP outage
/// fails the import call itself right after.
async fn already_known(run: &JobRun, key: &str, message_id: Option<&str>) -> bool {
    let s = &run.state;
    match import_db::already_imported(&s.pool, &run.mailbox_id, key).await {
        Ok(true) => return true,
        Ok(false) => {}
        Err(err) => {
            tracing::warn!("import job {} dedupe ledger read failed: {err}", run.job_id);
            return false;
        }
    }
    let Some(message_id) = message_id else {
        return false;
    };
    match s
        .jmap
        .has_message_id(
            &run.creds.user,
            &run.creds.pass,
            &run.account_id,
            message_id,
        )
        .await
    {
        Ok(true) => {
            let _ = import_db::record_imported(
                &s.pool,
                &run.mailbox_id,
                key,
                &run.job_id,
                &auth::now(),
            )
            .await;
            true
        }
        Ok(false) => false,
        Err(err) => {
            tracing::warn!("import job {} message-id lookup failed: {err}", run.job_id);
            false
        }
    }
}

/// Destination folder id for a target, creating a custom folder
/// on first use. `Err(())` fails this folder only.
async fn resolve_dest(
    run: &JobRun,
    target: &FolderTarget,
    dest_ids: &mut HashMap<String, String>,
) -> Result<String, ()> {
    let s = &run.state;
    match target {
        FolderTarget::Role(role) => dest_ids.get(&format!("role:{role}")).cloned().ok_or(()),
        FolderTarget::Custom(name) => {
            let cache_key = format!("custom:{}", name.to_lowercase());
            if let Some(id) = dest_ids.get(&cache_key) {
                return Ok(id.clone());
            }
            let id = s
                .jmap
                .create_folder(&run.creds.user, &run.creds.pass, &run.account_id, name)
                .await
                .map_err(|err| {
                    tracing::warn!("import job {} create folder failed: {err}", run.job_id);
                })?;
            dest_ids.insert(cache_key, id.clone());
            Ok(id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_config::Config;
    use serde_json::Value;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::net::TcpListener;

    fn app_pass() -> String {
        ["app-", "pass-", "xyz"].concat()
    }

    async fn pool() -> sqlx::SqlitePool {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        sqlx::query(
            "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
             VALUES ('u1','me@x.id','Me','member','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO permanent_mailboxes \
             (id,user_id,email_address,mail_server_account_id,status,kind,created_at,updated_at) \
             VALUES ('mb1','u1','me@x.id','acct-me','active','personal','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn app_state(pool: sqlx::SqlitePool, jmap_url: String) -> Arc<AppState> {
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new(jmap_url.clone()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: Config {
                env: "test".into(),
                host: "127.0.0.1".into(),
                port: 8000,
                database_url: "sqlite::memory:".into(),
                session_secret: ["test-", "secret"].concat(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: jmap_url,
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
                admin_emails: Vec::new(),
            },
        })
    }

    fn user() -> CurrentUser {
        CurrentUser {
            user_id: "u1".into(),
            email: "me@x.id".into(),
            role: "member".into(),
            creds: Creds {
                user: "me@x.id".into(),
                pass: ["sec", "ret"].concat(),
            },
            session_id: "sess-1".into(),
            session_token: ["tok", "en"].concat(),
            mailbox_creds: vec![(
                "mb1".into(),
                Creds {
                    user: "me@x.id".into(),
                    pass: ["sec", "ret"].concat(),
                },
            )],
            ip: "127.0.0.1".into(),
        }
    }

    /// Fake Stalwart JMAP: standard folders, blob upload,
    /// Email/import recording, Email/query header lookup over
    /// seeded plus imported messages.
    #[derive(Default)]
    struct FakeJmapState {
        blobs: HashMap<String, Vec<u8>>,
        messages: Vec<(String, String, String)>, // id, message_id, mailbox_id
        custom_folders: Vec<(String, String)>,   // id, name
        imports: Vec<(String, String)>,          // mailbox_id, raw text
    }

    async fn fake_jmap(seed_message_id: Option<&str>) -> (String, Arc<Mutex<FakeJmapState>>) {
        let shared = Arc::new(Mutex::new(FakeJmapState::default()));
        if let Some(mid) = seed_message_id {
            shared.lock().unwrap().messages.push((
                "seed-1".into(),
                mid.to_string(),
                "f-inbox".into(),
            ));
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = shared.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 8192];
                let mut expected: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(end);
                            let headers = String::from_utf8_lossy(&bytes[..end]);
                            let length = headers
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected = Some(end + 4 + length);
                        }
                    }
                    if let Some(end) = expected {
                        if bytes.len() >= end {
                            break;
                        }
                    }
                }
                let end = header_end.unwrap();
                let head = String::from_utf8_lossy(&bytes[..end]).to_string();
                let request_line = head.lines().next().unwrap_or_default().to_string();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let body = bytes[end + 4..].to_vec();
                let payload: Value = {
                    let mut st = state.lock().unwrap();
                    if method == "GET" && path == "/jmap/session" {
                        json!({"primaryAccounts": {"urn:ietf:params:jmap:mail": "acct-me"}})
                    } else if method == "POST" && path.starts_with("/jmap/upload/") {
                        let id = format!("blob-{}", st.blobs.len() + 1);
                        st.blobs.insert(id.clone(), body.clone());
                        json!({"blobId": id})
                    } else if method == "POST" && path == "/jmap/" {
                        let calls: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let mut responses = Vec::new();
                        for call in calls["methodCalls"].as_array().cloned().unwrap_or_default() {
                            let name = call[0].as_str().unwrap_or_default();
                            let args = &call[1];
                            let result = match name {
                                "Mailbox/get" => {
                                    let mut list = vec![
                                        json!({"id": "f-inbox", "name": "Inbox", "role": "inbox", "totalEmails": 0, "unreadEmails": 0}),
                                        json!({"id": "f-sent", "name": "Sent", "role": "sent", "totalEmails": 0, "unreadEmails": 0}),
                                        json!({"id": "f-drafts", "name": "Drafts", "role": "drafts", "totalEmails": 0, "unreadEmails": 0}),
                                        json!({"id": "f-archive", "name": "Archive", "role": "archive", "totalEmails": 0, "unreadEmails": 0}),
                                        json!({"id": "f-trash", "name": "Trash", "role": "trash", "totalEmails": 0, "unreadEmails": 0}),
                                    ];
                                    for (id, folder_name) in &st.custom_folders {
                                        list.push(json!({"id": id, "name": folder_name, "role": null, "totalEmails": 0, "unreadEmails": 0}));
                                    }
                                    json!({"list": list, "notFound": []})
                                }
                                "Mailbox/set" => {
                                    let folder_name = args["create"]["n"]["name"]
                                        .as_str()
                                        .unwrap_or_default()
                                        .to_string();
                                    let id = format!("f-custom-{}", st.custom_folders.len() + 1);
                                    st.custom_folders.push((id.clone(), folder_name));
                                    json!({"created": {"n": {"id": id}}, "notCreated": {}})
                                }
                                "Email/query" => {
                                    let needle =
                                        args["filter"]["header"][1].as_str().unwrap_or_default();
                                    let ids: Vec<String> = st
                                        .messages
                                        .iter()
                                        .filter(|(_, mid, _)| mid.contains(needle))
                                        .map(|(id, _, _)| id.clone())
                                        .collect();
                                    json!({"ids": ids, "queryState": "q1", "total": ids.len()})
                                }
                                "Email/get" => {
                                    // The fake cannot resolve #ids back
                                    // references; answer every message,
                                    // the client verifies exact ids.
                                    let list: Vec<Value> = st
                                        .messages
                                        .iter()
                                        .map(|(id, mid, _)| json!({"id": id, "messageId": [mid]}))
                                        .collect();
                                    json!({"list": list, "notFound": []})
                                }
                                "Email/import" => {
                                    let import = &args["emails"]["n"];
                                    let blob_id = import["blobId"].as_str().unwrap_or_default();
                                    let raw = st.blobs.get(blob_id).cloned().unwrap_or_default();
                                    let raw_text = String::from_utf8_lossy(&raw).to_string();
                                    let mailbox_id = import["mailboxIds"]
                                        .as_object()
                                        .and_then(|m| m.keys().next().cloned())
                                        .unwrap_or_default();
                                    let mid = imap::extract_message_id(&raw).unwrap_or_default();
                                    let id = format!("imp-{}", st.messages.len() + 1);
                                    st.messages.push((id.clone(), mid, mailbox_id.clone()));
                                    st.imports.push((mailbox_id, raw_text));
                                    json!({"created": {"n": {"id": id}}, "notCreated": {}})
                                }
                                _ => json!({}),
                            };
                            responses.push(json!([name, result, call[2]]));
                        }
                        json!({"methodResponses": responses})
                    } else {
                        json!({"error": "no such route"})
                    }
                };
                let payload = serde_json::to_vec(&payload).unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.shutdown().await;
            }
        });
        (format!("http://{address}"), shared)
    }

    #[derive(Clone)]
    struct FakeMsg {
        uid: u64,
        size_override: Option<u64>,
        flags: &'static str,
        raw: String,
    }

    #[derive(Clone)]
    struct FakeFolder {
        name: &'static str,
        flags: &'static str,
        messages: Vec<FakeMsg>,
    }

    fn raw_message(message_id: &str, subject: &str) -> String {
        format!(
            "From: sender@example.com\r\nTo: me@x.id\r\nSubject: {subject}\r\n\
             Message-ID: <{message_id}>\r\n\r\nbody of {subject}\r\n"
        )
    }

    fn source_folders() -> Vec<FakeFolder> {
        vec![
            FakeFolder {
                name: "INBOX",
                flags: "\\HasNoChildren",
                messages: vec![
                    FakeMsg {
                        uid: 11,
                        size_override: None,
                        flags: "\\Seen",
                        raw: raw_message("one@example.com", "first"),
                    },
                    FakeMsg {
                        uid: 12,
                        size_override: None,
                        flags: "",
                        raw: raw_message("already@example.com", "already here"),
                    },
                    FakeMsg {
                        uid: 13,
                        size_override: Some(MAX_IMPORT_MESSAGE_BYTES + 1),
                        flags: "",
                        raw: raw_message("huge@example.com", "huge"),
                    },
                ],
            },
            FakeFolder {
                name: "[Gmail]/Sent Mail",
                flags: "\\HasNoChildren \\Sent",
                messages: vec![FakeMsg {
                    uid: 21,
                    size_override: None,
                    flags: "\\Seen",
                    raw: raw_message("sent@example.com", "sent one"),
                }],
            },
            FakeFolder {
                name: "Work",
                flags: "\\HasNoChildren",
                messages: vec![
                    FakeMsg {
                        uid: 31,
                        size_override: None,
                        flags: "",
                        // Same message as INBOX one: a Gmail label copy.
                        raw: raw_message("one@example.com", "first"),
                    },
                    FakeMsg {
                        uid: 32,
                        size_override: None,
                        flags: "",
                        raw: raw_message("work@example.com", "work one"),
                    },
                ],
            },
            FakeFolder {
                name: "[Gmail]/All Mail",
                flags: "\\HasNoChildren \\All",
                messages: vec![FakeMsg {
                    uid: 41,
                    size_override: None,
                    flags: "",
                    raw: raw_message("one@example.com", "first"),
                }],
            },
        ]
    }

    async fn fake_imap_server(mut stream: DuplexStream, folders: Vec<FakeFolder>) {
        stream.write_all(b"* OK fake ready\r\n").await.unwrap();
        let mut current: Option<usize> = None;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let line = String::from_utf8_lossy(&line).trim().to_string();
                let (tag, command) = line.split_once(' ').unwrap_or(("", ""));
                let reply = if command.starts_with("LOGIN") {
                    if command.contains("wrong") {
                        format!("{tag} NO authentication failed\r\n")
                    } else {
                        format!("{tag} OK logged in\r\n")
                    }
                } else if command.starts_with("LIST") {
                    let mut out = String::new();
                    for folder in &folders {
                        out.push_str(&format!(
                            "* LIST ({}) \"/\" \"{}\"\r\n",
                            folder.flags, folder.name
                        ));
                    }
                    out.push_str(&format!("{tag} OK list done\r\n"));
                    out
                } else if command.starts_with("EXAMINE") {
                    let name = command
                        .trim_start_matches("EXAMINE ")
                        .trim_matches('"')
                        .to_string();
                    current = folders.iter().position(|f| f.name == name);
                    let exists = current.map_or(0, |i| folders[i].messages.len());
                    format!(
                        "* {exists} EXISTS\r\n* OK [UIDVALIDITY 777] uids\r\n{tag} OK examine done\r\n"
                    )
                } else if command.starts_with("FETCH") && command.contains("HEADER.FIELDS") {
                    let range = command
                        .trim_start_matches("FETCH ")
                        .split(' ')
                        .next()
                        .unwrap_or("1:1");
                    let (start, end) = range
                        .split_once(':')
                        .map(|(a, b)| {
                            (
                                a.parse::<usize>().unwrap_or(1),
                                b.parse::<usize>().unwrap_or(1),
                            )
                        })
                        .unwrap_or((1, 1));
                    let mut out = String::new();
                    if let Some(i) = current {
                        for seq in start..=end {
                            let Some(msg) = folders[i].messages.get(seq - 1) else {
                                continue;
                            };
                            let header = msg
                                .raw
                                .split("\r\n\r\n")
                                .next()
                                .unwrap_or_default()
                                .to_string()
                                + "\r\n\r\n";
                            let size = msg.size_override.unwrap_or(msg.raw.len() as u64);
                            out.push_str(&format!(
                                "* {seq} FETCH (UID {} RFC822.SIZE {size} FLAGS ({}) \
                                 INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" \
                                 BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\r\n{header})\r\n",
                                msg.uid,
                                msg.flags,
                                header.len()
                            ));
                        }
                    }
                    out.push_str(&format!("{tag} OK fetch done\r\n"));
                    out
                } else if command.starts_with("FETCH") {
                    let seq: usize = command
                        .trim_start_matches("FETCH ")
                        .split(' ')
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1);
                    let raw = current
                        .and_then(|i| folders[i].messages.get(seq - 1))
                        .map(|m| m.raw.clone())
                        .unwrap_or_default();
                    format!(
                        "* {seq} FETCH (BODY[] {{{}}}\r\n{raw})\r\n{tag} OK fetch done\r\n",
                        raw.len()
                    )
                } else if command.starts_with("LOGOUT") {
                    format!("* BYE bye\r\n{tag} OK logout done\r\n")
                } else {
                    format!("{tag} BAD unknown\r\n")
                };
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        }
    }

    /// Create a job row and run the worker against the fake IMAP
    /// server. The connector is injected, so no test dials out;
    /// production connects through the SSRF-guarded path.
    async fn run_fake_job(
        state: &Arc<AppState>,
        folders: Vec<FakeFolder>,
        password: String,
    ) -> import_db::ImportJobRow {
        run_fake_job_with_limit(state, folders, password, MAX_IMPORT_TOTAL_BYTES).await
    }

    async fn run_fake_job_with_limit(
        state: &Arc<AppState>,
        folders: Vec<FakeFolder>,
        password: String,
        download_limit_bytes: u64,
    ) -> import_db::ImportJobRow {
        let job_id = uuid::Uuid::new_v4().to_string();
        import_db::create_job(
            &state.pool,
            &job_id,
            "u1",
            "mb1",
            "imap.example.com",
            993,
            "implicit",
            "me@gmail.example",
            &auth::now(),
        )
        .await
        .unwrap();
        let run = JobRun {
            state: state.clone(),
            job_id: job_id.clone(),
            user_id: "u1".into(),
            actor_email: "me@x.id".into(),
            ip: "127.0.0.1".into(),
            mailbox_id: "mb1".into(),
            account_id: "acct-me".into(),
            creds: Creds {
                user: "me@x.id".into(),
                pass: ["sec", "ret"].concat(),
            },
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@gmail.example".into(),
            password: password.into_bytes(),
            download_limit_bytes,
        };
        run_job(
            run,
            move |_host, _port, _tls, username, password| async move {
                let (client_side, server_side) = tokio::io::duplex(256 * 1024);
                tokio::spawn(fake_imap_server(server_side, folders));
                let mut client = ImapClient::new(client_side);
                client.read_greeting().await?;
                client.login(&username, &password).await?;
                Ok(client)
            },
        )
        .await;
        import_db::load_job(&state.pool, &job_id)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn job_imports_maps_dedupes_and_rerun_skips() {
        let (jmap_url, fake) = fake_jmap(Some("already@example.com")).await;
        let state = app_state(pool().await, jmap_url);
        let job = run_fake_job(&state, source_folders(), app_pass()).await;
        assert_eq!(job.status, "completed", "job: {job:?}");
        // INBOX first, already-here (JMAP lookup), huge skipped;
        // Sent one; Work duplicate of INBOX one plus work one;
        // All Mail view skipped whole.
        assert_eq!(job.imported, 3, "job: {job:?}");
        assert_eq!(job.skipped_duplicates, 2, "job: {job:?}");
        assert_eq!(job.skipped_too_large, 1, "job: {job:?}");
        assert_eq!(job.failed_messages, 0, "job: {job:?}");
        {
            let st = fake.lock().unwrap();
            let targets: Vec<&str> = st.imports.iter().map(|(m, _)| m.as_str()).collect();
            assert_eq!(targets, vec!["f-inbox", "f-sent", "f-custom-1"]);
            assert_eq!(st.custom_folders[0].1, "Work");
        }
        let folders = import_db::list_folders(&state.pool, &job.id).await.unwrap();
        let by_source: HashMap<&str, &import_db::ImportFolderRow> = folders
            .iter()
            .map(|f| (f.source_name.as_str(), f))
            .collect();
        assert_eq!(by_source["INBOX"].status, "completed");
        assert_eq!(by_source["INBOX"].total, 3);
        assert_eq!(by_source["[Gmail]/All Mail"].status, "skipped");
        assert_eq!(by_source["Work"].target_name, "Work");
        // The password is nowhere in the database or audit trail.
        let dumps: Vec<String> = vec![
            sqlx::query_scalar(
                "SELECT group_concat(host || username || status || coalesce(error_code,''))                  FROM import_jobs",
            )
            .fetch_one(&state.pool)
            .await
            .unwrap(),
            sqlx::query_scalar(
                "SELECT group_concat(source_name || target_name || status)                  FROM import_job_folders",
            )
            .fetch_one(&state.pool)
            .await
            .unwrap(),
            sqlx::query_scalar(
                "SELECT group_concat(action || coalesce(detail,'')) FROM audit_events",
            )
            .fetch_one(&state.pool)
            .await
            .unwrap(),
        ];
        for dump in &dumps {
            assert!(!dump.contains(&app_pass()), "password leaked: {dump}");
        }
        // Rerun: everything already copied is a duplicate now,
        // nothing imports twice.
        let rerun = run_fake_job(&state, source_folders(), app_pass()).await;
        assert_eq!(rerun.status, "completed", "rerun: {rerun:?}");
        assert_eq!(rerun.imported, 0, "rerun: {rerun:?}");
        assert_eq!(rerun.skipped_duplicates, 5, "rerun: {rerun:?}");
        assert_eq!(rerun.skipped_too_large, 1, "rerun: {rerun:?}");
        assert_eq!(fake.lock().unwrap().imports.len(), 3);
    }

    #[tokio::test]
    async fn cancelled_job_imports_nothing() {
        let (jmap_url, fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        let job_id = uuid::Uuid::new_v4().to_string();
        import_db::create_job(
            &state.pool,
            &job_id,
            "u1",
            "mb1",
            "imap.example.com",
            993,
            "implicit",
            "me@gmail.example",
            &auth::now(),
        )
        .await
        .unwrap();
        assert!(import_db::request_cancel(&state.pool, &job_id)
            .await
            .unwrap());
        let run = JobRun {
            state: state.clone(),
            job_id: job_id.clone(),
            user_id: "u1".into(),
            actor_email: "me@x.id".into(),
            ip: "127.0.0.1".into(),
            mailbox_id: "mb1".into(),
            account_id: "acct-me".into(),
            creds: Creds {
                user: "me@x.id".into(),
                pass: ["sec", "ret"].concat(),
            },
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@gmail.example".into(),
            password: app_pass().into_bytes(),
            download_limit_bytes: MAX_IMPORT_TOTAL_BYTES,
        };
        let folders = source_folders();
        run_job(run, move |_h, _p, _t, username, password| async move {
            let (client_side, server_side) = tokio::io::duplex(256 * 1024);
            tokio::spawn(fake_imap_server(server_side, folders));
            let mut client = ImapClient::new(client_side);
            client.read_greeting().await?;
            client.login(&username, &password).await?;
            Ok(client)
        })
        .await;
        let job = import_db::load_job(&state.pool, &job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.status, "cancelled");
        assert_eq!(job.imported, 0);
        assert!(fake.lock().unwrap().imports.is_empty());
    }

    #[tokio::test]
    async fn auth_failure_lands_failed_with_code() {
        let (jmap_url, _fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        let job = run_fake_job(&state, source_folders(), ["wrong-", "pass"].concat()).await;
        assert_eq!(job.status, "failed");
        assert_eq!(job.error_code.as_deref(), Some("import_auth_failed"));
        assert_eq!(job.imported, 0);
    }

    #[tokio::test]
    async fn one_active_job_per_user_is_a_database_rule() {
        let pool = pool().await;
        let create = |id: &str| {
            let pool = pool.clone();
            let id = id.to_string();
            async move {
                import_db::create_job(
                    &pool,
                    &id,
                    "u1",
                    "mb1",
                    "imap.example.com",
                    993,
                    "implicit",
                    "me@gmail.example",
                    &auth::now(),
                )
                .await
            }
        };
        create("job-1").await.unwrap();
        assert!(create("job-2").await.is_err(), "second active job refused");
    }

    #[tokio::test]
    async fn start_refuses_private_host_and_bad_port_without_network() {
        let (jmap_url, _fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        for (host, port, tls, code) in [
            ("127.0.0.1", 993, "implicit", "import_host_blocked"),
            ("10.0.0.5", 993, "implicit", "import_host_blocked"),
            ("localhost", 993, "implicit", "import_host_blocked"),
            ("imap.example.com", 25, "implicit", "import_invalid_port"),
            ("imap.example.com", 993, "starttls", "import_invalid_port"),
            ("imap.example.com", 993, "none", "import_invalid_tls"),
        ] {
            let err = start(
                State(state.clone()),
                Extension(user()),
                Path("mb1".to_string()),
                Json(StartBody {
                    host: host.to_string(),
                    port,
                    tls: tls.to_string(),
                    username: "me@gmail.example".into(),
                    password: app_pass(),
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.1, code, "{host}:{port} {tls}");
        }
        let jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM import_jobs")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(jobs, 0, "refused starts create no job");
    }

    #[derive(Clone, Copy)]
    enum HostileMode {
        /// EXAMINE claims u32::MAX messages, FETCH returns none.
        HugeExistsEmptyFetch,
        /// EXAMINE claims thousands, FETCH returns none.
        EmptyFetch,
        /// LIST answers untagged lines forever, never tagged.
        EndlessUntagged,
        /// FETCH header entry never closes its parenthesis.
        MalformedFetch,
    }

    /// Hostile fake IMAP server: one INBOX, then the mode's
    /// broken or endless answer. Every mode used to hold the
    /// job slot (or a worker thread) without bound.
    async fn hostile_imap_server(mut stream: DuplexStream, mode: HostileMode) {
        if stream.write_all(b"* OK hostile ready\r\n").await.is_err() {
            return;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let Ok(n) = stream.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let line = String::from_utf8_lossy(&line).trim().to_string();
                let (tag, command) = line.split_once(' ').unwrap_or(("", ""));
                if command.starts_with("LIST") && matches!(mode, HostileMode::EndlessUntagged) {
                    // Never send the tagged completion.
                    loop {
                        if stream.write_all(b"* OK spam\r\n").await.is_err() {
                            return;
                        }
                    }
                }
                let reply = if command.starts_with("LOGIN") {
                    format!("{tag} OK logged in\r\n")
                } else if command.starts_with("LIST") {
                    format!("* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n{tag} OK list done\r\n")
                } else if command.starts_with("EXAMINE") {
                    let exists = match mode {
                        HostileMode::HugeExistsEmptyFetch => u32::MAX,
                        _ => 5_000,
                    };
                    format!(
                        "* {exists} EXISTS\r\n* OK [UIDVALIDITY 777] uids\r\n\
                         {tag} OK examine done\r\n"
                    )
                } else if command.starts_with("FETCH") && command.contains("HEADER.FIELDS") {
                    match mode {
                        HostileMode::MalformedFetch => {
                            format!("* 1 FETCH (UID 11 RFC822.SIZE 10\r\n{tag} OK fetch done\r\n")
                        }
                        _ => format!("{tag} OK fetch done\r\n"),
                    }
                } else if command.starts_with("LOGOUT") {
                    format!("* BYE bye\r\n{tag} OK logout done\r\n")
                } else {
                    format!("{tag} BAD unknown\r\n")
                };
                if stream.write_all(reply.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }

    async fn run_hostile_job(state: &Arc<AppState>, mode: HostileMode) -> import_db::ImportJobRow {
        let job_id = uuid::Uuid::new_v4().to_string();
        import_db::create_job(
            &state.pool,
            &job_id,
            "u1",
            "mb1",
            "imap.example.com",
            993,
            "implicit",
            "me@gmail.example",
            &auth::now(),
        )
        .await
        .unwrap();
        let run = JobRun {
            state: state.clone(),
            job_id: job_id.clone(),
            user_id: "u1".into(),
            actor_email: "me@x.id".into(),
            ip: "127.0.0.1".into(),
            mailbox_id: "mb1".into(),
            account_id: "acct-me".into(),
            creds: Creds {
                user: "me@x.id".into(),
                pass: ["sec", "ret"].concat(),
            },
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@gmail.example".into(),
            password: app_pass().into_bytes(),
            download_limit_bytes: MAX_IMPORT_TOTAL_BYTES,
        };
        // A hostile server must not hold the job: every mode
        // lands a finished row well inside this bound.
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            run_job(run, move |_h, _p, _t, username, password| async move {
                let (client_side, server_side) = tokio::io::duplex(256 * 1024);
                tokio::spawn(hostile_imap_server(server_side, mode));
                let mut client = ImapClient::new(client_side);
                client.read_greeting().await?;
                client.login(&username, &password).await?;
                Ok(client)
            }),
        )
        .await
        .expect("hostile job must terminate");
        import_db::load_job(&state.pool, &job_id)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn hostile_huge_exists_empty_fetch_does_not_lock_job() {
        let (jmap_url, _fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        let job = run_hostile_job(&state, HostileMode::HugeExistsEmptyFetch).await;
        // The impossible count is refused at EXAMINE: folder
        // failed, job completes, nothing walks toward u32::MAX.
        assert_eq!(job.status, "completed", "job: {job:?}");
        assert_eq!(job.imported, 0);
        let folders = import_db::list_folders(&state.pool, &job.id).await.unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].status, "failed");
    }

    #[tokio::test]
    async fn hostile_empty_header_batch_fails_clean() {
        let (jmap_url, _fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        let job = run_hostile_job(&state, HostileMode::EmptyFetch).await;
        assert_eq!(job.status, "failed", "job: {job:?}");
        assert_eq!(job.error_code.as_deref(), Some("import_protocol_error"));
        assert_eq!(job.imported, 0);
    }

    #[tokio::test]
    async fn hostile_endless_untagged_and_malformed_fetch_fail_clean() {
        for mode in [HostileMode::EndlessUntagged, HostileMode::MalformedFetch] {
            let (jmap_url, _fake) = fake_jmap(None).await;
            let state = app_state(pool().await, jmap_url);
            let job = run_hostile_job(&state, mode).await;
            assert_eq!(job.status, "failed", "job: {job:?}");
            assert_eq!(job.error_code.as_deref(), Some("import_protocol_error"));
            assert_eq!(job.imported, 0);
        }
    }

    #[tokio::test]
    async fn download_cap_counts_protocol_and_headers_not_only_imported() {
        let (jmap_url, _fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        // 300 bytes cannot cover greeting, LOGIN, LIST, EXAMINE
        // and the first header batch, let alone a body. The job
        // must stop on downloaded bytes while imported bytes are
        // still under the cap.
        let job = run_fake_job_with_limit(&state, source_folders(), app_pass(), 300).await;
        assert_eq!(job.status, "completed", "job: {job:?}");
        assert_ne!(job.limit_reached, 0, "job: {job:?}");
        assert!(job.bytes_imported < 300, "job: {job:?}");
    }

    #[tokio::test]
    async fn start_refuses_shared_mailbox() {
        let (jmap_url, _fake) = fake_jmap(None).await;
        let state = app_state(pool().await, jmap_url);
        sqlx::query(
            "INSERT INTO permanent_mailboxes \
             (id,user_id,email_address,mail_server_account_id,status,kind,created_at,updated_at) \
             VALUES ('mb-shared',NULL,'hello@x.id','acct-shared','active','shared','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&state.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO mailbox_access (mailbox_id,user_id,access_role,created_at)              VALUES ('mb-shared','u1','editor','2026-01-01T00:00:00Z')",
        )
        .execute(&state.pool)
        .await
        .unwrap();
        let err = start(
            State(state.clone()),
            Extension(user()),
            Path("mb-shared".to_string()),
            Json(StartBody {
                host: "imap.example.com".into(),
                port: 993,
                tls: "implicit".into(),
                username: "me@gmail.example".into(),
                password: app_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1, "import_shared_not_supported");
    }
}
