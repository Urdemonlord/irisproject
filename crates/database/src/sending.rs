//! Sending aggregates: the Sending bounded context's roots
//! (Pakem Finding 001, slice 5).
//!
//! Two roots share this context's tables:
//!
//! - `PendingSend`: one row of `pending_sends`, a compose send
//!   waiting out the undo window before the background sweeper
//!   dispatches it. Status state machine: `pending` -> `sending`
//!   (claimed) -> deleted on dispatch, or `failed` on permanent
//!   refusal / retry deadline. At-least-once by design: the claim
//!   is one conditional UPDATE, so two sweeps cannot both send a
//!   row, but a crash between a successful delivery and the row
//!   delete re-dispatches after a restart (see `reset_stuck_claims`
//!   and the claim comment in `claim_pending_send`).
//! - `IntegrationEmailRequest`: one row of
//!   `integration_email_requests`, a transactional template send
//!   for one integration key. Status: `sending` / `accepted` /
//!   `failed` / `unknown` (migration 003 CHECK).
//!
//! Invariants are decided by pure functions on the loaded snapshot
//! (`backoff_delay_secs`, `check_daily_quota`, `cap_error`): no I/O,
//! no sqlx, no HTTP in the decision, so the rules are unit-testable
//! without a database.
//! The repository functions below are the only way these rows are
//! read or written.
//!
//! What this module deliberately does NOT do:
//! - It owns `rate_limit_events` only for the `send` action
//!   (`reserve_send_slot`); the temp-create slice of that table
//!   stays in `temp.rs` (`count_temp_creates`, `log_temp_create`),
//!   moved verbatim there so no handler issues sqlx directly.
//! - It does not own `integration_keys` lifecycle (mint/revoke,
//!   slice 6): the transactional send's key lookup
//!   (`load_active_key`, `touch_key_last_used`) lives here because
//!   the send reads it, but minting and revoking stay in slice 6.
//! - It knows nothing about the relay or JMAP. Delivery is the
//!   orchestrator's job (`apply.rs`); the repository only guards
//!   the rows.

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// Hard ceiling for one `reserve_send_slots` batch, independent
/// of the caller's hourly cap. Real batches are one send's
/// recipients (tens); this only stops a hostile count from
/// generating an unbounded recursive sequence.
pub const MAX_SEND_SLOTS_PER_BATCH: i64 = 1_000;

/// One row of `pending_sends`: the whole PendingSend aggregate.
/// Bounded size by construction: one row, no owned rows.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PendingSend {
    pub id: String,
    pub user_id: String,
    pub mailbox_id: String,
    pub account_id: String,
    pub email: String,
    /// Whose credential dispatches this send (Slice 3). Equals
    /// `email` for personal/linked mailboxes; for a shared mailbox
    /// `email` is the shared From address and this is the sending
    /// member's own login. `None` on pre-020 rows means `email`.
    pub auth_email: Option<String>,
    pub payload: String,
    pub credential_sealed: String,
    pub send_at: String,
    pub retry_until: String,
    pub next_try_at: Option<String>,
    pub attempts: i64,
    pub status: String,
    pub error: Option<String>,
    pub created_at: String,
}

/// How long a queued send waits before the sweeper may dispatch it.
pub const UNDO_WINDOW_SECS: i64 = 10;
/// How long a failed dispatch keeps retrying before it is marked failed.
pub const RETRY_WINDOW_SECS: i64 = 3600;
/// Longest pause between retries (backoff is 5s per attempt, capped here).
pub const MAX_BACKOFF_SECS: i64 = 300;
/// How many due rows one sweep dispatches at most.
pub const SWEEP_BATCH: i64 = 100;

/// Pure: the pause before the next retry for a row that has
/// failed `attempts` times: 5s per attempt, capped at
/// `MAX_BACKOFF_SECS`.
pub fn backoff_delay_secs(attempts: i64) -> i64 {
    (5 * attempts).min(MAX_BACKOFF_SECS)
}

/// Stored failure reasons are capped like the integration error
/// column, so a hostile or chatty relay cannot bloat the table.
pub const MAX_ERROR_CHARS: usize = 500;

/// Pure: cap a stored failure reason at `MAX_ERROR_CHARS`.
pub fn cap_error(reason: &str) -> String {
    reason.chars().take(MAX_ERROR_CHARS).collect()
}

/// Pure: true when `count` sends today are still under the key's
/// daily limit.
pub fn check_daily_quota(count: i64, limit: i64) -> bool {
    count < limit
}

/// What cancelling a pending send leaves behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The row was still undoable and is gone.
    Cancelled,
    /// The row is claimed for sending right now: too late to stop.
    AlreadySent,
    /// No such row for this user and mailbox (already dispatched,
    /// or never existed).
    Unknown,
}

/// Persist one queued compose request. The caller already validated
/// the request; the row is `pending` with zero attempts.
pub async fn insert_pending_send(pool: &SqlitePool, send: &PendingSend) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT INTO pending_sends (id,user_id,mailbox_id,account_id,email,auth_email,payload,credential_sealed,send_at,retry_until,next_try_at,attempts,status,error,created_at) \
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&send.id)
    .bind(&send.user_id)
    .bind(&send.mailbox_id)
    .bind(&send.account_id)
    .bind(&send.email)
    .bind(&send.auth_email)
    .bind(&send.payload)
    .bind(&send.credential_sealed)
    .bind(&send.send_at)
    .bind(&send.retry_until)
    .bind(&send.next_try_at)
    .bind(send.attempts)
    .bind(&send.status)
    .bind(&send.error)
    .bind(&send.created_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Delete one undoable row, and say what happened: a failed row
/// never sent anything, so deleting it still honors the undo.
/// A row claimed for sending answers `AlreadySent`; anything else
/// (dispatched, or never existed) answers `Unknown`.
pub async fn cancel_pending_send(
    pool: &SqlitePool,
    user_id: &str,
    mailbox_id: &str,
    id: &str,
) -> Result<CancelOutcome, SqlxError> {
    let deleted = sqlx::query(
        "DELETE FROM pending_sends WHERE id=? AND user_id=? AND mailbox_id=? AND status IN ('pending','failed')",
    )
    .bind(id)
    .bind(user_id)
    .bind(mailbox_id)
    .execute(pool)
    .await?;
    if deleted.rows_affected() > 0 {
        return Ok(CancelOutcome::Cancelled);
    }
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM pending_sends WHERE id=? AND user_id=? AND mailbox_id=?",
    )
    .bind(id)
    .bind(user_id)
    .bind(mailbox_id)
    .fetch_optional(pool)
    .await?;
    match status.as_deref() {
        Some("sending") => Ok(CancelOutcome::AlreadySent),
        _ => Ok(CancelOutcome::Unknown),
    }
}

/// Rows left `sending` by a previous process (crash between
/// delivery and row delete) go back to the queue: a stuck row would
/// silently drop a send, while a re-dispatch is the same
/// at-least-once window the claim already has. Runs once at
/// startup; single-process is enforced before the sweeper spawns
/// (see `single_instance` in the API), so no other process can
/// hold a live claim while this reset runs.
pub async fn reset_stuck_claims(pool: &SqlitePool) -> Result<(), SqlxError> {
    sqlx::query(
        "UPDATE pending_sends SET status='pending', next_try_at=NULL WHERE status='sending'",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Mark rows past their retry deadline failed, so the sweep never
/// dispatches a send the user stopped waiting for. Both `pending`
/// rows and stuck `sending` claims fail here: a live delivery
/// takes seconds while the retry window is an hour, so a `sending`
/// row past its deadline can only be a stuck claim (crash, or a
/// dispatch that never returned). A claim still inside its window
/// is untouched by the `retry_until` predicate.
pub async fn fail_expired_pending_sends(pool: &SqlitePool, now: &str) -> Result<(), SqlxError> {
    sqlx::query(
        "UPDATE pending_sends SET status='failed', error='retry_expired' WHERE status IN ('pending','sending') AND retry_until<=?",
    )
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Ids of due rows, oldest first, at most `limit`. The claim, not
/// this SELECT, is the race guard: two sweeps may both list the
/// same id, but only one wins the conditional UPDATE.
pub async fn due_pending_send_ids(
    pool: &SqlitePool,
    now: &str,
    limit: i64,
) -> Result<Vec<String>, SqlxError> {
    sqlx::query_scalar(
        "SELECT id FROM pending_sends WHERE status='pending' AND send_at<=? AND (next_try_at IS NULL OR next_try_at<=?) ORDER BY send_at LIMIT ?",
    )
    .bind(now)
    .bind(now)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Claim one row for dispatch: a conditional UPDATE, so two sweeps
/// racing the same row cannot both send it. One statement under
/// SQLite's write lock is atomic; the winner is the one that sees
/// `rows_affected == 1`. Returns true when this caller won.
pub async fn claim_pending_send(pool: &SqlitePool, id: &str) -> Result<bool, SqlxError> {
    let claimed = sqlx::query(
        "UPDATE pending_sends SET status='sending', attempts=attempts+1, next_try_at=NULL WHERE id=? AND status='pending'",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(claimed.rows_affected() == 1)
}

/// Load one row by id, whatever its status.
pub async fn load_pending_send(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<PendingSend>, SqlxError> {
    sqlx::query_as(
        "SELECT id,user_id,mailbox_id,account_id,email,auth_email,payload,credential_sealed,send_at,retry_until,next_try_at,attempts,status,error,created_at FROM pending_sends WHERE id=?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Mark one row failed with a capped reason. A permanent refusal
/// (relay rejected the message) lands here; a transient failure
/// defers instead.
pub async fn mark_pending_send_failed(
    pool: &SqlitePool,
    id: &str,
    error: &str,
) -> Result<(), SqlxError> {
    sqlx::query("UPDATE pending_sends SET status='failed', error=? WHERE id=?")
        .bind(cap_error(error))
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Put one row back in the queue for another try after `next_try_at`.
pub async fn defer_pending_send(
    pool: &SqlitePool,
    id: &str,
    next_try_at: &str,
) -> Result<(), SqlxError> {
    sqlx::query("UPDATE pending_sends SET status='pending', next_try_at=? WHERE id=?")
        .bind(next_try_at)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete one row: dispatched, undone, or past its retry deadline.
pub async fn delete_pending_send(pool: &SqlitePool, id: &str) -> Result<(), SqlxError> {
    sqlx::query("DELETE FROM pending_sends WHERE id=?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Release a won claim back to the queue: only a row still
/// `sending` moves, so a concurrent cancel or delete cannot be
/// undone by the release. `next_try_at` is the caller's backoff:
/// the sweeper runs every second, so releasing without a backoff
/// would hot-loop a row whose failure keeps recurring. Returns
/// true when a row was released.
pub async fn release_pending_send_claim(
    pool: &SqlitePool,
    id: &str,
    next_try_at: &str,
) -> Result<bool, SqlxError> {
    let released = sqlx::query(
        "UPDATE pending_sends SET status='pending', next_try_at=? WHERE id=? AND status='sending'",
    )
    .bind(next_try_at)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(released.rows_affected() == 1)
}

/// Reserve one slot of the hourly send cap, atomically: the single
/// INSERT is an atomic statement under SQLite's write lock, so two
/// concurrent sends cannot both pass the cap (TOCTOU). `false`
/// means the user is at the cap. The reservation happens at
/// dispatch time, in the sweeper, not at queue time: a queued send
/// must not consume a slot it may never use (the user can still
/// undo it). The subject is the hashed `send:{user_id}` identity;
/// `now` is the event timestamp and `since` one hour before it,
/// both seconds-precision RFC3339 UTC derived by the caller, as
/// is the fresh event id: this crate has no auth, clock, or uuid
/// dependency.
pub async fn reserve_send_slot(
    pool: &SqlitePool,
    event_id: &str,
    subject_hash: &str,
    now: &str,
    since: &str,
    sends_per_hour: i64,
) -> Result<bool, SqlxError> {
    let reserved = sqlx::query(
        "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
         SELECT ?, ?, 'send', ?, 'allowed' \
         WHERE (SELECT COUNT(*) FROM rate_limit_events WHERE subject_hash = ? AND action = 'send' AND occurred_at > ?) < ?",
    )
    .bind(event_id)
    .bind(subject_hash)
    .bind(now)
    .bind(subject_hash)
    .bind(since)
    .bind(sends_per_hour)
    .execute(pool)
    .await?;
    Ok(reserved.rows_affected() > 0)
}

/// Reserve `count` slots of the hourly send cap in one atomic
/// statement, for a send with many recipients (a calendar
/// invite to 50 attendees must draw 50 slots, not one). All or
/// nothing: when fewer than `count` slots remain, no row is
/// written and the result is `false`. The reservation rows get
/// ids `<event_id>-1` to `<event_id>-<count>`, so
/// `refund_send_slots` can give the whole batch back. A
/// `count` below 1 reserves nothing and answers `false`. The
/// count is also capped inside the function, not only by the
/// caller: a batch larger than the hourly cap can never fit,
/// and no batch may exceed `MAX_SEND_SLOTS_PER_BATCH`, so a
/// hostile or buggy count cannot make the recursive sequence
/// below generate unbounded rows before the cap check runs.
pub async fn reserve_send_slots(
    pool: &SqlitePool,
    event_id: &str,
    subject_hash: &str,
    now: &str,
    since: &str,
    sends_per_hour: i64,
    count: i64,
) -> Result<bool, SqlxError> {
    if count < 1 || count > sends_per_hour || count > MAX_SEND_SLOTS_PER_BATCH {
        return Ok(false);
    }
    let reserved = sqlx::query(
        "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?) \
         INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
         SELECT ? || '-' || n, ?, 'send', ?, 'allowed' FROM seq \
         WHERE (SELECT COUNT(*) FROM rate_limit_events \
                WHERE subject_hash = ? AND action = 'send' AND occurred_at > ?) + ? <= ?",
    )
    .bind(count)
    .bind(event_id)
    .bind(subject_hash)
    .bind(now)
    .bind(subject_hash)
    .bind(since)
    .bind(count)
    .bind(sends_per_hour)
    .execute(pool)
    .await?;
    Ok(reserved.rows_affected() == count as u64)
}

/// Give a batch reserved by `reserve_send_slots` back: delete
/// every `<event_id>-<n>` row. The event id is escaped before it
/// becomes a LIKE prefix: callers mint uuids today, but an id
/// containing `%` or `_` must never wildcard-match (and refund)
/// another reservation's rows. Unknown ids are a no-op, like
/// `refund_send_slot`.
pub async fn refund_send_slots(pool: &SqlitePool, event_id: &str) -> Result<(), SqlxError> {
    let mut pattern = String::with_capacity(event_id.len() + 2);
    for c in event_id.chars() {
        if matches!(c, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push_str("-%");
    sqlx::query("DELETE FROM rate_limit_events WHERE action='send' AND id LIKE ? ESCAPE '\\'")
        .bind(pattern)
        .execute(pool)
        .await?;
    Ok(())
}

/// Give one reserved slot back: delete the reservation event the
/// caller made for an attempt that never sent anything (a transient
/// relay failure that defers the row). A refunded slot frees the
/// cap for the retry instead of letting a flapping relay eat the
/// user's hourly sends one slot per attempt. Deleting an unknown
/// id is a no-op, so a double refund cannot free a slot twice.
pub async fn refund_send_slot(pool: &SqlitePool, event_id: &str) -> Result<(), SqlxError> {
    sqlx::query("DELETE FROM rate_limit_events WHERE id=? AND action='send'")
        .bind(event_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Find a still-undoable duplicate of a compose request: same user
/// and mailbox, byte-identical payload, still `pending`, created
/// within the undo window. Runs inside the caller's transaction,
/// next to the insert, so two concurrent double-submits cannot
/// both pass the lookup and both insert. `None` means no duplicate:
/// the caller inserts a fresh row.
pub async fn find_duplicate_pending_send(
    tx: &mut SqliteTx<'_>,
    user_id: &str,
    mailbox_id: &str,
    payload: &str,
    since: &str,
) -> Result<Option<PendingSend>, SqlxError> {
    sqlx::query_as(
        "SELECT id,user_id,mailbox_id,account_id,email,auth_email,payload,credential_sealed,send_at,retry_until,next_try_at,attempts,status,error,created_at FROM pending_sends WHERE user_id=? AND mailbox_id=? AND payload=? AND status='pending' AND created_at>=? ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .bind(payload)
    .bind(since)
    .fetch_optional(&mut **tx)
    .await
}

/// Persist one queued compose request inside the caller's
/// transaction (the `BEGIN IMMEDIATE` queue transaction that also
/// runs the duplicate lookup). Same row as `insert_pending_send`,
/// which stays the pool-level entry point for callers without a
/// transaction.
pub async fn insert_pending_send_tx(
    tx: &mut SqliteTx<'_>,
    send: &PendingSend,
) -> Result<(), SqlxError> {
    sqlx::query(
        "INSERT INTO pending_sends (id,user_id,mailbox_id,account_id,email,auth_email,payload,credential_sealed,send_at,retry_until,next_try_at,attempts,status,error,created_at) \
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&send.id)
    .bind(&send.user_id)
    .bind(&send.mailbox_id)
    .bind(&send.account_id)
    .bind(&send.email)
    .bind(&send.auth_email)
    .bind(&send.payload)
    .bind(&send.credential_sealed)
    .bind(&send.send_at)
    .bind(&send.retry_until)
    .bind(&send.next_try_at)
    .bind(send.attempts)
    .bind(&send.status)
    .bind(&send.error)
    .bind(&send.created_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// One row of `integration_email_requests`: the whole
/// IntegrationEmailRequest aggregate. Status is one of `sending` /
/// `accepted` / `failed` / `unknown` (migration 003 CHECK).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IntegrationEmailRequest {
    pub id: String,
    pub key_id: String,
    pub idempotency_key: String,
    pub template_id: String,
    pub recipient_hash: String,
    pub request_hash: String,
    pub status: String,
    pub provider: Option<String>,
    pub provider_message_id: Option<String>,
    pub error_message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Everything one transactional send inserts: the row starts
/// `sending`; the orchestrator updates it to its terminal status
/// after the relay answers.
pub struct NewEmailRequest<'a> {
    pub id: &'a str,
    pub key_id: &'a str,
    pub idempotency_key: &'a str,
    pub template_id: &'a str,
    pub recipient_hash: &'a str,
    pub request_hash: &'a str,
    pub created_at: &'a str,
    pub updated_at: &'a str,
}

/// The columns the transactional send reads from an active
/// integration key. The scope and expiry checks are pure
/// decisions in the orchestrator; this is only the lookup.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ActiveKey {
    pub token_hash: String,
    pub app_id: String,
    pub scopes_json: String,
    pub expires_at: Option<String>,
}

/// Load one active key by id, for the transactional send's
/// authentication. A revoked or unknown key answers `None`.
pub async fn load_active_key(
    pool: &SqlitePool,
    key_id: &str,
) -> Result<Option<ActiveKey>, SqlxError> {
    sqlx::query_as(
        "SELECT token_hash, app_id, scopes_json, expires_at FROM integration_keys WHERE key_id=? AND status='active'",
    )
    .bind(key_id)
    .fetch_optional(pool)
    .await
}

/// Record that a key was used. Best-effort in the caller only in
/// the sense that authentication already succeeded; a failure
/// here still fails the request, as before.
pub async fn touch_key_last_used(
    pool: &SqlitePool,
    key_id: &str,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query("UPDATE integration_keys SET last_used_at=? WHERE key_id=?")
        .bind(now)
        .bind(key_id)
        .execute(pool)
        .await?;
    Ok(())
}

type SqliteTx<'a> = sqlx::Transaction<'a, sqlx::Sqlite>;

/// Insert one transactional request, doing nothing on a
/// (key, idempotency key) conflict: the row's UNIQUE backstop is
/// what makes a retry safe. Returns the rows inserted: 1 for a
/// new request, 0 for a replay. Runs inside the caller's
/// `BEGIN IMMEDIATE` transaction, so the insert, the replay
/// lookup, and the quota count all see one consistent snapshot.
pub async fn insert_email_request(
    tx: &mut SqliteTx<'_>,
    req: &NewEmailRequest<'_>,
) -> Result<u64, SqlxError> {
    let inserted = sqlx::query(
        "INSERT INTO integration_email_requests (id,key_id,idempotency_key,template_id,recipient_hash,request_hash,status,created_at,updated_at) VALUES (?,?,?,?,?,?, 'sending', ?,?) ON CONFLICT(key_id,idempotency_key) DO NOTHING",
    )
    .bind(req.id)
    .bind(req.key_id)
    .bind(req.idempotency_key)
    .bind(req.template_id)
    .bind(req.recipient_hash)
    .bind(req.request_hash)
    .bind(req.created_at)
    .bind(req.updated_at)
    .execute(&mut **tx)
    .await?;
    Ok(inserted.rows_affected())
}

/// Load the earlier request for one (key, idempotency key), for
/// the replay path: the stored hash decides whether the replay
/// is the same request or a conflict, and the stored status
/// decides the answer.
pub async fn load_request_by_idempotency(
    tx: &mut SqliteTx<'_>,
    key_id: &str,
    idempotency_key: &str,
) -> Result<Option<IntegrationEmailRequest>, SqlxError> {
    sqlx::query_as(
        "SELECT id,key_id,idempotency_key,template_id,recipient_hash,request_hash,status,provider,provider_message_id,error_message,created_at,updated_at FROM integration_email_requests WHERE key_id=? AND idempotency_key=?",
    )
    .bind(key_id)
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await
}

/// Count this key's requests created today that are still
/// in-flight (`sending`) or accepted, plus the key's daily
/// limit. Counting `sending` rows closes the TOCTOU window at
/// limit-1 (two concurrent sends can no longer both pass when
/// the count sits at limit-1); `BEGIN IMMEDIATE` serializes the
/// transactions so a concurrent commit is visible before this
/// count runs. `exclude_id` is the request being counted for,
/// still `sending` itself at this point. `None` when the key row
/// is gone (deleted between authentication and this count): the
/// caller answers that explicitly instead of a misleading
/// database error.
pub async fn count_requests_today(
    tx: &mut SqliteTx<'_>,
    key_id: &str,
    since: &str,
    exclude_id: &str,
) -> Result<Option<(i64, i64)>, SqlxError> {
    sqlx::query_as(
        "SELECT COUNT(r.id), k.daily_send_limit FROM integration_keys k LEFT JOIN integration_email_requests r ON r.key_id=k.key_id AND r.created_at>=? AND r.status IN ('sending','accepted') AND r.id<>? WHERE k.key_id=? GROUP BY k.key_id",
    )
    .bind(since)
    .bind(exclude_id)
    .bind(key_id)
    .fetch_optional(&mut **tx)
    .await
}

/// Move one request to its terminal status after the relay
/// answers: `accepted` with the provider receipt, `failed` with
/// the relay's reason, `unknown` when nothing was proven
/// delivered. One UPDATE; the relay call itself cannot join the
/// transaction, so this lands after it, as before.
pub async fn update_request_outcome(
    pool: &SqlitePool,
    id: &str,
    status: &str,
    provider: Option<&str>,
    provider_message_id: Option<&str>,
    error_message: Option<&str>,
    now: &str,
) -> Result<(), SqlxError> {
    sqlx::query(
        "UPDATE integration_email_requests SET status=?,provider=?,provider_message_id=?,error_message=?,updated_at=? WHERE id=?",
    )
    .bind(status)
    .bind(provider)
    .bind(provider_message_id)
    .bind(error_message)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Load one request's status for its owning key, for the status
/// endpoint. A request under another key answers `None`, never
/// the stored status.
pub async fn load_request_status(
    pool: &SqlitePool,
    id: &str,
    key_id: &str,
) -> Result<Option<String>, SqlxError> {
    sqlx::query_scalar("SELECT status FROM integration_email_requests WHERE id=? AND key_id=?")
        .bind(id)
        .bind(key_id)
        .fetch_optional(pool)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    fn pending_send(id: &str) -> PendingSend {
        PendingSend {
            id: id.to_string(),
            user_id: "u1".to_string(),
            mailbox_id: "mb1".to_string(),
            account_id: "acc1".to_string(),
            email: "me@x.id".to_string(),
            auth_email: None,
            payload: "{}".to_string(),
            credential_sealed: "sealed".to_string(),
            send_at: "2026-01-01T00:00:10+00:00".to_string(),
            retry_until: "2026-01-01T01:00:10+00:00".to_string(),
            next_try_at: None,
            attempts: 0,
            status: "pending".to_string(),
            error: None,
            created_at: "2026-01-01T00:00:00+00:00".to_string(),
        }
    }

    #[test]
    fn backoff_is_five_seconds_per_attempt_capped_at_300() {
        assert_eq!(backoff_delay_secs(0), 0);
        assert_eq!(backoff_delay_secs(1), 5);
        assert_eq!(backoff_delay_secs(12), 60);
        assert_eq!(backoff_delay_secs(60), 300);
        assert_eq!(backoff_delay_secs(1000), 300);
    }

    #[test]
    fn error_cap_keeps_short_reasons_and_cuts_long_ones() {
        assert_eq!(cap_error("short"), "short");
        let long = "x".repeat(600);
        assert_eq!(cap_error(&long).chars().count(), 500);
        assert!(check_daily_quota(99, 100));
        assert!(!check_daily_quota(100, 100));
    }

    #[tokio::test]
    async fn insert_load_roundtrip() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let send = pending_send("r1");
        insert_pending_send(&pool, &send).await.unwrap();
        assert_eq!(load_pending_send(&pool, "r1").await.unwrap(), Some(send));
        assert_eq!(load_pending_send(&pool, "missing").await.unwrap(), None);
    }

    #[tokio::test]
    async fn claim_wins_once_and_bumps_attempts() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        insert_pending_send(&pool, &pending_send("c1"))
            .await
            .unwrap();
        assert!(claim_pending_send(&pool, "c1").await.unwrap());
        assert!(!claim_pending_send(&pool, "c1").await.unwrap());
        let row = load_pending_send(&pool, "c1").await.unwrap().unwrap();
        assert_eq!(row.status, "sending");
        assert_eq!(row.attempts, 1);
    }

    #[tokio::test]
    async fn release_claim_only_moves_sending_rows() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        insert_pending_send(&pool, &pending_send("r1"))
            .await
            .unwrap();
        // A merely pending row is untouched: no release, no next_try_at.
        assert!(
            !release_pending_send_claim(&pool, "r1", "2026-01-01T00:01:00+00:00")
                .await
                .unwrap()
        );
        let row = load_pending_send(&pool, "r1").await.unwrap().unwrap();
        assert_eq!(row.status, "pending");
        assert_eq!(row.next_try_at, None);
        // After a won claim the same call releases it with the backoff.
        assert!(claim_pending_send(&pool, "r1").await.unwrap());
        assert!(
            release_pending_send_claim(&pool, "r1", "2026-01-01T00:01:00+00:00")
                .await
                .unwrap()
        );
        let row = load_pending_send(&pool, "r1").await.unwrap().unwrap();
        assert_eq!(row.status, "pending");
        assert_eq!(
            row.next_try_at.as_deref(),
            Some("2026-01-01T00:01:00+00:00")
        );
        // A missing row releases nothing.
        assert!(
            !release_pending_send_claim(&pool, "missing", "2026-01-01T00:01:00+00:00")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn cancel_pending_sending_and_missing() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        insert_pending_send(&pool, &pending_send("u1"))
            .await
            .unwrap();
        assert_eq!(
            cancel_pending_send(&pool, "u1", "mb1", "u1").await.unwrap(),
            CancelOutcome::Cancelled
        );
        assert_eq!(
            load_pending_send(&pool, "u1").await.unwrap(),
            None,
            "cancelled row is gone"
        );
        assert_eq!(
            cancel_pending_send(&pool, "u1", "mb1", "u1").await.unwrap(),
            CancelOutcome::Unknown
        );
        let mut sending = pending_send("u2");
        sending.status = "sending".to_string();
        insert_pending_send(&pool, &sending).await.unwrap();
        assert_eq!(
            cancel_pending_send(&pool, "u1", "mb1", "u2").await.unwrap(),
            CancelOutcome::AlreadySent
        );
        // Another user's row is not theirs to cancel.
        assert_eq!(
            cancel_pending_send(&pool, "u2", "mb1", "u2").await.unwrap(),
            CancelOutcome::Unknown
        );
    }

    #[tokio::test]
    async fn stuck_claims_reset_and_expired_fail() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let mut stuck = pending_send("s1");
        stuck.status = "sending".to_string();
        stuck.next_try_at = Some("2026-01-01T00:01:00+00:00".to_string());
        insert_pending_send(&pool, &stuck).await.unwrap();
        insert_pending_send(&pool, &pending_send("s2"))
            .await
            .unwrap();
        reset_stuck_claims(&pool).await.unwrap();
        let row = load_pending_send(&pool, "s1").await.unwrap().unwrap();
        assert_eq!(row.status, "pending");
        assert_eq!(row.next_try_at, None);
        fail_expired_pending_sends(&pool, "2026-01-01T01:00:10+00:00")
            .await
            .unwrap();
        assert_eq!(
            load_pending_send(&pool, "s2")
                .await
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );
        // The reset row is pending again but its retry deadline has
        // also passed, so it fails too.
        assert_eq!(
            load_pending_send(&pool, "s1")
                .await
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );
    }

    #[tokio::test]
    async fn due_ids_are_ordered_and_limited() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let mut early = pending_send("e1");
        early.send_at = "2026-01-01T00:00:01+00:00".to_string();
        let mut late = pending_send("e2");
        late.send_at = "2026-01-01T00:00:05+00:00".to_string();
        let mut future = pending_send("e3");
        future.send_at = "2026-01-01T00:10:00+00:00".to_string();
        for row in [early, late, future] {
            insert_pending_send(&pool, &row).await.unwrap();
        }
        assert_eq!(
            due_pending_send_ids(&pool, "2026-01-01T00:00:10+00:00", 10)
                .await
                .unwrap(),
            vec!["e1".to_string(), "e2".to_string()]
        );
        assert_eq!(
            due_pending_send_ids(&pool, "2026-01-01T00:00:10+00:00", 1)
                .await
                .unwrap(),
            vec!["e1".to_string()]
        );
    }

    #[tokio::test]
    async fn mark_failed_caps_the_reason_and_defer_requeues() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        insert_pending_send(&pool, &pending_send("f1"))
            .await
            .unwrap();
        mark_pending_send_failed(&pool, "f1", &"y".repeat(600))
            .await
            .unwrap();
        let row = load_pending_send(&pool, "f1").await.unwrap().unwrap();
        assert_eq!(row.status, "failed");
        assert_eq!(row.error.unwrap().chars().count(), 500);
        insert_pending_send(&pool, &pending_send("f2"))
            .await
            .unwrap();
        defer_pending_send(&pool, "f2", "2026-01-01T00:05:00+00:00")
            .await
            .unwrap();
        let row = load_pending_send(&pool, "f2").await.unwrap().unwrap();
        assert_eq!(row.status, "pending");
        assert_eq!(
            row.next_try_at.as_deref(),
            Some("2026-01-01T00:05:00+00:00")
        );
        delete_pending_send(&pool, "f2").await.unwrap();
        assert_eq!(load_pending_send(&pool, "f2").await.unwrap(), None);
    }

    #[tokio::test]
    async fn reserve_slot_caps_per_subject_per_hour() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let now = "2026-01-01T00:30:00+00:00";
        let since = "2025-12-31T23:30:00+00:00";
        assert!(reserve_send_slot(&pool, "ev1", "subj-u1", now, since, 2)
            .await
            .unwrap());
        assert!(reserve_send_slot(&pool, "ev2", "subj-u1", now, since, 2)
            .await
            .unwrap());
        assert!(!reserve_send_slot(&pool, "ev3", "subj-u1", now, since, 2)
            .await
            .unwrap());
        // Another subject is unaffected.
        assert!(reserve_send_slot(&pool, "ev4", "subj-u2", now, since, 2)
            .await
            .unwrap());
    }

    /// L4: a multi-recipient invite draws one quota slot per
    /// attendee, all or nothing, and a refused batch writes no
    /// rows. Refunding the batch frees every slot it took.
    #[tokio::test]
    async fn reserve_slots_per_attendee_all_or_nothing() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let now = "2026-01-01T00:30:00+00:00";
        let since = "2025-12-31T23:30:00+00:00";
        assert!(
            reserve_send_slots(&pool, "inv1", "subj-u1", now, since, 5, 3)
                .await
                .unwrap()
        );
        // Only 2 slots remain: a batch of 3 is refused whole.
        assert!(
            !reserve_send_slots(&pool, "inv2", "subj-u1", now, since, 5, 3)
                .await
                .unwrap()
        );
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 3, "refused batch must write nothing");
        assert!(
            reserve_send_slots(&pool, "inv3", "subj-u1", now, since, 5, 2)
                .await
                .unwrap()
        );
        // Cap full now, even for a single slot or another batch.
        assert!(!reserve_send_slot(&pool, "ev1", "subj-u1", now, since, 5)
            .await
            .unwrap());
        // Another subject is unaffected; zero count never passes.
        assert!(
            reserve_send_slots(&pool, "inv4", "subj-u2", now, since, 5, 5)
                .await
                .unwrap()
        );
        assert!(
            !reserve_send_slots(&pool, "inv5", "subj-u3", now, since, 5, 0)
                .await
                .unwrap()
        );
        refund_send_slots(&pool, "inv1").await.unwrap();
        assert!(
            reserve_send_slots(&pool, "inv6", "subj-u1", now, since, 5, 3)
                .await
                .unwrap()
        );
        // The count is capped inside the function: a batch larger
        // than the hourly cap, or past the hard batch ceiling,
        // reserves nothing and writes no rows, however large the
        // caller's numbers are.
        let rows_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        for (cap, count) in [
            (5, 6),
            (i64::MAX, i64::MAX),
            (i64::MAX, MAX_SEND_SLOTS_PER_BATCH + 1),
            (5, -1),
        ] {
            assert!(
                !reserve_send_slots(&pool, "inv7", "subj-u9", now, since, cap, count)
                    .await
                    .unwrap(),
                "cap {cap} count {count} must refuse"
            );
        }
        let rows_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows_after, rows_before, "capped batch must write nothing");
    }

    /// A refund id containing LIKE wildcards refunds only its own
    /// batch: `%` and `_` in the id are literal, never a pattern
    /// that frees another reservation.
    #[tokio::test]
    async fn refund_send_slots_escapes_like_wildcards() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let now = "2026-01-01T00:30:00+00:00";
        let since = "2025-12-31T23:30:00+00:00";
        for id in ["a%b", "a_b", "aXb", "a\\b"] {
            assert!(
                reserve_send_slots(&pool, id, "subj-u1", now, since, 100, 2)
                    .await
                    .unwrap(),
                "{id}"
            );
        }
        refund_send_slots(&pool, "a%b").await.unwrap();
        refund_send_slots(&pool, "a_b").await.unwrap();
        refund_send_slots(&pool, "a\\b").await.unwrap();
        let remaining: Vec<String> =
            sqlx::query_scalar("SELECT id FROM rate_limit_events ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec!["aXb-1".to_string(), "aXb-2".to_string()]);
    }

    #[tokio::test]
    async fn refund_send_slot_frees_the_cap_once() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let now = "2026-01-01T00:30:00+00:00";
        let since = "2025-12-31T23:30:00+00:00";
        assert!(reserve_send_slot(&pool, "ev1", "subj-u1", now, since, 1)
            .await
            .unwrap());
        assert!(!reserve_send_slot(&pool, "ev2", "subj-u1", now, since, 1)
            .await
            .unwrap());
        refund_send_slot(&pool, "ev1").await.unwrap();
        assert!(reserve_send_slot(&pool, "ev3", "subj-u1", now, since, 1)
            .await
            .unwrap());
        // A double refund deletes nothing and frees nothing twice.
        refund_send_slot(&pool, "ev1").await.unwrap();
        assert!(!reserve_send_slot(&pool, "ev4", "subj-u1", now, since, 1)
            .await
            .unwrap());
        // Refunding an unknown id is a no-op, not an error.
        refund_send_slot(&pool, "nope").await.unwrap();
    }

    #[tokio::test]
    async fn fail_expired_fails_stuck_sending_rows_past_deadline() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let mut stuck = pending_send("x1");
        stuck.status = "sending".to_string();
        stuck.retry_until = "2026-01-01T01:00:10+00:00".to_string();
        insert_pending_send(&pool, &stuck).await.unwrap();
        let mut live = pending_send("x2");
        live.status = "sending".to_string();
        live.retry_until = "2026-01-01T02:00:10+00:00".to_string();
        insert_pending_send(&pool, &live).await.unwrap();
        let mut pending_past = pending_send("x3");
        pending_past.retry_until = "2026-01-01T01:00:10+00:00".to_string();
        insert_pending_send(&pool, &pending_past).await.unwrap();
        fail_expired_pending_sends(&pool, "2026-01-01T01:00:10+00:00")
            .await
            .unwrap();
        assert_eq!(
            load_pending_send(&pool, "x1")
                .await
                .unwrap()
                .unwrap()
                .status,
            "failed",
            "stuck sending claim past its deadline fails"
        );
        assert_eq!(
            load_pending_send(&pool, "x1")
                .await
                .unwrap()
                .unwrap()
                .error
                .as_deref(),
            Some("retry_expired")
        );
        assert_eq!(
            load_pending_send(&pool, "x2")
                .await
                .unwrap()
                .unwrap()
                .status,
            "sending",
            "a live claim inside its window stays sending"
        );
        assert_eq!(
            load_pending_send(&pool, "x3")
                .await
                .unwrap()
                .unwrap()
                .status,
            "failed",
            "a pending row past its deadline still fails"
        );
    }

    #[tokio::test]
    async fn duplicate_lookup_matches_pending_row_in_window_only() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let send = pending_send("d1");
        insert_pending_send_tx(&mut tx, &send).await.unwrap();
        // Same user, mailbox, payload, created within the window.
        let found =
            find_duplicate_pending_send(&mut tx, "u1", "mb1", "{}", "2025-12-31T23:59:55+00:00")
                .await
                .unwrap();
        assert_eq!(found.as_ref().map(|row| row.id.as_str()), Some("d1"));
        // A different payload is not a duplicate.
        assert_eq!(
            find_duplicate_pending_send(
                &mut tx,
                "u1",
                "mb1",
                "{\"other\":1}",
                "2025-12-31T23:59:55+00:00"
            )
            .await
            .unwrap(),
            None
        );
        // A window that starts after the row was created misses it.
        assert_eq!(
            find_duplicate_pending_send(&mut tx, "u1", "mb1", "{}", "2026-01-01T00:00:01+00:00")
                .await
                .unwrap(),
            None
        );
        tx.commit().await.unwrap();
        // A claimed (sending) row is not a duplicate: it is past
        // its undo window by construction.
        claim_pending_send(&pool, "d1").await.unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert_eq!(
            find_duplicate_pending_send(&mut tx, "u1", "mb1", "{}", "2025-12-31T23:59:55+00:00")
                .await
                .unwrap(),
            None
        );
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn email_request_insert_replay_count_and_outcome() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        sqlx::query("INSERT INTO integration_keys (key_id,app_id,token_hash,scopes_json,created_at,daily_send_limit) VALUES ('k1','alpha',printf('%064d',0),'[]','2026-01-01T00:00:00+00:00',2)")
            .execute(&pool)
            .await
            .unwrap();
        let key = load_active_key(&pool, "k1").await.unwrap().unwrap();
        assert_eq!(key.app_id, "alpha");
        touch_key_last_used(&pool, "k1", "2026-01-01T00:00:00+00:00")
            .await
            .unwrap();
        let recipient_hash = "r".repeat(64);
        let request_hash = "h1".repeat(32);
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let req = NewEmailRequest {
            id: "req-1",
            key_id: "k1",
            idempotency_key: "idem-1",
            template_id: "auth.verify",
            recipient_hash: &recipient_hash,
            request_hash: &request_hash,
            created_at: "2026-01-01T00:00:00+00:00",
            updated_at: "2026-01-01T00:00:00+00:00",
        };
        assert_eq!(insert_email_request(&mut tx, &req).await.unwrap(), 1);
        assert_eq!(insert_email_request(&mut tx, &req).await.unwrap(), 0);
        let loaded = load_request_by_idempotency(&mut tx, "k1", "idem-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.id, "req-1");
        assert_eq!(loaded.status, "sending");
        // This request itself is still `sending` but excluded from
        // the count, so the count is 0 against a limit of 2.
        assert_eq!(
            count_requests_today(&mut tx, "k1", "2026-01-01T00:00:00+00:00", "req-1")
                .await
                .unwrap(),
            Some((0, 2))
        );
        tx.commit().await.unwrap();
        update_request_outcome(
            &pool,
            "req-1",
            "accepted",
            Some("resend"),
            Some("prov-1"),
            None,
            "2026-01-01T00:01:00+00:00",
        )
        .await
        .unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        // The accepted row now counts: 1 of 2.
        assert_eq!(
            count_requests_today(&mut tx, "k1", "2026-01-01T00:00:00+00:00", "req-2")
                .await
                .unwrap(),
            Some((1, 2))
        );
        tx.commit().await.unwrap();
    }
}
