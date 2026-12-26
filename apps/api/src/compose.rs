//! Folders, message actions (move / read / delete), drafts and sending.
use crate::email_address::valid_compose_address;
use crate::{
    check_read_limit, mailbox_creds, owned_account, owned_account_write, owned_mailbox_write,
    valid_message_id, ApiError, ApiResult, AppState, CurrentUser, S,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use iris_config::limits::{
    MAX_ATTACHMENT_NAME_CHARS, MAX_BODY, MAX_COMPOSE_ATTACHMENTS,
    MAX_COMPOSE_ATTACHMENTS_TOTAL_BYTES, MAX_COMPOSE_ATTACHMENT_BYTES, MAX_COMPOSE_HTML_BYTES,
    MAX_HEADER_IDS, MAX_HEADER_ID_LEN, MAX_RECIPIENTS, MAX_SUBJECT,
};
use iris_mail::{html as mail_html, Compose, ComposeAttachment, FOLDER_ROLES};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub(crate) fn folder_role(name: &str) -> Result<&'static str, ApiError> {
    FOLDER_ROLES
        .iter()
        .map(|(r, _)| *r)
        .find(|r| *r == name)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_folder"))
}

fn message_id(id: &str) -> Result<(), ApiError> {
    if valid_message_id(id) {
        Ok(())
    } else {
        Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))
    }
}

pub(crate) async fn folders(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
) -> ApiResult {
    let account = owned_account(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    check_read_limit(&s, &u).await?;
    let folders = s.jmap.folders(&creds.user, &creds.pass, &account).await?;
    Ok(Json(json!({ "folders": folders })).into_response())
}

#[derive(Deserialize)]
pub(crate) struct MoveBody {
    /// A standard folder role.
    folder: Option<String>,
    /// Or a custom folder id.
    folder_id: Option<String>,
}

pub(crate) async fn move_message(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, id)): Path<(String, String)>,
    Json(b): Json<MoveBody>,
) -> ApiResult {
    let account = owned_account_write(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    message_id(&id)?;
    if let Some(target) = b.folder_id {
        message_id(&target)?;
        let folders = s.jmap.folders(&creds.user, &creds.pass, &account).await?;
        if !folders
            .iter()
            .any(|f| f.id == target && f.role == iris_mail::CUSTOM_ROLE)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_folder"));
        }
        s.jmap
            .move_to_id(&creds.user, &creds.pass, &account, &id, &target)
            .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let role = folder_role(b.folder.as_deref().unwrap_or_default())?;
    if role == "drafts" {
        // Drafts are filled by composing, not by moving mail in. Sent is
        // allowed: Undo moves a message back to where it was, and a message
        // that was in Sent is a sent message.
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_folder"));
    }
    s.jmap
        .move_to(&creds.user, &creds.pass, &account, &id, role)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub(crate) struct SeenBody {
    seen: bool,
}

pub(crate) async fn set_seen(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, id)): Path<(String, String)>,
    Json(b): Json<SeenBody>,
) -> ApiResult {
    let account = owned_account_write(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    message_id(&id)?;
    s.jmap
        .set_seen(&creds.user, &creds.pass, &account, &id, b.seen)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Permanent delete, only for messages already in Trash, or drafts.
pub(crate) async fn delete_message(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, id)): Path<(String, String)>,
) -> ApiResult {
    let account = owned_account_write(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    message_id(&id)?;
    let roles = s
        .jmap
        .message_roles(&creds.user, &creds.pass, &account, &id)
        .await?;
    if !roles.iter().any(|r| r == "trash" || r == "drafts") {
        return Err(ApiError(StatusCode::CONFLICT, "move_to_trash_first"));
    }
    s.jmap
        .destroy_one(&creds.user, &creds.pass, &account, &id)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize, Serialize, Default, Clone)]
pub(crate) struct ComposeBody {
    #[serde(default)]
    pub(crate) to: Vec<String>,
    #[serde(default)]
    pub(crate) cc: Vec<String>,
    #[serde(default)]
    pub(crate) bcc: Vec<String>,
    #[serde(default)]
    pub(crate) subject: String,
    #[serde(default)]
    pub(crate) text: String,
    /// Rich-text body, when the user composed in HTML mode. Sanitized
    /// in `build()`; `None` means plain text only.
    #[serde(default)]
    pub(crate) html: Option<String>,
    pub(crate) in_reply_to: Option<String>,
    #[serde(default)]
    pub(crate) references: Vec<String>,
    /// Existing draft this replaces (deleted on save/send).
    pub(crate) draft_id: Option<String>,
    /// Files to attach: base64-encoded content, decoded and size-checked in
    /// `build()`. Kept as JSON (no multipart anywhere in this codebase).
    #[serde(default)]
    pub(crate) attachments: Vec<AttachmentBody>,
}

/// One attachment as the web sends it: base64 content + metadata.
#[derive(Deserialize, Serialize, Clone)]
pub(crate) struct AttachmentBody {
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) content_type: String,
    #[serde(default)]
    pub(crate) data: String,
}

fn clean_list(v: &[String]) -> Result<Vec<String>, ApiError> {
    v.iter()
        .map(|a| a.trim().to_lowercase())
        .filter(|a| !a.is_empty())
        .map(|a| {
            if valid_compose_address(&a) {
                Ok(a)
            } else {
                Err(ApiError(StatusCode::BAD_REQUEST, "invalid_recipient"))
            }
        })
        .collect()
}

/// Header ids for threading: angle brackets stripped, no whitespace.
fn clean_ids(v: impl IntoIterator<Item = String>) -> Vec<String> {
    v.into_iter()
        .map(|x| x.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        .filter(|x| {
            !x.is_empty() && x.len() <= MAX_HEADER_ID_LEN && !x.chars().any(char::is_whitespace)
        })
        .take(MAX_HEADER_IDS)
        .collect()
}

/// Decodes and bounds-checks the attachments from a compose request.
/// Filenames are validated as plain names, never paths: no separators,
/// no `.`/`..`, max 255 chars. A missing content type becomes
/// `application/octet-stream`; anything else must be a control-char-free
/// token (it lands in an upload `Content-Type` header, so CR/LF would be
/// header injection). All failures are one `invalid_attachment` error: the
/// client only needs to know the attachments were refused.
fn clean_attachments(v: &[AttachmentBody]) -> Result<Vec<ComposeAttachment>, ApiError> {
    let bad = || ApiError(StatusCode::BAD_REQUEST, "invalid_attachment");
    if v.len() > MAX_COMPOSE_ATTACHMENTS {
        return Err(bad());
    }
    let mut total = 0usize;
    let mut out = Vec::with_capacity(v.len());
    for a in v {
        let name = a.name.as_str();
        if name.is_empty()
            || name.chars().count() > MAX_ATTACHMENT_NAME_CHARS
            || name.contains(['/', '\\', '\0'])
            || name == "."
            || name == ".."
        {
            return Err(bad());
        }
        let content_type = if a.content_type.trim().is_empty() {
            "application/octet-stream".to_string()
        } else if a
            .content_type
            .chars()
            .any(|ch| (ch as u32) < 0x20 || (ch as u32) == 0x7f)
        {
            return Err(bad());
        } else {
            a.content_type.clone()
        };
        let bytes = BASE64.decode(&a.data).map_err(|_| bad())?;
        if bytes.len() > MAX_COMPOSE_ATTACHMENT_BYTES {
            return Err(bad());
        }
        total += bytes.len();
        if total > MAX_COMPOSE_ATTACHMENTS_TOTAL_BYTES {
            return Err(bad());
        }
        out.push(ComposeAttachment {
            name: name.to_string(),
            content_type,
            bytes,
        });
    }
    Ok(out)
}

/// Builds the validated send/draft payload. `from` is the active
/// mailbox's address, so a send from a linked mailbox carries that
/// mailbox as its From, never the login (primary) address.
pub(crate) fn build(from: &str, b: ComposeBody) -> Result<(Compose, Option<String>), ApiError> {
    if b.subject.len() > MAX_SUBJECT || b.text.len() > MAX_BODY || b.subject.contains(['\r', '\n'])
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    // HTML is sanitized server-side before it is stored or sent, and the
    // plain-text part is always present: when the user wrote HTML only,
    // it is derived from the sanitized HTML; otherwise the typed text
    // stands. A message that sanitizes down to nothing is plain text.
    let html = match &b.html {
        Some(h) if h.len() > MAX_COMPOSE_HTML_BYTES => {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
        }
        Some(h) => {
            let clean = mail_html::sanitize_html(h);
            if clean.trim().is_empty() {
                None
            } else {
                Some(clean)
            }
        }
        None => None,
    };
    let text = if b.text.is_empty() {
        match &html {
            Some(h) => mail_html::html_to_text(h),
            None => String::new(),
        }
    } else {
        b.text
    };
    let (to, cc, bcc) = (clean_list(&b.to)?, clean_list(&b.cc)?, clean_list(&b.bcc)?);
    if to.len() + cc.len() + bcc.len() > MAX_RECIPIENTS {
        return Err(ApiError(StatusCode::BAD_REQUEST, "too_many_recipients"));
    }
    if let Some(d) = &b.draft_id {
        message_id(d)?;
    }
    let c = Compose {
        from: from.to_string(),
        to,
        cc,
        bcc,
        subject: b.subject,
        text,
        html,
        in_reply_to: clean_ids(b.in_reply_to).into_iter().next(),
        references: clean_ids(b.references),
        attachments: clean_attachments(&b.attachments)?,
    };
    Ok((c, b.draft_id))
}

/// The client's Idempotency-Key, when well-formed. A malformed
/// key is ignored rather than failing a send/draft that could
/// succeed (the offline queue generates one key per attempt
/// and resends it on replay).
pub(crate) fn idempotency_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 128 && k.bytes().all(|c| c.is_ascii_graphic()))
}

/// Hash binding an idempotency key to its exact payload and
/// mailbox (finding 25): the same key replayed with a
/// different body is a conflict, never a silent success that
/// drops the second mail/draft.
pub(crate) fn payload_hash(mailbox_id: &str, body: &ComposeBody) -> Result<String, ApiError> {
    let payload = serde_json::to_string(body)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Ok(iris_auth::hash_token(&format!("{mailbox_id}\n{payload}")))
}

fn idempotency_conflict() -> ApiError {
    ApiError(StatusCode::CONFLICT, "idempotency_conflict")
}

/// What a send-key lookup inside the queue transaction found.
pub(crate) enum SendKeyLookup {
    Fresh,
    Replay { pending_id: String, send_at: String },
}

/// Prune expired send keys and look this key up, inside the
/// caller's `BEGIN IMMEDIATE` transaction so lookup, dedupe,
/// insert, and key record serialize. A stored payload hash
/// that differs from this payload is a 409 (finding 25);
/// pre-migration rows have no hash, cannot be verified, and
/// are accepted until the 7-day prune removes them.
pub(crate) async fn lookup_send_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    key: &str,
    hash: &str,
    prune_before: &str,
) -> Result<SendKeyLookup, ApiError> {
    sqlx::query("DELETE FROM compose_send_keys WHERE created_at < ?")
        .bind(prune_before)
        .execute(&mut **tx)
        .await?;
    let prior: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT pending_id, send_at, payload_hash FROM compose_send_keys \
         WHERE user_id = ? AND idempotency_key = ?",
    )
    .bind(user_id)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await?;
    match prior {
        None => Ok(SendKeyLookup::Fresh),
        Some((_, _, Some(stored))) if stored != hash => Err(idempotency_conflict()),
        Some((pending_id, send_at, _)) => Ok(SendKeyLookup::Replay {
            pending_id,
            send_at,
        }),
    }
}

/// Record a send key for the pending row it queued (or, on a
/// dedupe hit, the identical row already queued: finding 16,
/// so a replay after the undo window still answers from this
/// key instead of sending a second copy).
pub(crate) async fn record_send_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: &str,
    key: &str,
    pending_id: &str,
    send_at: &str,
    hash: &str,
    now: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO compose_send_keys \
         (user_id, idempotency_key, pending_id, send_at, created_at, payload_hash) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(key)
    .bind(pending_id)
    .bind(send_at)
    .bind(now)
    .bind(hash)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What claiming a draft-create key found (finding 28).
pub(crate) enum DraftClaim {
    /// This request owns the key and must create the draft,
    /// then fill (or release) the claim. The token fences
    /// those writes: if the claim is taken over while this
    /// request is still saving, its fill and release no
    /// longer match and cannot touch the new owner's claim.
    Claimed(String),
    /// A previous create with this key and payload finished;
    /// answer its draft id without creating a duplicate.
    Replay(String),
    /// A create with this key is still in flight (or crashed
    /// moments ago); the client retries and then replays.
    InProgress,
}

/// Claim a draft-create idempotency key before the mail-server
/// save, in one `BEGIN IMMEDIATE` transaction (prune included,
/// indexed by created_at). The claim row starts with no draft
/// id; `fill_draft_key` stores it after the save, so a lost
/// response replays to the same draft. A claim left unfilled
/// past `takeover_before` (the creator crashed between save
/// and fill, or before either) may be taken over: that narrow
/// crash window can still duplicate, which no client key can
/// prevent without mail-server idempotency, but a merely lost
/// response cannot. Each claim and takeover mints a fencing
/// token (migration 029); fill and release check it, so a
/// slow old owner that finishes after a takeover cannot
/// fill or delete the new owner's claim.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn claim_draft_key(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    mailbox_id: &str,
    key: &str,
    hash: &str,
    now: &str,
    prune_before: &str,
    takeover_before: &str,
) -> Result<DraftClaim, ApiError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    // Prune by creation age, but never an unfilled claim that
    // was recently claimed or taken over: its created_at can
    // be old while a save is in flight right now, and
    // deleting it would let a second claim in beside it.
    sqlx::query(
        "DELETE FROM compose_draft_keys WHERE created_at < ? \
         AND (draft_id IS NOT NULL OR updated_at < ?)",
    )
    .bind(prune_before)
    .bind(prune_before)
    .execute(&mut *tx)
    .await?;
    let prior: Option<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT mailbox_id, draft_id, payload_hash, updated_at FROM compose_draft_keys \
         WHERE user_id = ? AND idempotency_key = ?",
    )
    .bind(user_id)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await?;
    let claim_token = uuid::Uuid::new_v4().to_string();
    let claim = match prior {
        None => {
            sqlx::query(
                "INSERT INTO compose_draft_keys \
                 (user_id, idempotency_key, mailbox_id, draft_id, payload_hash, \
                  created_at, updated_at, claim_token) \
                 VALUES (?, ?, ?, NULL, ?, ?, ?, ?)",
            )
            .bind(user_id)
            .bind(key)
            .bind(mailbox_id)
            .bind(hash)
            .bind(now)
            .bind(now)
            .bind(&claim_token)
            .execute(&mut *tx)
            .await?;
            DraftClaim::Claimed(claim_token)
        }
        Some((stored_mailbox, _, stored_hash, _))
            if stored_mailbox != mailbox_id || stored_hash != hash =>
        {
            tx.rollback().await?;
            return Err(idempotency_conflict());
        }
        Some((_, Some(draft_id), _, _)) => DraftClaim::Replay(draft_id),
        Some((_, None, _, updated_at)) if updated_at.as_str() > takeover_before => {
            DraftClaim::InProgress
        }
        Some((_, None, _, updated_at)) => {
            // Stale unfilled claim: take it over atomically
            // and rotate the fencing token, so the old owner's
            // late fill or release stops matching here.
            let taken = sqlx::query(
                "UPDATE compose_draft_keys \
                 SET updated_at = ?, claim_token = ? \
                 WHERE user_id = ? AND idempotency_key = ? \
                   AND draft_id IS NULL AND updated_at = ?",
            )
            .bind(now)
            .bind(&claim_token)
            .bind(user_id)
            .bind(key)
            .bind(&updated_at)
            .execute(&mut *tx)
            .await?;
            if taken.rows_affected() == 1 {
                DraftClaim::Claimed(claim_token)
            } else {
                DraftClaim::InProgress
            }
        }
    };
    tx.commit().await?;
    Ok(claim)
}

/// Store the created draft id on its claim, fenced by the
/// claim token. `false` when the claim vanished or was taken
/// over (the token no longer matches): the draft exists, a
/// replay answers the new owner's draft instead, and the
/// caller logs that. A stale owner can never overwrite the
/// new claim with its own draft id.
pub(crate) async fn fill_draft_key(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    key: &str,
    claim_token: &str,
    draft_id: &str,
    now: &str,
) -> Result<bool, ApiError> {
    let done = sqlx::query(
        "UPDATE compose_draft_keys SET draft_id = ?, updated_at = ? \
         WHERE user_id = ? AND idempotency_key = ? \
           AND draft_id IS NULL AND claim_token = ?",
    )
    .bind(draft_id)
    .bind(now)
    .bind(user_id)
    .bind(key)
    .bind(claim_token)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Release an unfilled claim after a failed draft save, so an
/// immediate retry with the same key can proceed. Fenced by
/// the claim token: a stale owner whose save failed late
/// cannot delete the new owner's live claim. `false` when
/// the claim was no longer this owner's to release.
pub(crate) async fn release_draft_key(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    key: &str,
    claim_token: &str,
) -> Result<bool, ApiError> {
    let done = sqlx::query(
        "DELETE FROM compose_draft_keys \
         WHERE user_id = ? AND idempotency_key = ? \
           AND draft_id IS NULL AND claim_token = ?",
    )
    .bind(user_id)
    .bind(key)
    .bind(claim_token)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub(crate) async fn save_draft(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
    headers: HeaderMap,
    Json(b): Json<ComposeBody>,
) -> ApiResult {
    let mb = owned_mailbox_write(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    // Draft-create idempotency (finding 28): a save whose
    // response was lost must replay to the same draft, not
    // create a second one. Same key, different payload: 409.
    let key = idempotency_key(&headers).map(str::to_string);
    let hash = match &key {
        Some(_) => Some(payload_hash(&mailbox_id, &b)?),
        None => None,
    };
    let (c, replace) = build(&mb.email, b)?;
    let mut claim_token: Option<String> = None;
    if let (Some(key), Some(hash)) = (&key, &hash) {
        let now = chrono::Utc::now();
        match claim_draft_key(
            &s.pool,
            &u.user_id,
            &mailbox_id,
            key,
            hash,
            &crate::temp::ts(now),
            &crate::temp::ts(now - chrono::Duration::days(7)),
            &crate::temp::ts(now - chrono::Duration::minutes(2)),
        )
        .await?
        {
            DraftClaim::Claimed(token) => claim_token = Some(token),
            DraftClaim::Replay(id) => {
                return Ok(Json(json!({ "id": id })).into_response());
            }
            DraftClaim::InProgress => {
                return Err(ApiError(StatusCode::CONFLICT, "idempotency_in_progress"));
            }
        }
    }
    let saved = s
        .jmap
        .save_draft(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &c,
            replace.as_deref(),
        )
        .await;
    let id = match saved {
        Ok(id) => id,
        Err(e) => {
            if let (Some(key), Some(token)) = (&key, &claim_token) {
                if let Err(e) = release_draft_key(&s.pool, &u.user_id, key, token).await {
                    tracing::warn!("draft idempotency claim release failed: {}", e.1);
                }
            }
            return Err(e.into());
        }
    };
    if let (Some(key), Some(token)) = (&key, &claim_token) {
        match fill_draft_key(
            &s.pool,
            &u.user_id,
            key,
            token,
            &id,
            &crate::temp::ts(chrono::Utc::now()),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    "draft idempotency claim for draft {id} was taken over before fill; a replay answers the new owner's draft"
                );
            }
            Err(e) => {
                tracing::warn!("draft idempotency fill failed for draft {id}: {}", e.1);
            }
        }
    }
    Ok(Json(json!({ "id": id })).into_response())
}

/// First recipient outside our own domains, if any.
pub(crate) fn first_external<'a>(s: &AppState, c: &'a Compose) -> Option<&'a str> {
    c.to.iter()
        .chain(&c.cc)
        .chain(&c.bcc)
        .find(|a| {
            let d = a.rsplit_once('@').map(|x| x.1).unwrap_or_default();
            !s.config.send_local_domains.iter().any(|l| d == l)
        })
        .map(String::as_str)
}

/// Queue a compose send for the undo window instead of dispatching it:
/// the message goes out from the background sweeper once `send_at`
/// passes, and the web offers Undo until then. Validation and the
/// external-sending gate still fail fast here, so a request that could
/// never send is refused at once; the hourly cap is enforced at dispatch
/// time instead (see `sending::reserve_send_slot`, called from the
/// Sending apply path).
pub(crate) async fn send(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
    headers: HeaderMap,
    Json(b): Json<ComposeBody>,
) -> ApiResult {
    let mb = owned_mailbox_write(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    let (c, _draft) = build(&mb.email, b.clone())?;
    if c.to.is_empty() && c.cc.is_empty() && c.bcc.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "no_recipients"));
    }
    if first_external(&s, &c).is_some() && s.relay.is_none() && !s.config.send_external {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "external_sending_disabled",
        ));
    }
    let idempotency_key = idempotency_key(&headers);
    let queued = crate::apply::queue_pending_send(
        &s,
        &u,
        &mailbox_id,
        &mb.account_id,
        &mb.email,
        creds,
        b,
        idempotency_key,
    )
    .await?;
    // The send happened (it sits in the undo queue now): record the
    // mailbox and how many recipients it has, never the addresses.
    // A deduped double-submit queued nothing new, so it audits
    // nothing: the first submit already recorded this send.
    if !queued.deduped {
        // Send-as-shared is audited with the member as actor, so
        // the team can always tell who sent as the group address.
        if mb.is_shared() {
            crate::audit::record(
                &s.pool,
                Some(&u.user_id),
                &u.email,
                crate::audit::COMPANY_SHARED_SEND,
                Some("mailbox"),
                Some(&mailbox_id),
                json!({
                    "mailbox_id": mailbox_id,
                    "shared_email": mb.email,
                    "recipients": c.to.len() + c.cc.len() + c.bcc.len(),
                    "pending_id": queued.id,
                }),
                Some(&u.ip),
            )
            .await;
        }
        crate::audit::record(
            &s.pool,
            Some(&u.user_id),
            &u.email,
            crate::audit::MAIL_SEND,
            Some("mailbox"),
            Some(&mailbox_id),
            json!({
                "mailbox_id": mailbox_id,
                "recipients": c.to.len() + c.cc.len() + c.bcc.len(),
                "pending_id": queued.id,
            }),
            Some(&u.ip),
        )
        .await;
    }
    Ok(Json(json!({
        "pending": true,
        "id": queued.id,
        "send_at": queued.send_at,
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert!(valid_compose_address("a@example.com"));
        assert!(valid_compose_address("first.last+tag@sub.example.co"));
        for bad in [
            "", "a", "@x.id", "a@", "a@x", "a@.x", "a@x.", "a b@x.id", "a@x..id", "<a@x.id>",
            "a,b@x.id", "a@x.id\n",
        ] {
            assert!(!valid_compose_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn folder_whitelist() {
        assert_eq!(folder_role("trash").unwrap(), "trash");
        assert!(folder_role("junk").is_err());
        assert!(folder_role("../x").is_err());
    }

    #[test]
    fn header_ids_are_cleaned() {
        assert_eq!(
            clean_ids(vec!["<a@b>".into(), " ".into(), "x y".into()]),
            vec!["a@b".to_string()]
        );
    }

    #[test]
    fn from_is_the_active_mailbox_address() {
        // Compose sends from the active mailbox, never the login
        // (primary) address: a linked mailbox's mail carries that
        // mailbox as its From.
        let (c, _) = build("bob@x.id", body_with(vec![])).expect("valid compose");
        assert_eq!(c.from, "bob@x.id");
        let (c, _) = build("me@x.id", body_with(vec![])).expect("valid compose");
        assert_eq!(c.from, "me@x.id");
    }

    fn att(name: &str, content_type: &str, bytes: &[u8]) -> AttachmentBody {
        AttachmentBody {
            name: name.into(),
            content_type: content_type.into(),
            data: BASE64.encode(bytes),
        }
    }

    fn body_with(attachments: Vec<AttachmentBody>) -> ComposeBody {
        ComposeBody {
            to: vec!["b@x.id".into()],
            attachments,
            ..Default::default()
        }
    }

    fn invalid(b: ComposeBody) {
        let err = build("me@x.id", b).expect_err("must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(err.1, "invalid_attachment");
    }

    #[test]
    fn attachments_happy_path() {
        let (c, _) = build(
            "me@x.id",
            body_with(vec![
                att("notes.txt", "text/plain", b"hello"),
                att("blob.bin", "", b"\x00\x01"),
            ]),
        )
        .expect("valid attachments");
        assert_eq!(c.attachments.len(), 2);
        assert_eq!(c.attachments[0].name, "notes.txt");
        assert_eq!(c.attachments[0].content_type, "text/plain");
        assert_eq!(c.attachments[0].bytes, b"hello");
        // Empty content type defaults; it is never sent as an empty header.
        assert_eq!(c.attachments[1].content_type, "application/octet-stream");
    }

    #[test]
    fn attachments_reject_bad_base64() {
        let mut b = body_with(vec![att("a.txt", "text/plain", b"x")]);
        b.attachments[0].data = "!!!not base64!!!".into();
        invalid(b);
    }

    #[test]
    fn attachments_reject_oversize_file() {
        invalid(body_with(vec![att(
            "big.bin",
            "application/octet-stream",
            &vec![0u8; MAX_COMPOSE_ATTACHMENT_BYTES + 1],
        )]));
    }

    #[test]
    fn attachments_reject_oversize_total() {
        // Each file is under its own cap; the sum passes the total cap.
        let each = vec![0u8; 4_000_000];
        invalid(body_with(vec![
            att("a.bin", "application/octet-stream", &each),
            att("b.bin", "application/octet-stream", &each),
            att("c.bin", "application/octet-stream", &each),
        ]));
    }

    #[test]
    fn attachments_reject_bad_filename() {
        for name in ["", "a/b.txt", "a\\b.txt", ".", "..", &"x".repeat(256)] {
            invalid(body_with(vec![att(name, "text/plain", b"x")]));
        }
    }

    #[test]
    fn attachments_reject_bad_content_type() {
        invalid(body_with(vec![att(
            "a.txt",
            "text/plain\r\nInjected: yes",
            b"x",
        )]));
    }

    #[test]
    fn html_is_sanitized_and_text_derived_when_empty() {
        let mut b = body_with(vec![]);
        b.html = Some("<p>Hello <b>world</b></p><script>alert(1)</script>".into());
        b.text = String::new();
        let (c, _) = build("me@x.id", b).expect("valid html compose");
        assert_eq!(c.html.as_deref(), Some("<p>Hello <b>world</b></p>"));
        assert_eq!(c.text, "Hello world");
    }

    #[test]
    fn html_script_only_becomes_plain_text() {
        let mut b = body_with(vec![]);
        b.html = Some("<script>alert(1)</script>".into());
        b.text = String::new();
        let (c, _) = build("me@x.id", b).expect("valid compose");
        assert_eq!(c.html, None);
        assert_eq!(c.text, "");
    }

    #[test]
    fn typed_text_stands_when_html_present() {
        let mut b = body_with(vec![]);
        b.html = Some("<p>Rich</p>".into());
        b.text = "Typed".into();
        let (c, _) = build("me@x.id", b).expect("valid compose");
        assert_eq!(c.text, "Typed");
        assert_eq!(c.html.as_deref(), Some("<p>Rich</p>"));
    }

    #[test]
    fn oversize_html_is_rejected() {
        let mut b = body_with(vec![]);
        b.html = Some("x".repeat(MAX_COMPOSE_HTML_BYTES + 1));
        let err = build("me@x.id", b).expect_err("must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(err.1, "invalid_request");
    }

    #[test]
    fn payload_hash_binds_body_and_mailbox() {
        let a = body_with(vec![]);
        let mut b = body_with(vec![]);
        b.subject = "different".into();
        assert_eq!(
            payload_hash("mb1", &a).unwrap(),
            payload_hash("mb1", &a.clone()).unwrap()
        );
        assert_ne!(
            payload_hash("mb1", &a).unwrap(),
            payload_hash("mb1", &b).unwrap()
        );
        assert_ne!(
            payload_hash("mb1", &a).unwrap(),
            payload_hash("mb2", &a).unwrap()
        );
    }

    /// Findings 16+25+26 at the key-record layer: a recorded
    /// key replays only for the same payload hash, a different
    /// hash is a 409, legacy hash-less rows still replay, the
    /// prune removes expired keys, and the created_at indexes
    /// exist so the prune is not a scan under the write lock.
    #[tokio::test]
    async fn send_key_record_replay_conflict_prune() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        for index in [
            "idx_compose_send_keys_created",
            "idx_compose_draft_keys_created",
        ] {
            let found: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?",
            )
            .bind(index)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(found, 1, "{index}");
        }
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(matches!(
            lookup_send_key(&mut tx, "u1", "k1", "hash-a", "2026-09-24T00:00:00Z")
                .await
                .unwrap(),
            SendKeyLookup::Fresh
        ));
        record_send_key(
            &mut tx,
            "u1",
            "k1",
            "pend-1",
            "2026-10-01T00:00:10Z",
            "hash-a",
            "2026-10-01T00:00:00Z",
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        match lookup_send_key(&mut tx, "u1", "k1", "hash-a", "2026-09-24T00:00:00Z")
            .await
            .unwrap()
        {
            SendKeyLookup::Replay { pending_id, .. } => assert_eq!(pending_id, "pend-1"),
            SendKeyLookup::Fresh => panic!("recorded key must replay"),
        }
        let err = lookup_send_key(&mut tx, "u1", "k1", "hash-b", "2026-09-24T00:00:00Z")
            .await
            .err()
            .expect("different payload must conflict");
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "idempotency_conflict");
        tx.rollback().await.unwrap();

        // Legacy row without a hash: accepted, then pruned by age.
        sqlx::query(
            "INSERT INTO compose_send_keys \
             (user_id,idempotency_key,pending_id,send_at,created_at,payload_hash) \
             VALUES ('u1','old','pend-old','2026-09-01T00:00:10Z',\
                     '2026-09-01T00:00:00Z',NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert!(matches!(
            lookup_send_key(&mut tx, "u1", "old", "any", "2026-08-25T00:00:00Z")
                .await
                .unwrap(),
            SendKeyLookup::Replay { .. }
        ));
        // A later lookup prunes it (created before the bound).
        assert!(matches!(
            lookup_send_key(&mut tx, "u1", "k2", "hash-a", "2026-09-24T00:00:00Z")
                .await
                .unwrap(),
            SendKeyLookup::Fresh
        ));
        tx.commit().await.unwrap();
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM compose_send_keys WHERE idempotency_key='old'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(left, 0);
    }

    /// Finding 28: draft claim lifecycle. Claim, in-progress
    /// replay, payload conflict, fill then replay to the same
    /// draft, release after failure, stale-claim takeover.
    #[tokio::test]
    async fn draft_key_claim_lifecycle() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let claim = |hash: &'static str, now: &'static str, takeover: &'static str| {
            let pool = pool.clone();
            async move {
                claim_draft_key(
                    &pool,
                    "u1",
                    "mb1",
                    "dk1",
                    hash,
                    now,
                    "2026-09-24T00:00:00Z",
                    takeover,
                )
                .await
            }
        };
        let dk1_token = match claim("hash-a", "2026-10-01T00:00:00Z", "2026-09-30T23:58:00Z")
            .await
            .unwrap()
        {
            DraftClaim::Claimed(token) => token,
            _ => panic!("first claim must win"),
        };
        assert!(matches!(
            claim("hash-a", "2026-10-01T00:00:30Z", "2026-09-30T23:58:30Z")
                .await
                .unwrap(),
            DraftClaim::InProgress
        ));
        let err = claim("hash-b", "2026-10-01T00:00:30Z", "2026-09-30T23:58:30Z")
            .await
            .err()
            .expect("different payload must conflict");
        assert_eq!(err.0, StatusCode::CONFLICT);
        // Lost response after fill: replay answers the same id.
        assert!(fill_draft_key(
            &pool,
            "u1",
            "dk1",
            &dk1_token,
            "draft-1",
            "2026-10-01T00:01:00Z"
        )
        .await
        .unwrap());
        match claim("hash-a", "2026-10-01T01:00:00Z", "2026-10-01T00:58:00Z")
            .await
            .unwrap()
        {
            DraftClaim::Replay(id) => assert_eq!(id, "draft-1"),
            _ => panic!("filled claim must replay"),
        }
        // Release never deletes a filled claim.
        assert!(!release_draft_key(&pool, "u1", "dk1", &dk1_token)
            .await
            .unwrap());
        assert!(matches!(
            claim("hash-a", "2026-10-01T02:00:00Z", "2026-10-01T01:58:00Z")
                .await
                .unwrap(),
            DraftClaim::Replay(_)
        ));
        // Failed save releases the claim for an immediate retry.
        let dk2_token = match claim_draft_key(
            &pool,
            "u1",
            "mb1",
            "dk2",
            "hash-a",
            "2026-10-01T00:00:00Z",
            "2026-09-24T00:00:00Z",
            "2026-09-30T23:58:00Z",
        )
        .await
        .unwrap()
        {
            DraftClaim::Claimed(token) => token,
            _ => panic!("dk2 claim must win"),
        };
        assert!(release_draft_key(&pool, "u1", "dk2", &dk2_token)
            .await
            .unwrap());
        assert!(matches!(
            claim_draft_key(
                &pool,
                "u1",
                "mb1",
                "dk2",
                "hash-a",
                "2026-10-01T00:00:10Z",
                "2026-09-24T00:00:00Z",
                "2026-09-30T23:58:10Z"
            )
            .await
            .unwrap(),
            DraftClaim::Claimed(_)
        ));
        // Stale unfilled claim (creator crashed) is taken over.
        assert!(matches!(
            claim_draft_key(
                &pool,
                "u1",
                "mb1",
                "dk2",
                "hash-a",
                "2026-10-01T00:05:00Z",
                "2026-09-24T00:00:00Z",
                "2026-10-01T00:03:00Z"
            )
            .await
            .unwrap(),
            DraftClaim::Claimed(_)
        ));
    }

    /// Fencing: a slow owner whose claim was taken over after
    /// two minutes can neither fill nor release the new
    /// owner's claim; only the new token settles it.
    #[tokio::test]
    async fn draft_claim_takeover_fences_old_owner() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let claim_at = |now: &'static str, takeover: &'static str| {
            let pool = pool.clone();
            async move {
                claim_draft_key(
                    &pool,
                    "u1",
                    "mb1",
                    "dk-fence",
                    "hash-a",
                    now,
                    "2026-09-24T00:00:00Z",
                    takeover,
                )
                .await
                .unwrap()
            }
        };
        let old_token = match claim_at("2026-10-01T00:00:00Z", "2026-09-30T23:58:00Z").await {
            DraftClaim::Claimed(token) => token,
            _ => panic!("first claim must win"),
        };
        // Old owner is still saving at 00:03; the stale claim
        // is taken over and the token rotates.
        let new_token = match claim_at("2026-10-01T00:03:00Z", "2026-10-01T00:01:00Z").await {
            DraftClaim::Claimed(token) => token,
            _ => panic!("stale claim must be taken over"),
        };
        assert_ne!(old_token, new_token);
        // Old owner finishes late: its fill and release must
        // not touch the new claim.
        assert!(!fill_draft_key(
            &pool,
            "u1",
            "dk-fence",
            &old_token,
            "draft-old",
            "2026-10-01T00:03:30Z",
        )
        .await
        .unwrap());
        assert!(!release_draft_key(&pool, "u1", "dk-fence", &old_token)
            .await
            .unwrap());
        // New owner fills; replay answers its draft, not the
        // old owner's.
        assert!(fill_draft_key(
            &pool,
            "u1",
            "dk-fence",
            &new_token,
            "draft-new",
            "2026-10-01T00:04:00Z",
        )
        .await
        .unwrap());
        match claim_at("2026-10-01T00:05:00Z", "2026-10-01T00:03:00Z").await {
            DraftClaim::Replay(id) => assert_eq!(id, "draft-new"),
            _ => panic!("filled claim must replay the new owner's draft"),
        }
    }

    #[test]
    fn attachments_reject_too_many() {
        let many = (0..MAX_COMPOSE_ATTACHMENTS + 1)
            .map(|i| att(&format!("f{i}.txt"), "text/plain", b"x"))
            .collect();
        invalid(body_with(many));
    }
}
