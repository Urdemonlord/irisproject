//! Company user provisioning (Slice 2): create people, invite and
//! password-reset links, quota, disable/enable.
//!
//! Stalwart is truth for the account, credential, and quota; SQLite
//! mirrors the person for authorization and holds invite/reset token
//! hashes. The initial Stalwart password is random, never shown and
//! never stored: the account is unusable until the invitee sets
//! their own password through the one-time link. Raw tokens exist
//! only in the create/reissue response and the link fragment the
//! admin copies; the database and audit trail hold hashes and
//! metadata only.
//!
//! Role rules: members get 403 everywhere here. An admin may only
//! create members and only act on members (invite, reset, quota,
//! disable, enable), so an admin can never mint or take over a peer
//! admin or the owner. The owner may create and act on any role.
//! Only the owner changes roles (Slice 1). The last active owner
//! cannot be disabled, and nobody can disable themselves.
//!
//! Disable is an IRIS lockout: status flips, sessions are revoked in
//! the same transaction, and login refuses non-active users. The
//! Stalwart Account reference has no enable/disable field on the
//! User variant, so the mail account itself is not suspended:
//! direct IMAP/JMAP login with the real password still works while
//! disabled. That gap is named in the README until Stalwart offers
//! a safe suspend.

use crate::admin::require_admin;
use crate::email_address::valid_email_address;
use crate::{audit, client_ip, ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use iris_auth as auth;
use iris_database::admin as admin_db;
use iris_database::company as company_db;
use iris_mail::admin::AdminClient;
use iris_mail::MailError;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

const INVITE_TTL_HOURS: i64 = 72;
const RESET_TTL_HOURS: i64 = 1;
pub(crate) const DEFAULT_QUOTA_BYTES: i64 = 1073741824;
const MAX_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024 * 1024;
/// Failed accept attempts per IP per minute, mirroring the login
/// burst cap (5/min/IP).
const MAX_ACCEPT_FAILURES_PER_MINUTE: i64 = 5;
/// How long a token whose password write already succeeded may
/// retry only the IRIS finish. Bounded so a leaked link cannot
/// finish an accept forever; 24 hours is long enough for an
/// operator to fix a transient database failure and for the user
/// to retry, and short enough that a stale link dies. After the
/// window an owner or admin reissues a fresh link.
const RECOVERY_WINDOW_HOURS: i64 = 24;

pub(crate) fn admin_client(s: &AppState) -> Result<AdminClient, ApiError> {
    if !s.config.stalwart_admin_configured() {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "company_unavailable",
        ));
    }
    Ok(AdminClient::new(
        s.config.stalwart_management_url.clone(),
        s.config.stalwart_admin_user.clone(),
        s.config.stalwart_admin_password.clone(),
    ))
}

/// Fresh actor role/status from the database. The session snapshot
/// is already fresh per request; this closes the demotion race
/// between session load and a mutation that spans a Stalwart call.
pub(crate) async fn actor_now(s: &AppState, u: &CurrentUser) -> Result<String, ApiError> {
    let row = admin_db::load_user_status(&s.pool, &u.user_id).await?;
    match row {
        Some((_, status, role)) if status == "active" && (role == "owner" || role == "admin") => {
            Ok(role)
        }
        _ => Err(ApiError(StatusCode::FORBIDDEN, "forbidden")),
    }
}

/// Admins act on members only; the owner acts on anyone.
pub(crate) fn may_act_on(actor_role: &str, target_role: &str) -> bool {
    actor_role == "owner" || target_role == "member"
}

/// A link issuer keeps authority only while still an active
/// owner or admin entitled to act on the target's current role.
/// `may_act_on` alone is not enough: a demoted-to-member issuer
/// would still pass it for a member target.
fn issuer_authorized(issuer_status: &str, issuer_role: &str, target_role: &str) -> bool {
    issuer_status == "active"
        && matches!(issuer_role, "owner" | "admin")
        && may_act_on(issuer_role, target_role)
}

async fn load_target(
    s: &AppState,
    actor_role: &str,
    user_id: &str,
) -> Result<company_db::CompanyPerson, ApiError> {
    let person = company_db::load_person(&s.pool, user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !may_act_on(actor_role, &person.role) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok(person)
}

/// Recheck actor and target inside a write transaction, so a
/// demotion, disable, or target promotion landing after the
/// handler gate cannot ride a stale snapshot into the mutation.
/// Returns the target's fresh (status, role).
pub(crate) async fn actor_in_tx(
    tx: &mut iris_database::session::SqliteTx<'_>,
    u: &CurrentUser,
    target_id: &str,
) -> Result<(String, String), ApiError> {
    let actor = admin_db::load_user_status_tx(tx, &u.user_id).await?;
    let actor_role = match actor {
        Some((_, ref status, ref role))
            if status == "active" && (role == "owner" || role == "admin") =>
        {
            role.clone()
        }
        _ => return Err(ApiError(StatusCode::FORBIDDEN, "forbidden")),
    };
    let target = admin_db::load_user_status_tx(tx, target_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !may_act_on(&actor_role, &target.2) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok((target.1, target.2))
}

pub(crate) fn valid_quota(quota_bytes: i64) -> bool {
    (1..=MAX_QUOTA_BYTES).contains(&quota_bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatePersonBody {
    display_name: String,
    email: String,
    role: String,
    #[serde(default)]
    quota_bytes: Option<i64>,
}

/// `POST /api/v1/company/people`: create a pending company user and
/// return the one-time invite token. Unknown domain 422, taken
/// address 409, admin creating a non-member 403.
pub(crate) async fn create_person(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(body): Json<CreatePersonBody>,
) -> ApiResult {
    require_admin(&u)?;
    let actor_role = actor_now(&s, &u).await?;
    let display_name = body.display_name.trim().to_string();
    let email = body.email.trim().to_lowercase();
    let quota_bytes = body.quota_bytes.unwrap_or(DEFAULT_QUOTA_BYTES);
    if display_name.is_empty()
        || display_name.chars().count() > 100
        || !valid_email_address(&email)
        || !valid_quota(quota_bytes)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    if !matches!(body.role.as_str(), "owner" | "admin" | "member") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_role"));
    }
    if actor_role != "owner" && body.role != "member" {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let (local, domain) = email
        .split_once('@')
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if company_db::email_taken(&s.pool, &email).await? {
        return Err(ApiError(StatusCode::CONFLICT, "address_taken"));
    }
    let client = admin_client(&s)?;
    let domain_info = client
        .resolve_domain(domain)
        .await?
        .ok_or(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "unknown_domain"))?;

    // Random initial password: never shown, never stored. The
    // account cannot be used until the invitee sets their own.
    let initial_password = auth::new_token();
    let account_id = match client
        .create_user_account(
            local,
            &domain_info.id,
            &display_name,
            quota_bytes,
            &initial_password,
        )
        .await
    {
        Ok(id) => id,
        Err(MailError::Conflict(_)) => {
            return Err(ApiError(StatusCode::CONFLICT, "address_taken"));
        }
        Err(e) => return Err(e.into()),
    };

    let user_id = uuid::Uuid::new_v4().to_string();
    let mailbox_id = uuid::Uuid::new_v4().to_string();
    let token = auth::new_token();
    let now = auth::now();
    let expires_at = (chrono::Utc::now() + chrono::Duration::hours(INVITE_TTL_HOURS)).to_rfc3339();
    let mirror = async {
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Recheck the actor inside the write lock: an admin demoted
        // or disabled during the Stalwart call must not land a user.
        let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
        if !matches!(actor, Some((_, ref status, ref role))
            if status == "active" && (role == "owner" || (role == "admin" && body.role == "member")))
        {
            return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
        }
        company_db::insert_pending_user_tx(
            &mut tx,
            &user_id,
            &email,
            &display_name,
            &body.role,
            &mailbox_id,
            &account_id,
            quota_bytes,
            &now,
        )
        .await?;
        company_db::issue_token_tx(
            &mut tx,
            &uuid::Uuid::new_v4().to_string(),
            &user_id,
            &auth::hash_token(&token),
            "invite",
            &expires_at,
            &u.user_id,
            &now,
        )
        .await?;
        audit::record_tx(
            &mut tx,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_USER_CREATE,
            Some("user"),
            Some(&user_id),
            json!({"email": email, "role": body.role, "quota_bytes": quota_bytes}),
            Some(&u.ip),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), ApiError>(())
    }
    .await;
    if let Err(err) = mirror {
        // Compensate: remove the Stalwart account we just created.
        // If that also fails, audit the orphan for the operator.
        if client.destroy_account(&account_id).await.is_err() {
            audit::record(
                &s.pool,
                Some(&u.user_id),
                &u.email,
                audit::COMPANY_ACCOUNT_ORPHAN,
                Some("mail_account"),
                Some(&account_id),
                json!({"email": email, "reason": "mirror_failed_destroy_failed"}),
                Some(&u.ip),
            )
            .await;
        }
        // A UNIQUE race on the mirror is a taken address, not a 500.
        if err.0 == StatusCode::INTERNAL_SERVER_ERROR
            && company_db::email_taken(&s.pool, &email)
                .await
                .unwrap_or(false)
        {
            return Err(ApiError(StatusCode::CONFLICT, "address_taken"));
        }
        return Err(err);
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": user_id,
            "email": email,
            "display_name": display_name,
            "role": body.role,
            "status": "pending",
            "quota_bytes": quota_bytes,
            "invite_token": token,
            "invite_expires_at": expires_at,
        })),
    )
        .into_response())
}

/// Issue a fresh token for a person, superseding the live one, with
/// audit in the same transaction. Returns (raw token, expiry). A
/// recovery code spent on step-up is consumed in this same
/// transaction, after the actor and target checks, so a refused
/// issuance never burns the issuer's code.
async fn issue_link(
    s: &AppState,
    u: &CurrentUser,
    person: &company_db::CompanyPerson,
    purpose: &str,
    ttl_hours: i64,
    action: &'static str,
    recovery_code_hash: Option<&str>,
) -> Result<(String, String), ApiError> {
    let token = auth::new_token();
    let now = auth::now();
    let expires_at = (chrono::Utc::now() + chrono::Duration::hours(ttl_hours)).to_rfc3339();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    // Fresh actor and target role/status inside the write lock: a
    // target promoted after load_target must not receive a link
    // from an admin, and a status flip must not be ridden over.
    let (target_status, _) = actor_in_tx(&mut tx, u, &person.id).await?;
    let (want_status, conflict) = if purpose == "invite" {
        ("pending", "user_not_pending")
    } else {
        ("active", "user_not_active")
    };
    if target_status != want_status {
        return Err(ApiError(StatusCode::CONFLICT, conflict));
    }
    if let Some(hash) = recovery_code_hash {
        if !iris_database::two_factor::consume_recovery_code_tx(&mut tx, &u.user_id, hash, &now)
            .await?
        {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "totp_invalid"));
        }
    }
    company_db::issue_token_tx(
        &mut tx,
        &uuid::Uuid::new_v4().to_string(),
        &person.id,
        &auth::hash_token(&token),
        purpose,
        &expires_at,
        &u.user_id,
        &now,
    )
    .await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        action,
        Some("user"),
        Some(&person.id),
        json!({"email": person.email, "purpose": purpose}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    Ok((token, expires_at))
}

/// `POST /api/v1/company/people/:user_id/invite`: reissue the invite
/// link for a pending user. The old link dies at once.
pub(crate) async fn reissue_invite(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(user_id): Path<String>,
) -> ApiResult {
    require_admin(&u)?;
    let actor_role = actor_now(&s, &u).await?;
    let person = load_target(&s, &actor_role, &user_id).await?;
    if person.status != "pending" {
        return Err(ApiError(StatusCode::CONFLICT, "user_not_pending"));
    }
    let (token, expires_at) = issue_link(
        &s,
        &u,
        &person,
        "invite",
        INVITE_TTL_HOURS,
        audit::COMPANY_INVITE_REISSUE,
        None,
    )
    .await?;
    Ok(Json(json!({
        "id": person.id,
        "email": person.email,
        "invite_token": token,
        "invite_expires_at": expires_at,
    }))
    .into_response())
}

/// `POST /api/v1/company/people/:user_id/password-reset`: issue a
/// one-hour reset link for an active user.
pub(crate) async fn issue_password_reset(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(user_id): Path<String>,
    Json(body): Json<crate::two_factor::OwnerResetBody>,
) -> ApiResult {
    require_admin(&u)?;
    // Step-up (M8): the raw reset token returns to the requester,
    // so a stolen admin session alone must not mint one. Same
    // password or factor code check as owner TOTP reset. A
    // recovery code spent here is consumed inside issue_link's
    // transaction, only with successful issuance: a missing or
    // inactive target must not burn the issuer's code.
    let recovery_to_spend = crate::two_factor::verify_step_up(&s, &u, &body).await?;
    let actor_role = actor_now(&s, &u).await?;
    let person = load_target(&s, &actor_role, &user_id).await?;
    if person.status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "user_not_active"));
    }
    let (token, expires_at) = issue_link(
        &s,
        &u,
        &person,
        "password_reset",
        RESET_TTL_HOURS,
        audit::COMPANY_PASSWORD_RESET_ISSUE,
        recovery_to_spend.as_deref(),
    )
    .await?;
    Ok(Json(json!({
        "id": person.id,
        "email": person.email,
        "reset_token": token,
        "reset_expires_at": expires_at,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetQuotaBody {
    quota_bytes: i64,
}

/// `PATCH /api/v1/company/people/:user_id/quota`: write the quota to
/// Stalwart, read it back, mirror the read-back value.
pub(crate) async fn set_quota(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(user_id): Path<String>,
    Json(body): Json<SetQuotaBody>,
) -> ApiResult {
    require_admin(&u)?;
    if !valid_quota(body.quota_bytes) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_quota"));
    }
    let actor_role = actor_now(&s, &u).await?;
    let person = load_target(&s, &actor_role, &user_id).await?;
    let (Some(mailbox_id), Some(account_id)) = (
        person.mailbox_id.clone(),
        person.mail_server_account_id.clone(),
    ) else {
        return Err(ApiError(StatusCode::CONFLICT, "no_mailbox"));
    };
    let client = admin_client(&s)?;
    client
        .set_account_quota(&account_id, body.quota_bytes)
        .await?;
    // Read back where the API allows: the mirror stores what the
    // server reports, not what we asked for. A failed read-back
    // does not undo the accepted write, so mirror the requested
    // value and flag it in the audit detail instead of answering
    // an error that implies nothing changed.
    let (effective, read_back_failed) = match client.get_account_quota(&account_id).await {
        Ok(reported) => (reported.unwrap_or(body.quota_bytes), false),
        Err(_) => (body.quota_bytes, true),
    };
    // Mirror and audit commit together, with actor and target
    // rechecked inside the write lock after the Stalwart calls.
    let mirror = async {
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
        actor_in_tx(&mut tx, &u, &person.id).await?;
        if !company_db::set_mailbox_quota_tx(&mut tx, &mailbox_id, effective, &auth::now()).await? {
            return Err(ApiError(StatusCode::CONFLICT, "no_mailbox"));
        }
        audit::record_tx(
            &mut tx,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_QUOTA_CHANGE,
            Some("user"),
            Some(&person.id),
            json!({"email": person.email, "quota_bytes": effective,
                   "read_back_failed": read_back_failed}),
            Some(&u.ip),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), ApiError>(())
    }
    .await;
    if let Err(err) = mirror {
        // Stalwart already holds the new quota. Leave an audit row
        // naming the stale mirror before surfacing the error.
        audit::record(
            &s.pool,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_QUOTA_CHANGE,
            Some("user"),
            Some(&person.id),
            json!({"email": person.email, "quota_bytes": effective,
                   "read_back_failed": read_back_failed, "mirror_failed": true}),
            Some(&u.ip),
        )
        .await;
        return Err(err);
    }
    Ok(Json(json!({
        "id": person.id,
        "email": person.email,
        "quota_bytes": effective,
    }))
    .into_response())
}

/// `POST /api/v1/company/people/:user_id/disable`: flip to disabled
/// and revoke sessions in one transaction. Last-owner and
/// self-disable guards apply; admins cannot disable non-members.
pub(crate) async fn disable_person(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(user_id): Path<String>,
) -> ApiResult {
    require_admin(&u)?;
    if u.user_id == user_id {
        return Err(ApiError(StatusCode::CONFLICT, "cannot_disable_self"));
    }
    let actor_role = actor_now(&s, &u).await?;
    let person = load_target(&s, &actor_role, &user_id).await?;
    if person.status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "user_not_active"));
    }
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    actor_in_tx(&mut tx, &u, &user_id).await?;
    if !admin_db::set_user_status_cond_tx(&mut tx, &user_id, "active", "disabled", &now).await? {
        if let Some((_, status, role)) = admin_db::load_user_status_tx(&mut tx, &user_id).await? {
            if status == "active" && role == "owner" {
                return Err(ApiError(StatusCode::CONFLICT, "last_owner"));
            }
        }
        return Err(ApiError(StatusCode::CONFLICT, "user_not_active"));
    }
    company_db::revoke_sessions_tx(&mut tx, &user_id, &now).await?;
    let agent_credentials = crate::agent::revoke_all_for_user_tx(&mut tx, &user_id).await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::USER_DISABLE,
        Some("user"),
        Some(&user_id),
        json!({"email": person.email}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    // The disabled user's agent credentials die on the mail
    // server too, not only in this database.
    crate::agent::destroy_credentials(&s, &agent_credentials).await;
    Ok(Json(json!({
        "id": person.id,
        "email": person.email,
        "status": "disabled",
    }))
    .into_response())
}

/// `POST /api/v1/company/people/:user_id/enable`: flip a disabled
/// user back to active. Login works again from this write on.
pub(crate) async fn enable_person(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(user_id): Path<String>,
) -> ApiResult {
    require_admin(&u)?;
    let actor_role = actor_now(&s, &u).await?;
    let person = load_target(&s, &actor_role, &user_id).await?;
    if person.status != "disabled" {
        return Err(ApiError(StatusCode::CONFLICT, "user_not_disabled"));
    }
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    actor_in_tx(&mut tx, &u, &user_id).await?;
    if !admin_db::set_user_status_cond_tx(&mut tx, &user_id, "disabled", "active", &now).await? {
        return Err(ApiError(StatusCode::CONFLICT, "user_not_disabled"));
    }
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::USER_ENABLE,
        Some("user"),
        Some(&user_id),
        json!({"email": person.email}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "id": person.id,
        "email": person.email,
        "status": "active",
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcceptBody {
    token: String,
    password: String,
}

/// True when the password contains the email local part or a
/// display-name part, case-insensitive, parts of 3 or more
/// alphanumeric characters. Mirrors the client scorer's
/// user-input check, which the accept page cannot run because
/// it only holds the token.
fn password_contains_name(password: &str, email: &str, display_name: &str) -> bool {
    let lower = password.to_lowercase();
    let local = email.split('@').next().unwrap_or_default();
    // Whole local part plus its word parts: nama.belakang and
    // nama_belakang must block a password holding just "belakang".
    let mut parts: Vec<String> = vec![local.to_lowercase()];
    parts.extend(
        local
            .split(|c: char| !c.is_alphanumeric())
            .map(|part| part.to_lowercase()),
    );
    parts.extend(
        display_name
            .split(|c: char| !c.is_alphanumeric())
            .map(|part| part.to_lowercase()),
    );
    parts
        .iter()
        .any(|part| part.chars().count() >= 3 && lower.contains(part.as_str()))
}

async fn accept_rate_limited(s: &AppState, ip: &str) -> Result<(), ApiError> {
    let subject = auth::hash_token(&format!("invite-accept-ip:{ip}"));
    let since = (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
    let failures: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rate_limit_events \
         WHERE subject_hash = ? AND action = 'invite_accept' \
           AND outcome = 'blocked' AND occurred_at > ?",
    )
    .bind(&subject)
    .bind(&since)
    .fetch_one(&s.pool)
    .await?;
    if failures >= MAX_ACCEPT_FAILURES_PER_MINUTE {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"));
    }
    Ok(())
}

async fn record_accept_failure(s: &AppState, ip: &str) {
    let subject = auth::hash_token(&format!("invite-accept-ip:{ip}"));
    let _ = sqlx::query(
        "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
         VALUES (?, ?, 'invite_accept', ?, 'blocked')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&subject)
    .bind(auth::now())
    .execute(&s.pool)
    .await;
}

/// Claim a token inside one write transaction, rechecking the
/// user's fresh status and the issuer's authority there: a user
/// disabled (or activated) after the snapshot load must not
/// complete the accept, and a link an admin issued for a member
/// must die when that member has since become an admin or owner,
/// so the admin holding the raw token cannot take over a peer.
/// The issuer must still be active and allowed to act on the
/// target's current role. False means the token was not consumed;
/// the transaction is rolled back before returning so the caller
/// can record the failure on another connection without waiting
/// on this write lock.
async fn claim_accept_token(
    s: &AppState,
    invite: &company_db::InviteRow,
    purpose: &str,
    claim_at: &str,
) -> Result<bool, ApiError> {
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let fresh = admin_db::load_user_status_tx(&mut tx, &invite.user_id).await?;
    let want_status = if purpose == "invite" {
        "pending"
    } else {
        "active"
    };
    let issuer_ok = match &invite.created_by {
        Some(issuer_id) => {
            let issuer = admin_db::load_user_status_tx(&mut tx, issuer_id).await?;
            matches!(
                (issuer, &fresh),
                (Some((_, ref i_status, ref i_role)), Some((_, _, ref t_role)))
                    if issuer_authorized(i_status, i_role, t_role)
            )
        }
        None => false,
    };
    if !issuer_ok || !matches!(fresh, Some((_, ref status, _)) if status == want_status) {
        tx.rollback().await?;
        return Ok(false);
    }
    if !company_db::consume_token_tx(&mut tx, &invite.id, claim_at).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.commit().await?;
    Ok(true)
}

enum Completion {
    /// Finish ran; payload is whether the user's status still
    /// matched the purpose.
    Done(bool),
    /// A recovery retry is no longer authorized: outside the
    /// recovery window, issuer demoted or disabled, or target
    /// status no longer matches the purpose. The caller answers
    /// the generic `invalid_token`. The password is already
    /// written, so blocking the finish can leave the user unable
    /// to sign in through IRIS; an owner or admin reissues a
    /// fresh link. Security over convenience.
    Unauthorized,
}

/// Finish the IRIS side of an accept whose password is already
/// written to Stalwart: activation or session revoke, audit, and
/// the completed marker commit together. Safe to retry after a
/// transient failure; the password is never written here.
///
/// A recovery retry (`recovering`, the password write happened in
/// an earlier request) is re-authorized inside this transaction:
/// the write must be inside the recovery window, the issuer must
/// still be an active owner or admin entitled to the target's
/// current role, and the target status must still match the
/// purpose. The first finish in the claiming request needs no
/// recheck: the claim just authorized it.
async fn complete_accept(
    s: &AppState,
    invite: &company_db::InviteRow,
    purpose: &str,
    ip: &str,
    recovering: bool,
) -> Result<Completion, ApiError> {
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    if recovering {
        type InviteRecoveryRow = (Option<String>, Option<String>, Option<String>, String);
        let fresh_invite: Option<InviteRecoveryRow> = sqlx::query_as(
            "SELECT password_written_at, completed_at, created_by, purpose \
                 FROM account_invites WHERE id = ?",
        )
        .bind(&invite.id)
        .fetch_optional(&mut *tx)
        .await?;
        let target = admin_db::load_user_status_tx(&mut tx, &invite.user_id).await?;
        let want_status = if purpose == "invite" {
            "pending"
        } else {
            "active"
        };
        let in_window = fresh_invite
            .as_ref()
            .and_then(|(written, _, _, _)| written.as_deref())
            .and_then(|written| chrono::DateTime::parse_from_rfc3339(written).ok())
            .is_some_and(|written| {
                let age = chrono::Utc::now().signed_duration_since(written);
                age >= chrono::Duration::zero()
                    && age <= chrono::Duration::hours(RECOVERY_WINDOW_HOURS)
            });
        let issuer_ok = match fresh_invite
            .as_ref()
            .and_then(|(_, _, created_by, _)| created_by.as_deref())
        {
            Some(issuer_id) => {
                let issuer = admin_db::load_user_status_tx(&mut tx, issuer_id).await?;
                matches!(
                    (issuer, &target),
                    (Some((_, ref i_status, ref i_role)), Some((_, _, ref t_role)))
                        if issuer_authorized(i_status, i_role, t_role)
                )
            }
            None => false,
        };
        let authorized = in_window
            && issuer_ok
            && matches!(
                &fresh_invite,
                Some((Some(_), None, _, ref fresh_purpose)) if fresh_purpose == purpose
            )
            && matches!(&target, Some((_, ref status, _)) if status == want_status);
        if !authorized {
            tx.rollback().await?;
            return Ok(Completion::Unauthorized);
        }
    }
    // The password is already written to Stalwart and cannot be
    // rolled back. If the status flipped during that write, say so
    // instead of claiming success: do not activate a non-pending
    // user, always revoke sessions on reset, and audit the flip.
    let status_ok = if purpose == "invite" {
        let activated = company_db::activate_pending_tx(&mut tx, &invite.user_id, &now).await?;
        if activated {
            true
        } else {
            let fresh = admin_db::load_user_status_tx(&mut tx, &invite.user_id).await?;
            matches!(fresh, Some((_, ref status, _)) if status == "active")
        }
    } else {
        company_db::revoke_sessions_tx(&mut tx, &invite.user_id, &now).await?;
        let fresh = admin_db::load_user_status_tx(&mut tx, &invite.user_id).await?;
        matches!(fresh, Some((_, ref status, _)) if status == "active")
    };
    // A password was just set (invite accept or reset): every
    // agent key of this user dies with it, grace included. The
    // password write already nulled every credential on the
    // primary account; keys bound to a linked mailbox still
    // need their dedicated credential destroyed below.
    let agent_credentials = crate::agent::revoke_all_for_user_tx(&mut tx, &invite.user_id).await?;
    audit::record_tx(
        &mut tx,
        Some(&invite.user_id),
        &invite.email,
        if purpose == "invite" {
            audit::COMPANY_INVITE_ACCEPT
        } else {
            audit::COMPANY_PASSWORD_RESET_ACCEPT
        },
        Some("user"),
        Some(&invite.user_id),
        json!({"email": invite.email, "status_ok": status_ok}),
        Some(ip),
    )
    .await?;
    if status_ok {
        sqlx::query(
            "UPDATE account_invites SET completed_at = ? \
             WHERE id = ? AND completed_at IS NULL",
        )
        .bind(&now)
        .bind(&invite.id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    crate::agent::destroy_credentials(s, &agent_credentials).await;
    Ok(Completion::Done(status_ok))
}

/// Shared accept flow for invite and password reset. The token is
/// claimed (consumed) before the Stalwart password write, so a
/// racing second accept can never overwrite the winner's password.
/// If the Stalwart write fails, the claim is released and the same
/// link can be retried. Once the write succeeds the token records
/// `password_written_at`; if finishing the IRIS side then fails,
/// the same link retries only that finish and never writes another
/// password, but only inside the recovery window and only while
/// the issuer is still an active owner or admin entitled to the
/// target's current role. Wrong, expired, used, wrong-purpose,
/// and unauthorized-recovery tokens all answer the same 400
/// `invalid_token`.
async fn accept(
    s: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    purpose: &str,
    body: AcceptBody,
) -> ApiResult {
    let ip = client_ip(peer, headers);
    accept_rate_limited(s, &ip).await?;
    // Minimum 12 (Arya, 18 Dec 2026). Stalwart zxcvbn is the
    // real strength gate; 12 is the floor the client checklist
    // teaches. Existing passwords are unaffected.
    if body.password.chars().count() < 12 || body.password.len() > 256 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "weak_password"));
    }
    if body.token.is_empty() || body.token.len() > 128 {
        record_accept_failure(s, &ip).await;
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_token"));
    }
    let invite = company_db::load_invite_by_hash(&s.pool, &auth::hash_token(&body.token)).await?;
    let now = auth::now();
    // A token whose password write already succeeded but whose
    // IRIS finish failed stays usable for that finish only, even
    // past link expiry; `complete_accept` bounds that retry to
    // the recovery window and rechecks issuer authority there.
    // A completed token is dead like any used token.
    let recovering = invite
        .as_ref()
        .is_some_and(|i| i.password_written_at.is_some() && i.completed_at.is_none());
    let Some(invite) = invite.filter(|i| {
        i.purpose == purpose
            && i.mail_server_account_id.is_some()
            && i.completed_at.is_none()
            && (recovering
                || (i.used_at.is_none()
                    && i.expires_at > now
                    && ((purpose == "invite" && i.status == "pending")
                        || (purpose == "password_reset" && i.status == "active"))))
    }) else {
        record_accept_failure(s, &ip).await;
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_token"));
    };
    let account_id = invite.mail_server_account_id.clone().unwrap_or_default();
    // The accept page only holds the token, never the email, so
    // the client checklist cannot check the name. The server
    // knows both: reject a password containing the email local
    // part or a display-name part before claiming the token, so
    // the link stays alive for a stronger retry.
    if !recovering && password_contains_name(&body.password, &invite.email, &invite.display_name) {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "weak_password",
                "message": "Do not use your email name or your own name in the password. Use a passphrase of a few uncommon words plus a number."
            })),
        )
            .into_response());
    }
    if !recovering {
        let client = admin_client(s)?;
        // Claim the token first: exactly one accept can pass here.
        let claim_at = auth::now();
        if !claim_accept_token(s, &invite, purpose, &claim_at).await? {
            record_accept_failure(s, &ip).await;
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_token"));
        }
        if let Err(e) = client
            .set_account_password(&account_id, &body.password)
            .await
        {
            // Release the claim so the same link can be retried once
            // the mail server is back. Conditional on our claim stamp,
            // so a superseding token is never resurrected.
            let _ = sqlx::query(
                "UPDATE account_invites SET used_at = NULL WHERE id = ? AND used_at = ?",
            )
            .bind(&invite.id)
            .bind(&claim_at)
            .execute(&s.pool)
            .await;
            // Weak password: 400 with the Stalwart description so
            // the page can say which pattern failed. The claim
            // was released above, the link still works.
            if let MailError::WeakPassword(message) = e {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "weak_password", "message": message })),
                )
                    .into_response());
            }
            return Err(e.into());
        }
        // Persist the recovery state before finishing. A few
        // attempts cover a transient database error; if every one
        // fails the finish below still runs, and only a failure
        // there too leaves the admin to reissue.
        for _ in 0..3 {
            if company_db::mark_password_written(&s.pool, &invite.id, &claim_at, &auth::now())
                .await
                .is_ok()
            {
                break;
            }
        }
    }

    // Finish the IRIS side, retrying transient database failures.
    // On a recovery retry this is the only step that runs.
    let mut completion = complete_accept(s, &invite, purpose, &ip, recovering).await;
    for _ in 0..2 {
        if completion.is_ok() {
            break;
        }
        completion = complete_accept(s, &invite, purpose, &ip, recovering).await;
    }
    let status_ok = match completion? {
        Completion::Done(status_ok) => status_ok,
        Completion::Unauthorized => {
            record_accept_failure(s, &ip).await;
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_token"));
        }
    };
    if !status_ok {
        let conflict = if purpose == "invite" {
            "user_not_pending"
        } else {
            "user_not_active"
        };
        return Err(ApiError(StatusCode::CONFLICT, conflict));
    }
    Ok(Json(json!({ "accepted": true, "email": invite.email })).into_response())
}

/// `POST /api/v1/auth/invite/accept`: set the first password.
/// Public; the token is the credential.
pub(crate) async fn accept_invite(
    State(s): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AcceptBody>,
) -> ApiResult {
    accept(&s, peer, &headers, "invite", body).await
}

/// `POST /api/v1/auth/password-reset/accept`: set a new password and
/// revoke every old session.
pub(crate) async fn accept_password_reset(
    State(s): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<AcceptBody>,
) -> ApiResult {
    accept(&s, peer, &headers, "password_reset", body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Creds;
    use axum::body::to_bytes;
    use std::collections::HashMap;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration},
    };

    #[derive(Default)]
    struct FakeState {
        accounts: HashMap<String, serde_json::Value>,
        names: HashMap<String, String>,
    }

    struct FakeMgmt {
        base_url: String,
        state: Arc<Mutex<FakeState>>,
        destroy_fails: Arc<AtomicBool>,
        update_fails: Arc<AtomicBool>,
        get_fails: Arc<AtomicBool>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn fake_mgmt() -> FakeMgmt {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(FakeState::default()));
        let destroy_fails = Arc::new(AtomicBool::new(false));
        let update_fails = Arc::new(AtomicBool::new(false));
        let get_fails = Arc::new(AtomicBool::new(false));
        let (task_state, task_destroy, task_update, task_get) = (
            state.clone(),
            destroy_fails.clone(),
            update_fails.clone(),
            get_fails.clone(),
        );
        let task = tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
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
                let request_line = String::from_utf8_lossy(&bytes[..end]).to_string();
                if request_line.contains("/jmap/session") {
                    let payload = serde_json::to_vec(&json!({
                        "primaryAccounts": {"urn:ietf:params:jmap:mail": "acct-u-admin"}
                    }))
                    .unwrap();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(&payload).await;
                    let _ = stream.flush().await;
                    continue;
                }
                let body: serde_json::Value =
                    serde_json::from_slice(&bytes[end + 4..]).unwrap_or(json!(null));
                let method = body["methodCalls"][0][0].as_str().unwrap_or_default();
                let args = &body["methodCalls"][0][1];
                let result = match method {
                    "x:Domain/get" => json!({"list": [
                        {"id": "d-x", "name": "x.id", "catchAllAddress": null}
                    ], "notFound": []}),
                    "x:Account/get" => {
                        let id = args["ids"][0].as_str().unwrap_or_default();
                        if task_get.load(Ordering::SeqCst) {
                            json!({"list": [], "notFound": [id]})
                        } else {
                            let st = task_state.lock().unwrap();
                            match st.accounts.get(id) {
                                Some(acct) => json!({"list": [{
                                "id": id,
                                "quotas": acct["quotas"].clone(),
                                "credentials": acct["credentials"].clone(),
                            }], "notFound": []}),
                                None => json!({"list": [], "notFound": [id]}),
                            }
                        }
                    }
                    "x:Account/set" => {
                        let mut st = task_state.lock().unwrap();
                        if let Some(create) = args["create"]["new"].as_object() {
                            let name = create["name"].as_str().unwrap_or_default().to_string();
                            match st.names.entry(name.clone()) {
                                std::collections::hash_map::Entry::Occupied(_) => {
                                    json!({"created": {}, "notCreated": {"new": {
                                        "type": "invalidProperties",
                                        "description": "address already exists"}}})
                                }
                                std::collections::hash_map::Entry::Vacant(slot) => {
                                    let id = format!("acct-{name}");
                                    slot.insert(id.clone());
                                    st.accounts.insert(
                                        id.clone(),
                                        serde_json::Value::Object(create.clone()),
                                    );
                                    json!({"created": {"new": {"id": id}}, "notCreated": {}})
                                }
                            }
                        } else if let Some(destroy) = args["destroy"].as_array() {
                            if task_destroy.load(Ordering::SeqCst) {
                                json!({"destroyed": [], "notDestroyed": {
                                    destroy[0].as_str().unwrap_or_default(): {"type": "forbidden"}}})
                            } else {
                                let mut destroyed = Vec::new();
                                for id in destroy {
                                    if let Some(id) = id.as_str() {
                                        st.accounts.remove(id);
                                        st.names.retain(|_, v| v != id);
                                        destroyed.push(json!(id));
                                    }
                                }
                                json!({"destroyed": destroyed, "notDestroyed": {}})
                            }
                        } else if let Some(update) = args["update"].as_object() {
                            if task_update.load(Ordering::SeqCst) {
                                json!({"updated": {}, "notUpdated": {
                                    update.keys().next().cloned().unwrap_or_default():
                                        {"type": "forbidden"}}})
                            } else {
                                for (id, patch) in update {
                                    if let Some(acct) = st.accounts.get_mut(id) {
                                        for (k, v) in patch.as_object().unwrap() {
                                            // JSON Pointer patch key, as
                                            // x:Account/set applies it:
                                            // walk segments, null deletes.
                                            let segments: Vec<&str> = k.split('/').collect();
                                            let mut node = &mut *acct;
                                            for seg in &segments[..segments.len() - 1] {
                                                if !node[seg].is_object() {
                                                    node[seg] = json!({});
                                                }
                                                node = &mut node[seg];
                                            }
                                            let last = segments[segments.len() - 1];
                                            if v.is_null() && segments.len() > 1 {
                                                if let Some(map) = node.as_object_mut() {
                                                    map.remove(last);
                                                }
                                            } else {
                                                node[last] = v.clone();
                                            }
                                        }
                                    }
                                }
                                // Live Stalwart confirms each
                                // updated id with a null value.
                                let updated: serde_json::Map<String, serde_json::Value> =
                                    update.keys().map(|id| (id.clone(), json!(null))).collect();
                                json!({"updated": updated, "notUpdated": {}})
                            }
                        } else {
                            json!({})
                        }
                    }
                    _ => json!({}),
                };
                let payload = serde_json::to_vec(&json!({
                    "methodResponses": [[method, result, "c"]]
                }))
                .unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.flush().await;
            }
        });
        FakeMgmt {
            base_url,
            state,
            destroy_fails,
            update_fails,
            get_fails,
            _task: task,
        }
    }

    fn admin_pass() -> String {
        ["admin-", "pass"].concat()
    }

    async fn test_state(fake: &FakeMgmt) -> Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        for (id, email, role, status) in [
            ("u-owner", "owner@x.id", "owner", "active"),
            ("u-admin", "admin@x.id", "admin", "active"),
            ("u-member", "member@x.id", "member", "active"),
        ] {
            sqlx::query(
                "INSERT INTO app_users (id,email,display_name,role,status,created_at,updated_at) \
                 VALUES (?,?,?,?,?,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(email)
            .bind(id)
            .bind(role)
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,quota_bytes,created_at,updated_at) \
                 VALUES (?,?,?,?, 'active', 1073741824, '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(format!("m-{id}"))
            .bind(id)
            .bind(email)
            .bind(format!("acct-{id}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        Arc::new(AppState {
            pool,
            organize_lock: tokio::sync::Mutex::new(()),
            jmap: iris_mail::JmapClient::new(fake.base_url.clone()),
            http: reqwest::Client::new(),
            dns: crate::domains::default_resolver(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
            heartbeat: crate::heartbeat::HeartbeatState::new(),
            mail_watch: crate::notify::MailWatch::from_limits(),
            config: iris_config::Config {
                env: "test".into(),
                host: "127.0.0.1".into(),
                port: 8000,
                database_url: "sqlite::memory:".into(),
                session_secret: "test-secret".into(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: "http://127.0.0.1:9".into(),
                stalwart_management_url: fake.base_url.clone(),
                stalwart_admin_user: "admin".into(),
                stalwart_admin_password: admin_pass(),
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
            },
        })
    }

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
            session_token: "tok".into(),
            ip: "127.0.0.1".into(),
            mailbox_creds: vec![],
        }
    }

    fn owner() -> CurrentUser {
        actor("u-owner", "owner@x.id", "owner")
    }
    fn admin() -> CurrentUser {
        actor("u-admin", "admin@x.id", "admin")
    }
    fn step_up_body() -> crate::two_factor::OwnerResetBody {
        crate::two_factor::OwnerResetBody {
            password: Some("admin-account-pass".into()),
            code: None,
        }
    }
    fn member() -> CurrentUser {
        actor("u-member", "member@x.id", "member")
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn create_body(email: &str, role: &str) -> CreatePersonBody {
        CreatePersonBody {
            display_name: "New Person".into(),
            email: email.into(),
            role: role.into(),
            quota_bytes: Some(2 * 1024 * 1024 * 1024),
        }
    }

    fn peer() -> ConnectInfo<SocketAddr> {
        ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345)))
    }

    async fn create_alice(s: &Arc<AppState>) -> serde_json::Value {
        let resp = create_person(
            State(s.clone()),
            Extension(owner()),
            Json(create_body("alice@x.id", "member")),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        body_json(resp).await
    }

    #[tokio::test]
    async fn create_invite_accept_single_use_and_audit_has_no_secrets() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let created = create_alice(&s).await;
        assert_eq!(created["status"], "pending");
        let token = created["invite_token"].as_str().unwrap().to_string();
        let user_id = created["id"].as_str().unwrap().to_string();

        // Pending mirror, hash-only token storage.
        let (status, hash): (String, String) = sqlx::query_as(
            "SELECT u.status, i.token_hash FROM app_users u \
             JOIN account_invites i ON i.user_id = u.id WHERE u.id = ?",
        )
        .bind(&user_id)
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(status, "pending");
        assert_eq!(hash, auth::hash_token(&token));
        assert_ne!(hash, token);

        // Wrong token rejected generically.
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: "wrong-token".into(),
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::BAD_REQUEST, "invalid_token"));

        // Accept sets the Stalwart password and activates.
        let resp = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let person = company_db::load_person(&s.pool, &user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(person.status, "active");
        {
            let st = fake.state.lock().unwrap();
            let acct = &st.accounts["acct-alice"];
            assert_eq!(
                acct["credentials"]["0"]["secret"], "correct horse battery",
                "accept must replace the random initial password"
            );
            assert_eq!(acct["quotas"]["maxDiskQuota"], 2 * 1024 * 1024 * 1024i64);
        }

        // Single use: the same link is dead now.
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "another password here".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "invalid_token");

        // Audit holds neither token nor password.
        let details: Vec<String> = sqlx::query_scalar("SELECT detail FROM audit_events")
            .fetch_all(&s.pool)
            .await
            .unwrap();
        assert!(!details.is_empty());
        for d in &details {
            assert!(!d.contains(&token), "audit leaked token: {d}");
            assert!(!d.contains("correct horse"), "audit leaked password: {d}");
        }
    }

    #[tokio::test]
    async fn create_rejects_unknown_domain_taken_and_role_escalation() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;

        let err = create_person(
            State(s.clone()),
            Extension(owner()),
            Json(create_body("alice@nope.id", "member")),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::UNPROCESSABLE_ENTITY, "unknown_domain")
        );

        // Mirror-taken address.
        let err = create_person(
            State(s.clone()),
            Extension(owner()),
            Json(create_body("member@x.id", "member")),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::CONFLICT, "address_taken"));

        // Stalwart-taken address with no mirror.
        {
            let mut st = fake.state.lock().unwrap();
            st.names.insert("ghost".into(), "acct-ghost".into());
            st.accounts.insert("acct-ghost".into(), json!({}));
        }
        let err = create_person(
            State(s.clone()),
            Extension(owner()),
            Json(create_body("ghost@x.id", "member")),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::CONFLICT, "address_taken"));

        // Admin cannot create admin/owner; member cannot create at all.
        for role in ["admin", "owner"] {
            let err = create_person(
                State(s.clone()),
                Extension(admin()),
                Json(create_body("peer@x.id", role)),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "admin creating {role}");
        }
        let err = create_person(
            State(s.clone()),
            Extension(member()),
            Json(create_body("peer@x.id", "member")),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        // Admin creating a member works.
        let resp = create_person(
            State(s.clone()),
            Extension(admin()),
            Json(create_body("peer@x.id", "member")),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn admin_cannot_act_on_owner_or_peer_admin() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        for target in ["u-owner", "u-admin"] {
            let err = issue_password_reset(
                State(s.clone()),
                Extension(admin()),
                Path(target.into()),
                Json(step_up_body()),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "reset {target}");
            let err = disable_person(State(s.clone()), Extension(admin()), Path(target.into()))
                .await
                .unwrap_err();
            // Disabling yourself is the self guard; disabling the
            // owner is the role guard. Both refuse.
            let want = if target == "u-admin" {
                StatusCode::CONFLICT
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(err.0, want, "disable {target}");
            let err = set_quota(
                State(s.clone()),
                Extension(admin()),
                Path(target.into()),
                Json(SetQuotaBody { quota_bytes: 1024 }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "quota {target}");
        }
        // Member cannot act on anyone.
        let err = disable_person(
            State(s.clone()),
            Extension(member()),
            Path("u-member".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn reissue_supersedes_and_expired_token_rejected() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let created = create_alice(&s).await;
        let user_id = created["id"].as_str().unwrap().to_string();
        let old_token = created["invite_token"].as_str().unwrap().to_string();

        let resp = reissue_invite(State(s.clone()), Extension(owner()), Path(user_id.clone()))
            .await
            .unwrap();
        let reissued = body_json(resp).await;
        let new_token = reissued["invite_token"].as_str().unwrap().to_string();
        assert_ne!(old_token, new_token);

        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: old_token,
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "invalid_token", "superseded link must be dead");

        // Expire the live token: accept rejects it too.
        sqlx::query(
            "UPDATE account_invites SET expires_at = '2020-01-01T00:00:00Z' WHERE used_at IS NULL",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: new_token,
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "invalid_token", "expired link must be dead");
    }

    #[tokio::test]
    async fn reset_accept_revokes_sessions_and_quota_reads_back() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        sqlx::query(
            "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) \
             VALUES ('sess-member','u-member','h','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        // Fake account for the seeded member mailbox.
        {
            let mut st = fake.state.lock().unwrap();
            st.accounts.insert(
                "acct-u-member".into(),
                json!({"quotas": {"maxDiskQuota": 1073741824}}),
            );
        }

        let resp = issue_password_reset(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(step_up_body()),
        )
        .await
        .unwrap();
        let issued = body_json(resp).await;
        let token = issued["reset_token"].as_str().unwrap().to_string();

        let resp = accept_password_reset(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "brand new password".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let revoked: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM auth_sessions WHERE id = 'sess-member'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert!(revoked.is_some(), "reset must revoke old sessions");

        let resp = set_quota(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(SetQuotaBody {
                quota_bytes: 5 * 1024 * 1024 * 1024,
            }),
        )
        .await
        .unwrap();
        let quota = body_json(resp).await;
        assert_eq!(quota["quota_bytes"], 5 * 1024 * 1024 * 1024i64);
        let person = company_db::load_person(&s.pool, "u-member")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(person.quota_bytes, Some(5 * 1024 * 1024 * 1024));
    }

    #[tokio::test]
    async fn disable_revokes_sessions_enable_restores_last_owner_guard() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        sqlx::query(
            "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) \
             VALUES ('sess-member','u-member','h','2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        )
        .execute(&s.pool)
        .await
        .unwrap();

        // Owner cannot disable themselves; the only owner cannot be
        // disabled by anyone (admin is already forbidden above).
        let err = disable_person(State(s.clone()), Extension(owner()), Path("u-owner".into()))
            .await
            .unwrap_err();
        assert_eq!(err.1, "cannot_disable_self");

        let resp = disable_person(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["status"], "disabled");
        let revoked: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM auth_sessions WHERE id = 'sess-member'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert!(revoked.is_some(), "disable must revoke sessions");

        let resp = enable_person(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["status"], "active");
    }

    #[tokio::test]
    async fn stale_target_snapshot_cannot_ride_promotion_or_disable() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        // Snapshot taken while the target was a member; the target
        // is then promoted. An admin must not issue a reset link
        // off the stale snapshot.
        let stale = company_db::load_person(&s.pool, "u-member")
            .await
            .unwrap()
            .unwrap();
        sqlx::query("UPDATE app_users SET role = 'admin' WHERE id = 'u-member'")
            .execute(&s.pool)
            .await
            .unwrap();
        let err = issue_link(
            &s,
            &admin(),
            &stale,
            "password_reset",
            RESET_TTL_HOURS,
            audit::COMPANY_PASSWORD_RESET_ISSUE,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        // Same for the disable/enable gate.
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let err = actor_in_tx(&mut tx, &admin(), "u-member")
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        drop(tx);

        // Accept claim rechecks status: a reset token issued while
        // active cannot be claimed after a disable, and the token
        // stays unconsumed.
        sqlx::query("UPDATE app_users SET role = 'member' WHERE id = 'u-member'")
            .execute(&s.pool)
            .await
            .unwrap();
        let resp = issue_password_reset(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(step_up_body()),
        )
        .await
        .unwrap();
        let token = body_json(resp).await["reset_token"]
            .as_str()
            .unwrap()
            .to_string();
        let invite = company_db::load_invite_by_hash(&s.pool, &auth::hash_token(&token))
            .await
            .unwrap()
            .unwrap();
        sqlx::query("UPDATE app_users SET status = 'disabled' WHERE id = 'u-member'")
            .execute(&s.pool)
            .await
            .unwrap();
        assert!(
            !claim_accept_token(&s, &invite, "password_reset", &auth::now())
                .await
                .unwrap(),
            "disabled user must not claim a reset token"
        );
        let after = company_db::load_invite_by_hash(&s.pool, &auth::hash_token(&token))
            .await
            .unwrap()
            .unwrap();
        assert!(after.used_at.is_none(), "refused claim must not consume");
    }

    #[tokio::test]
    async fn recovery_code_spent_only_with_successful_reset_issuance() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let now = auth::now();
        sqlx::query(
            "INSERT INTO totp_recovery_codes (id,user_id,code_hash,used_at,created_at) \
             VALUES ('rc-1','u-admin','hash-recovery-1',NULL,?)",
        )
        .bind(&now)
        .execute(&s.pool)
        .await
        .unwrap();
        let person = company_db::load_person(&s.pool, "u-member")
            .await
            .unwrap()
            .unwrap();
        // Inactive target: issuance refuses and the code survives.
        sqlx::query("UPDATE app_users SET status = 'disabled' WHERE id = 'u-member'")
            .execute(&s.pool)
            .await
            .unwrap();
        let err = issue_link(
            &s,
            &admin(),
            &person,
            "password_reset",
            RESET_TTL_HOURS,
            audit::COMPANY_PASSWORD_RESET_ISSUE,
            Some("hash-recovery-1"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        let used_at: Option<String> =
            sqlx::query_scalar("SELECT used_at FROM totp_recovery_codes WHERE id = 'rc-1'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert!(used_at.is_none(), "refused issuance must not burn the code");
        // Active target: issuance succeeds and spends the code once.
        sqlx::query("UPDATE app_users SET status = 'active' WHERE id = 'u-member'")
            .execute(&s.pool)
            .await
            .unwrap();
        issue_link(
            &s,
            &admin(),
            &person,
            "password_reset",
            RESET_TTL_HOURS,
            audit::COMPANY_PASSWORD_RESET_ISSUE,
            Some("hash-recovery-1"),
        )
        .await
        .unwrap();
        let used_at: Option<String> =
            sqlx::query_scalar("SELECT used_at FROM totp_recovery_codes WHERE id = 'rc-1'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert!(used_at.is_some(), "successful issuance spends the code");
        // Concurrent reuse still fails the conditional consume.
        let err = issue_link(
            &s,
            &admin(),
            &person,
            "password_reset",
            RESET_TTL_HOURS,
            audit::COMPANY_PASSWORD_RESET_ISSUE,
            Some("hash-recovery-1"),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));
    }

    #[tokio::test]
    async fn quota_read_back_failure_mirrors_requested_and_audits() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        {
            let mut st = fake.state.lock().unwrap();
            st.accounts.insert(
                "acct-u-member".into(),
                json!({"quotas": {"maxDiskQuota": 1073741824}}),
            );
        }
        fake.get_fails.store(true, Ordering::SeqCst);
        let resp = set_quota(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(SetQuotaBody {
                quota_bytes: 3 * 1024 * 1024 * 1024,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            body_json(resp).await["quota_bytes"],
            3 * 1024 * 1024 * 1024i64
        );
        let person = company_db::load_person(&s.pool, "u-member")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(person.quota_bytes, Some(3 * 1024 * 1024 * 1024));
        let detail: String = sqlx::query_scalar(
            "SELECT detail FROM audit_events WHERE action = 'company.quota_change'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert!(detail.contains("\"read_back_failed\":true"), "{detail}");
    }

    #[tokio::test]
    async fn mirror_failure_compensates_and_orphan_is_audited() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        // Force the mirror insert to fail for one address.
        sqlx::query(
            "CREATE TRIGGER fail_mirror BEFORE INSERT ON app_users \
             WHEN NEW.email = 'boom@x.id' \
             BEGIN SELECT RAISE(ABORT, 'forced mirror failure'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();

        let err = create_person(
            State(s.clone()),
            Extension(owner()),
            Json(create_body("boom@x.id", "member")),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            !fake
                .state
                .lock()
                .unwrap()
                .accounts
                .contains_key("acct-boom"),
            "compensation must destroy the Stalwart account"
        );

        // Now compensation itself fails: the orphan is audited.
        fake.destroy_fails.store(true, Ordering::SeqCst);
        let err = create_person(
            State(s.clone()),
            Extension(owner()),
            Json(create_body("boom@x.id", "member")),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            fake.state
                .lock()
                .unwrap()
                .accounts
                .contains_key("acct-boom"),
            "failed compensation leaves the orphan account"
        );
        let orphans: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'company.account_orphan'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(orphans, 1);
    }

    #[tokio::test]
    async fn accept_failures_rate_limited_and_weak_password_rejected() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let created = create_alice(&s).await;
        let token = created["invite_token"].as_str().unwrap().to_string();

        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "short".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "weak_password");

        for _ in 0..MAX_ACCEPT_FAILURES_PER_MINUTE {
            let err = accept_invite(
                State(s.clone()),
                peer(),
                HeaderMap::new(),
                Json(AcceptBody {
                    token: "wrong".into(),
                    password: "correct horse battery".into(),
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(err.1, "invalid_token");
        }
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
        );
    }

    #[tokio::test]
    async fn accept_rejects_password_containing_email_or_display_name() {
        // The accept page only holds the token, so this check is
        // server-side. Alice's email is alice@x.id and her display
        // name is "New Person" (create_body).
        assert!(password_contains_name(
            "alice-terbang-99",
            "alice@x.id",
            "New Person"
        ));
        assert!(password_contains_name(
            "terbang-PERSON-99",
            "alice@x.id",
            "New Person"
        ));
        assert!(!password_contains_name(
            "kuda coklat terbang 7",
            "alice@x.id",
            "New Person"
        ));
        // Local part split on separators: one word part is enough.
        assert!(password_contains_name(
            "belakang-terbang-99",
            "nama.belakang@x.id",
            "New Person"
        ));
        assert!(password_contains_name(
            "terbang-NAMA-99",
            "nama_belakang@x.id",
            "New Person"
        ));
        assert!(!password_contains_name(
            "kuda coklat terbang 7",
            "nama.belakang@x.id",
            "New Person"
        ));

        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let created = create_alice(&s).await;
        let token = created["invite_token"].as_str().unwrap().to_string();

        for password in ["alice-terbang-99", "terbang-person-99"] {
            let resp = accept_invite(
                State(s.clone()),
                peer(),
                HeaderMap::new(),
                Json(AcceptBody {
                    token: token.clone(),
                    password: password.into(),
                }),
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = body_json(resp).await;
            assert_eq!(body["error"], "weak_password");
            assert!(
                body["message"].as_str().unwrap().contains("email name"),
                "{body}"
            );
        }

        // Token was never claimed: a strong password still works.
        let resp = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "kuda coklat terbang 7".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn stalwart_failure_on_accept_releases_token_for_retry() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let created = create_alice(&s).await;
        let token = created["invite_token"].as_str().unwrap().to_string();

        fake.update_fails.store(true, Ordering::SeqCst);
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        fake.update_fails.store(false, Ordering::SeqCst);
        let resp = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "correct horse battery".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "released token must retry");
    }

    #[tokio::test]
    async fn admin_link_dies_when_target_promoted_before_accept() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        {
            let mut st = fake.state.lock().unwrap();
            st.accounts.insert(
                "acct-u-member".into(),
                json!({"credentials": {"0": {"@type": "Password", "secret": "member-old-pass"}}}),
            );
        }
        let resp = issue_password_reset(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(step_up_body()),
        )
        .await
        .unwrap();
        let token = body_json(resp).await["reset_token"]
            .as_str()
            .unwrap()
            .to_string();
        // Promotion by direct write bypasses role-change token
        // invalidation; the accept claim itself must refuse.
        sqlx::query("UPDATE app_users SET role = 'admin' WHERE id = 'u-member'")
            .execute(&s.pool)
            .await
            .unwrap();
        let err = accept_password_reset(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "attacker chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::BAD_REQUEST, "invalid_token"));
        {
            let st = fake.state.lock().unwrap();
            assert_eq!(
                st.accounts["acct-u-member"]["credentials"]["0"]["secret"], "member-old-pass",
                "admin must not take over a peer admin through a stale link"
            );
        }
    }

    #[tokio::test]
    async fn accept_recovers_after_completion_failure_without_rewriting_password() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let created = create_alice(&s).await;
        let token = created["invite_token"].as_str().unwrap().to_string();
        let user_id = created["id"].as_str().unwrap().to_string();
        // Force the completion transaction to fail after the
        // Stalwart password write: audit insert aborts.
        sqlx::query(
            "CREATE TRIGGER fail_invite_audit BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'company.invite_accept' \
             BEGIN SELECT RAISE(ABORT, 'forced'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "first chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        let person = company_db::load_person(&s.pool, &user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(person.status, "pending", "finish rolled back");

        sqlx::query("DROP TRIGGER fail_invite_audit")
            .execute(&s.pool)
            .await
            .unwrap();
        // Retry with a different password: only the IRIS finish
        // runs, the first password stands.
        let resp = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "second chosen pass".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "recovery retry must finish");
        let person = company_db::load_person(&s.pool, &user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(person.status, "active");
        {
            let st = fake.state.lock().unwrap();
            assert_eq!(
                st.accounts["acct-alice"]["credentials"]["0"]["secret"], "first chosen pass",
                "recovery must not write another password"
            );
        }
        // Completed link is dead again.
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "third chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "invalid_token");
    }

    #[tokio::test]
    async fn link_dies_when_issuer_demoted_to_member_before_accept() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        {
            let mut st = fake.state.lock().unwrap();
            st.accounts.insert(
                "acct-u-member".into(),
                json!({"credentials": {"0": {"@type": "Password", "secret": "member-old-pass"}}}),
            );
        }
        let resp = issue_password_reset(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(step_up_body()),
        )
        .await
        .unwrap();
        let token = body_json(resp).await["reset_token"]
            .as_str()
            .unwrap()
            .to_string();
        // Issuer demoted to member: may_act_on(member, member)
        // passes, so the claim must require owner/admin itself.
        sqlx::query("UPDATE app_users SET role = 'member' WHERE id = 'u-admin'")
            .execute(&s.pool)
            .await
            .unwrap();
        let err = accept_password_reset(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "attacker chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::BAD_REQUEST, "invalid_token"));
        let st = fake.state.lock().unwrap();
        assert_eq!(
            st.accounts["acct-u-member"]["credentials"]["0"]["secret"], "member-old-pass",
            "demoted issuer link must not write a password"
        );
    }

    /// Drive alice's invite into recovery state: password written
    /// to Stalwart, IRIS finish forced to fail, trigger removed.
    async fn alice_in_recovery(s: &Arc<AppState>) -> (String, String) {
        let created = create_alice(s).await;
        let token = created["invite_token"].as_str().unwrap().to_string();
        let user_id = created["id"].as_str().unwrap().to_string();
        sqlx::query(
            "CREATE TRIGGER fail_invite_audit BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'company.invite_accept' \
             BEGIN SELECT RAISE(ABORT, 'forced'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token: token.clone(),
                password: "first chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
        sqlx::query("DROP TRIGGER fail_invite_audit")
            .execute(&s.pool)
            .await
            .unwrap();
        (token, user_id)
    }

    #[tokio::test]
    async fn recovery_rejected_after_window() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let (token, user_id) = alice_in_recovery(&s).await;
        let stale =
            (chrono::Utc::now() - chrono::Duration::hours(RECOVERY_WINDOW_HOURS + 1)).to_rfc3339();
        sqlx::query("UPDATE account_invites SET password_written_at = ? WHERE user_id = ?")
            .bind(&stale)
            .bind(&user_id)
            .execute(&s.pool)
            .await
            .unwrap();
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "second chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::BAD_REQUEST, "invalid_token"));
        let person = company_db::load_person(&s.pool, &user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(person.status, "pending", "stale recovery must not finish");
    }

    #[tokio::test]
    async fn recovery_rejected_when_issuer_demoted() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let (token, user_id) = alice_in_recovery(&s).await;
        // Alice's invite issuer is the owner; demote to member.
        sqlx::query("UPDATE app_users SET role = 'member' WHERE id = 'u-owner'")
            .execute(&s.pool)
            .await
            .unwrap();
        let err = accept_invite(
            State(s.clone()),
            peer(),
            HeaderMap::new(),
            Json(AcceptBody {
                token,
                password: "second chosen pass".into(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::BAD_REQUEST, "invalid_token"));
        let person = company_db::load_person(&s.pool, &user_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            person.status, "pending",
            "unauthorized recovery must not finish"
        );
        let st = fake.state.lock().unwrap();
        assert_eq!(
            st.accounts["acct-alice"]["credentials"]["0"]["secret"], "first chosen pass",
            "recovery rejection must not write another password"
        );
    }
}
