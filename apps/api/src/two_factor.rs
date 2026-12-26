//! Two-factor authentication (Slice A): TOTP enroll, confirm,
//! disable, owner reset, and the sign-in code gate.
//!
//! Why IRIS-layer, not Stalwart's own TOTP: Stalwart does support
//! it. The `Password` credential carries an `otpUrl` field, and
//! passkeys are a `Passkey` credential (Account reference,
//! stalw.art/docs/ref/object/account, checked 16 Dec 2026). But
//! enforcement is the blocker: with `otpUrl` set, a password alone
//! fails on HTTP Basic, IMAP, POP3, SMTP and ManageSieve, because
//! the code can only be entered on Stalwart's OAuth sign-in page
//! (stalw.art/docs/auth/authentication/2fa, checked 16 Dec 2026).
//! IRIS sign-in verifies the password over Basic and mints its
//! per-session app password the same way, so setting `otpUrl`
//! would lock every enrolled user out of IRIS itself. There is no
//! password grant to verify against either: the token endpoint
//! serves authorization code, refresh and device grants only.
//! Closing the gap means migrating IRIS sign-in to OAuth, a
//! separate slice. Until then this factor gates IRIS sign-in, and
//! direct mail-protocol sign-in with the account password bypasses
//! it. That gap is named in the README, not hidden.
//!
//! Passkeys are not offered yet for the same reason: a Stalwart
//! passkey signs in only on the OAuth page, and an IRIS-layer
//! WebAuthn flow needs a relying-party domain and a real
//! authenticator to verify against, neither of which a local test
//! can prove. The Security UI says so plainly.
//!
//! Secrets: the TOTP secret is stored sealed with a key derived
//! from the server secret (`auth::seal_totp`), shown once at
//! enroll. Recovery codes are shown once at confirm and stored
//! only as hashes. Neither ever enters the audit trail or a log.
//! Codes are single-use: a TOTP step is claimed atomically
//! (`claim_step`) and a recovery code is consumed atomically, so
//! replay inside the validity window fails. Failed checks share
//! one rate bucket per user (`MAX_FAILED_TOTP_CODES` per
//! 15 minutes); sign-in failures also count in the login buckets.

use crate::admin::require_owner;
use crate::{audit, ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_auth as auth;
use iris_auth::totp;
use iris_config::limits::{MAX_FAILED_TOTP_CODES, TOTP_ENROLL_TTL_MINUTES};
use iris_database::admin as admin_db;
use iris_database::company as company_db;
use iris_database::two_factor as totp_db;
use iris_mail::MailError;
use serde::Deserialize;
use serde_json::json;

/// Issuer shown in authenticator apps and the `otpauth://` label.
const ISSUER: &str = "IRIS";
/// Longest presented code accepted for checking. A recovery code
/// with dashes is 14 characters; anything longer is refused
/// before hashing.
const MAX_CODE_CHARS: usize = 32;

/// Which second factor a sign-in used, for the audit detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginFactor {
    None,
    Totp,
    RecoveryCode,
}

/// What the sign-in gate proved, bound to the enrollment it
/// proved it against. `enrollment` is the active row's identity
/// (sealed secret and confirm time) at check time, or `None`
/// when no factor was active. The session transaction rechecks
/// it (`recheck_login_factor_tx`): the password check, the code
/// check and the app-password mint all happen before that
/// transaction, so without the recheck a sign-in that started
/// before an enroll confirm would write its 30-day session
/// after the confirm revoked every other session, with no code
/// ever presented. Any enrollment change in between (confirm,
/// disable, owner reset, re-enroll) changes the identity and
/// cancels the in-flight sign-in; the client retries and the
/// gate runs against the current state.
#[derive(Debug, Clone)]
pub(crate) struct LoginProof {
    factor: LoginFactor,
    enrollment: Option<(String, Option<String>)>,
}

impl LoginProof {
    /// No factor was active. For callers that persist a login
    /// without running the gate first (tests); the recheck still
    /// refuses if a factor became active in the meantime.
    pub(crate) fn none() -> Self {
        Self {
            factor: LoginFactor::None,
            enrollment: None,
        }
    }

    pub(crate) fn factor(&self) -> LoginFactor {
        self.factor
    }
}

fn enrollment_id(row: &totp_db::TotpRow) -> (String, Option<String>) {
    (row.secret_sealed.clone(), row.confirmed_at.clone())
}

/// Recheck the sign-in proof inside the session-creation
/// transaction (`BEGIN IMMEDIATE`, so no confirm or reset can
/// commit between this read and the session insert). The proof
/// must name exactly the enrollment that is active now: a
/// factor that appeared, disappeared or was replaced while the
/// sign-in was in flight answers `totp_required` and no session
/// is written. The caller destroys the minted app password.
pub(crate) async fn recheck_login_factor_tx(
    tx: &mut iris_database::session::SqliteTx<'_>,
    user_id: &str,
    proof: &LoginProof,
) -> Result<(), ApiError> {
    let current = totp_db::load_active_totp_tx(tx, user_id)
        .await?
        .map(|row| enrollment_id(&row));
    if current == proof.enrollment {
        Ok(())
    } else {
        Err(ApiError(StatusCode::UNAUTHORIZED, "totp_required"))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            if pair.len() == 2 {
                u8::from_str_radix(pair, 16).ok()
            } else {
                None
            }
        })
        .collect()
}

/// Open the stored secret. A value that does not open (wrong
/// server secret, tampered row) fails closed as an invalid code,
/// never as a skipped check.
fn open_secret(s: &AppState, row: &totp_db::TotpRow) -> Result<Vec<u8>, ApiError> {
    auth::open_totp(&s.config.session_secret, &row.secret_sealed)
        .and_then(|hex| hex_decode(&hex))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "totp_invalid"))
}

fn totp_subject(user_id: &str) -> String {
    auth::hash_token(&format!("totp:{user_id}"))
}

/// Refuse when the user's failed-code bucket is full. Checked
/// before every code or password verification in this module.
async fn check_code_rate(s: &AppState, user_id: &str) -> Result<(), ApiError> {
    let since = (chrono::Utc::now() - chrono::Duration::minutes(15)).to_rfc3339();
    let failures: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rate_limit_events \
         WHERE subject_hash = ? AND action = 'totp' AND outcome = 'blocked' AND occurred_at > ?",
    )
    .bind(totp_subject(user_id))
    .bind(&since)
    .fetch_one(&s.pool)
    .await?;
    if failures >= MAX_FAILED_TOTP_CODES {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"));
    }
    Ok(())
}

async fn record_code_failure(s: &AppState, user_id: &str) {
    let _ = sqlx::query(
        "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
         VALUES (?, ?, 'totp', ?, 'blocked')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(totp_subject(user_id))
    .bind(auth::now())
    .execute(&s.pool)
    .await;
}

/// Verify the account password against the mail server, the same
/// check sign-in makes. A wrong password counts in the code
/// bucket, so a stolen session cannot guess passwords here
/// without bound. Mail-server trouble is not a wrong password.
///
/// Secondary credentials must not pass here: Stalwart accepts an
/// app password on the same Basic login, with the account's
/// permissions when it inherits, so a session holder with any
/// app password could otherwise satisfy the owner-reset step-up
/// (and enroll) without the account password. The login result
/// does not say which secret type matched, but Stalwart
/// generates secondary secrets in a fixed form, `app_...` for
/// app passwords and `API_...` for API keys
/// (stalw.art/docs/auth/authentication/app-password and
/// .../api-key, checked 17 Dec 2026), so those forms are refused
/// before the login is attempted. An account password a user
/// chose in that exact form is refused here too; a code from
/// their own factor still works, and changing the password
/// clears it.
async fn verify_password(s: &AppState, u: &CurrentUser, password: &str) -> Result<(), ApiError> {
    if password.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    if password.starts_with("app_") || password.starts_with("API_") {
        record_code_failure(s, &u.user_id).await;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    match s.jmap.login(&u.email, password).await {
        Ok(_) => Ok(()),
        Err(MailError::Auth) => {
            record_code_failure(s, &u.user_id).await;
            Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_credentials"))
        }
        Err(e) => Err(e.into()),
    }
}

/// Verify one presented code against an active enrollment,
/// claiming its step or consuming the recovery code atomically.
/// The caller checks the rate bucket first; a failure here is
/// recorded in it.
async fn verify_presented_code(
    s: &AppState,
    row: &totp_db::TotpRow,
    presented: &str,
) -> Result<LoginFactor, ApiError> {
    match verify_presented_code_deferring_recovery(s, row, presented).await? {
        PresentedCode::Totp => Ok(LoginFactor::Totp),
        PresentedCode::RecoveryCode(hash) => {
            if totp_db::consume_recovery_code(&s.pool, &row.user_id, &hash, &auth::now()).await? {
                Ok(LoginFactor::RecoveryCode)
            } else {
                // Spent between the check and the consume.
                record_code_failure(s, &row.user_id).await;
                Err(ApiError(StatusCode::UNAUTHORIZED, "totp_invalid"))
            }
        }
    }
}

/// A verified presented code. A recovery code is only checked,
/// not spent: the caller decides when the spend commits. Owner
/// reset spends it inside the reset transaction, so a reset
/// that fails does not burn the owner's code. A TOTP step is
/// claimed at once; that spend is the replay guard itself.
enum PresentedCode {
    Totp,
    RecoveryCode(String),
}

async fn verify_presented_code_deferring_recovery(
    s: &AppState,
    row: &totp_db::TotpRow,
    presented: &str,
) -> Result<PresentedCode, ApiError> {
    let invalid = || ApiError(StatusCode::UNAUTHORIZED, "totp_invalid");
    if presented.len() > MAX_CODE_CHARS {
        record_code_failure(s, &row.user_id).await;
        return Err(invalid());
    }
    if totp::looks_like_recovery_code(presented) {
        let hash = auth::hash_token(&totp::normalize_recovery_code(presented));
        if totp_db::recovery_code_exists(&s.pool, &row.user_id, &hash).await? {
            return Ok(PresentedCode::RecoveryCode(hash));
        }
        record_code_failure(s, &row.user_id).await;
        return Err(invalid());
    }
    let secret = open_secret(s, row)?;
    let now = chrono::Utc::now().timestamp();
    match totp::verify(&secret, presented, now, row.last_used_step) {
        Some(step)
            if totp_db::claim_step(&s.pool, &row.user_id, &row.secret_sealed, step).await? =>
        {
            Ok(PresentedCode::Totp)
        }
        _ => {
            record_code_failure(s, &row.user_id).await;
            Err(invalid())
        }
    }
}

/// The sign-in gate, called after the password has verified and
/// before any app password is minted, so a refused code never
/// leaves a live mail credential behind. No active enrollment
/// means no gate. An active enrollment with no code presented
/// answers `totp_required` without recording a failure: the
/// password was right and the UI is about to prompt. A wrong code
/// records in the code bucket and in the login buckets, and is
/// audited as a login failure.
pub(crate) async fn check_login_factor(
    s: &AppState,
    email: &str,
    ip: &str,
    presented: Option<&str>,
) -> Result<LoginProof, ApiError> {
    let Some(row) = totp_db::load_active_totp_by_email(&s.pool, email).await? else {
        return Ok(LoginProof::none());
    };
    let Some(code) = presented.map(str::trim).filter(|c| !c.is_empty()) else {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "totp_required"));
    };
    check_code_rate(s, &row.user_id).await?;
    match verify_presented_code(s, &row, code).await {
        Ok(factor) => Ok(LoginProof {
            factor,
            enrollment: Some(enrollment_id(&row)),
        }),
        Err(e) => {
            for subject in [
                auth::hash_token(&format!("login:{email}")),
                auth::hash_token(&format!("login-ip:{ip}")),
            ] {
                let _ = sqlx::query(
                    "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
                     VALUES (?, ?, 'login', ?, 'blocked')",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(subject)
                .bind(auth::now())
                .execute(&s.pool)
                .await;
            }
            audit::record(
                &s.pool,
                Some(&row.user_id),
                email,
                audit::LOGIN_FAILURE,
                Some("user"),
                Some(&row.user_id),
                json!({"reason": "totp_invalid"}),
                Some(ip),
            )
            .await;
            Err(e)
        }
    }
}

/// `GET /api/v1/account/security`: the Security section state.
/// `passkey_enabled` is always false in this slice; the field
/// exists so the UI renders the honest not-yet state from data,
/// not from a hard-coded absence.
pub(crate) async fn security_status(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
) -> ApiResult {
    let row = totp_db::load_totp(&s.pool, &u.user_id).await?;
    let enabled = row.as_ref().is_some_and(|r| r.status == "active");
    let pending = row.as_ref().is_some_and(|r| r.status == "pending");
    let remaining = if enabled {
        totp_db::recovery_codes_remaining(&s.pool, &u.user_id).await?
    } else {
        0
    };
    Ok(Json(json!({
        "totp_enabled": enabled,
        "totp_pending": pending,
        "recovery_codes_remaining": remaining,
        "passkey_enabled": false,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollBody {
    password: String,
}

/// `POST /api/v1/account/security/totp/enroll`: start enrollment.
/// Needs the account password, so a stolen session alone cannot
/// attach an authenticator. The secret is returned once, as
/// base32 and as an `otpauth://` URL for a QR code or paste, and
/// stored only sealed and pending. Enrolling again rotates the
/// pending secret; the one shown before dies at once.
pub(crate) async fn enroll(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(body): Json<EnrollBody>,
) -> ApiResult {
    if let Some(row) = totp_db::load_totp(&s.pool, &u.user_id).await? {
        if row.status == "active" {
            return Err(ApiError(StatusCode::CONFLICT, "totp_already_enabled"));
        }
    }
    check_code_rate(&s, &u.user_id).await?;
    verify_password(&s, &u, &body.password).await?;
    let secret = totp::generate_secret();
    let sealed = auth::seal_totp(&s.config.session_secret, &hex_encode(&secret));
    let expires_at =
        (chrono::Utc::now() + chrono::Duration::minutes(TOTP_ENROLL_TTL_MINUTES)).to_rfc3339();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    if !totp_db::upsert_pending_tx(&mut tx, &u.user_id, &sealed, &expires_at, &auth::now()).await? {
        return Err(ApiError(StatusCode::CONFLICT, "totp_already_enabled"));
    }
    tx.commit().await?;
    Ok(Json(json!({
        "secret": totp::base32_encode(&secret),
        "otpauth_url": totp::otpauth_url(ISSUER, &u.email, &secret),
        "expires_at": expires_at,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmBody {
    code: String,
}

/// `POST /api/v1/account/security/totp/confirm`: prove the
/// authenticator works and turn the factor on. The confirm code's
/// step is claimed, so it cannot be replayed at sign-in. Recovery
/// codes are generated here and returned once; only hashes are
/// stored. Other sessions are revoked in the same transaction:
/// they were created without the factor and must not ride past
/// it. The acting session stays.
pub(crate) async fn confirm(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(body): Json<ConfirmBody>,
) -> ApiResult {
    let Some(row) = totp_db::load_totp(&s.pool, &u.user_id).await? else {
        return Err(ApiError(StatusCode::CONFLICT, "totp_not_pending"));
    };
    if row.status == "active" {
        return Err(ApiError(StatusCode::CONFLICT, "totp_already_enabled"));
    }
    if row
        .pending_expires_at
        .as_deref()
        .is_some_and(|expires| expires <= auth::now().as_str())
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "totp_enroll_expired"));
    }
    check_code_rate(&s, &u.user_id).await?;
    let secret = open_secret(&s, &row)?;
    let now = chrono::Utc::now().timestamp();
    let Some(step) = totp::verify(&secret, body.code.trim(), now, row.last_used_step) else {
        record_code_failure(&s, &u.user_id).await;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "totp_invalid"));
    };
    let recovery_codes = totp::generate_recovery_codes();
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|code| auth::hash_token(&totp::normalize_recovery_code(code)))
        .collect();
    let now_text = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    if !totp_db::activate_tx(&mut tx, &u.user_id, &row.secret_sealed, step, &now_text).await? {
        return Err(ApiError(StatusCode::CONFLICT, "totp_not_pending"));
    }
    totp_db::replace_recovery_codes_tx(&mut tx, &u.user_id, &hashes, &now_text).await?;
    totp_db::revoke_other_sessions_tx(&mut tx, &u.user_id, &u.session_id, &now_text).await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::SECURITY_TOTP_ENABLE,
        Some("user"),
        Some(&u.user_id),
        json!({}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "totp_enabled": true,
        "recovery_codes": recovery_codes,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DisableBody {
    password: String,
    code: String,
}

/// `POST /api/v1/account/security/totp/disable`: turn the factor
/// off. Needs the password and a current code (TOTP or one
/// recovery code), so neither a stolen session nor a stolen
/// password alone can remove it. Other sessions are revoked; the
/// acting session stays. Audited in the same transaction.
pub(crate) async fn disable(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(body): Json<DisableBody>,
) -> ApiResult {
    let Some(row) = totp_db::load_totp(&s.pool, &u.user_id).await? else {
        return Err(ApiError(StatusCode::CONFLICT, "totp_not_enabled"));
    };
    if row.status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "totp_not_enabled"));
    }
    check_code_rate(&s, &u.user_id).await?;
    verify_password(&s, &u, &body.password).await?;
    verify_presented_code(&s, &row, body.code.trim()).await?;
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    if !totp_db::delete_totp_tx(&mut tx, &u.user_id).await? {
        return Err(ApiError(StatusCode::CONFLICT, "totp_not_enabled"));
    }
    totp_db::revoke_other_sessions_tx(&mut tx, &u.user_id, &u.session_id, &now).await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::SECURITY_TOTP_DISABLE,
        Some("user"),
        Some(&u.user_id),
        json!({}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "totp_enabled": false })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerResetBody {
    /// The owner's own account password, or `code` below. One of
    /// the two is required: step-up auth, so a stolen owner
    /// session alone cannot strip another person's factor.
    #[serde(default)]
    pub(crate) password: Option<String>,
    /// A current code from the owner's own authenticator (or one
    /// of the owner's recovery codes), when the owner has TOTP
    /// active. Accepted instead of the password.
    #[serde(default)]
    pub(crate) code: Option<String>,
}

/// Step-up check for owner reset: the owner's password, or a
/// code from the owner's own active enrollment. Failures count
/// in the owner's code bucket, like every check in this module.
/// Returns the recovery-code hash to spend inside the reset
/// transaction when the step-up was a recovery code, so a reset
/// that then fails (missing or already-reset target) does not
/// burn the owner's code.
pub(crate) async fn verify_step_up(
    s: &AppState,
    u: &CurrentUser,
    body: &OwnerResetBody,
) -> Result<Option<String>, ApiError> {
    let password = body.password.as_deref().filter(|p| !p.is_empty());
    let code = body
        .code
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if password.is_none() && code.is_none() {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "step_up_required"));
    }
    check_code_rate(s, &u.user_id).await?;
    if let Some(code) = code {
        let row = totp_db::load_totp(&s.pool, &u.user_id).await?;
        return match row {
            Some(row) if row.status == "active" => {
                match verify_presented_code_deferring_recovery(s, &row, code).await? {
                    PresentedCode::Totp => Ok(None),
                    PresentedCode::RecoveryCode(hash) => Ok(Some(hash)),
                }
            }
            _ => {
                record_code_failure(s, &u.user_id).await;
                Err(ApiError(StatusCode::UNAUTHORIZED, "totp_invalid"))
            }
        };
    }
    verify_password(s, u, password.unwrap_or_default()).await?;
    Ok(None)
}

/// `POST /api/v1/company/people/:user_id/totp-reset`: the owner
/// resets another person's factor, for a lost authenticator and
/// lost recovery codes. Owner only, never on oneself (the owner
/// uses disable with password and code, or another owner resets
/// them), and step-up auth (the owner's password, or a code from
/// the owner's own factor when active) so a stolen owner session
/// alone cannot do it. Every session of the target is revoked
/// and the reset is audited in the same transaction. The target
/// signs in with the password alone afterwards and enrolls again.
pub(crate) async fn owner_reset(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(user_id): Path<String>,
    Json(body): Json<OwnerResetBody>,
) -> ApiResult {
    require_owner(&u)?;
    if u.user_id == user_id {
        return Err(ApiError(StatusCode::CONFLICT, "cannot_reset_own_totp"));
    }
    let recovery_to_spend = verify_step_up(&s, &u, &body).await?;
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    // Fresh actor check inside the write transaction: a demoted
    // owner's session snapshot must not reset anyone.
    match admin_db::load_user_status_tx(&mut tx, &u.user_id).await? {
        Some((_, status, role)) if status == "active" && role == "owner" => {}
        _ => return Err(ApiError(StatusCode::FORBIDDEN, "forbidden")),
    }
    let Some((target_email, _, _)) = admin_db::load_user_status_tx(&mut tx, &user_id).await? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    if !totp_db::delete_totp_tx(&mut tx, &user_id).await? {
        return Err(ApiError(StatusCode::CONFLICT, "totp_not_enabled"));
    }
    // Spend the step-up recovery code in this transaction: it
    // commits only with the reset, and a code spent by a racing
    // request rolls the reset back instead of riding on it.
    if let Some(hash) = &recovery_to_spend {
        if !totp_db::consume_recovery_code_tx(&mut tx, &u.user_id, hash, &now).await? {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "totp_invalid"));
        }
    }
    company_db::revoke_sessions_tx(&mut tx, &user_id, &now).await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::SECURITY_TOTP_RESET,
        Some("user"),
        Some(&user_id),
        json!({"email": target_email}),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "id": user_id,
        "email": target_email,
        "totp_enabled": false,
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Creds;
    use axum::body::to_bytes;
    use axum::extract::ConnectInfo;
    use axum::http::HeaderMap;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde_json::Value;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration},
    };

    fn member_pass() -> String {
        ["member-", "pass"].concat()
    }
    fn wrong_pass() -> String {
        ["wrong-", "pass"].concat()
    }

    struct FakeMail {
        base_url: String,
        app_password_creates: Arc<AtomicUsize>,
        _task: tokio::task::JoinHandle<()>,
    }

    /// Minimal fake Stalwart for this module: session lookup
    /// (401 for the wrong password) and app-password create, the
    /// two calls sign-in and password verification make.
    async fn fake_mail() -> FakeMail {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let creates = Arc::new(AtomicUsize::new(0));
        let task_creates = creates.clone();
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
                let head = String::from_utf8_lossy(&bytes[..end]).to_string();
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let auth_pass = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if !name.eq_ignore_ascii_case("authorization") {
                            return None;
                        }
                        let token = value.trim().strip_prefix("Basic ")?;
                        let decoded = STANDARD.decode(token).unwrap_or_default();
                        let text = String::from_utf8_lossy(&decoded).to_string();
                        text.split_once(':').map(|(_, p)| p.to_string())
                    })
                    .unwrap_or_default();
                let (status, payload): (&str, Vec<u8>) = if method == "GET"
                    && path == "/jmap/session"
                {
                    if auth_pass == wrong_pass() {
                        ("401 Unauthorized", br#"{"error":"bad"}"#.to_vec())
                    } else {
                        (
                            "200 OK",
                            br#"{"primaryAccounts":{"urn:ietf:params:jmap:mail":"acct-1"}}"#
                                .to_vec(),
                        )
                    }
                } else if method == "POST" && path == "/jmap/" {
                    task_creates.fetch_add(1, Ordering::SeqCst);
                    (
                            "200 OK",
                            serde_json::to_string(&json!({
                                "methodResponses": [["x:AppPassword/set",
                                    {"created": {"n": {"id": "cred-1", "secret": "app-secret"}}, "notCreated": {}}, "c"]]
                            }))
                            .unwrap()
                            .into_bytes(),
                        )
                } else {
                    ("404 Not Found", br#"{"error":"no"}"#.to_vec())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    payload.len()
                );
                let mut out = response.into_bytes();
                out.extend_from_slice(&payload);
                let _ = stream.write_all(&out).await;
                let _ = stream.shutdown().await;
            }
        });
        FakeMail {
            base_url: format!("http://{address}"),
            app_password_creates: creates,
            _task: task,
        }
    }

    async fn test_state(fake: &FakeMail) -> Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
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
            .execute(&pool)
            .await
            .unwrap();
        }
        for (id, user) in [("sess-member", "u-member"), ("sess-other", "u-member")] {
            sqlx::query(
                "INSERT INTO auth_sessions (id,user_id,token_hash,expires_at,created_at) \
                 VALUES (?,?,?,'2030-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            )
            .bind(id)
            .bind(user)
            .bind(format!("hash-{id}"))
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
                session_secret: ["test-session-", "secret-0123456789"].concat(),
                turnstile_secret_key: String::new(),
                turnstile_hostnames: Vec::new(),
                turnstile_siteverify_url: String::new(),
                stalwart_api_url: fake.base_url.clone(),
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
            session_id: "sess-member".into(),
            session_token: "tok".into(),
            mailbox_creds: vec![],
            ip: "127.0.0.1".into(),
        }
    }
    fn member() -> CurrentUser {
        actor("u-member", "member@x.id", "member")
    }
    fn owner() -> CurrentUser {
        actor("u-owner", "owner@x.id", "owner")
    }
    fn admin() -> CurrentUser {
        actor("u-admin", "admin@x.id", "admin")
    }

    fn reset_body(password: Option<&str>, code: Option<&str>) -> OwnerResetBody {
        OwnerResetBody {
            password: password.map(str::to_string),
            code: code.map(str::to_string),
        }
    }

    async fn body_json(resp: axum::response::Response) -> Value {
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn base32_decode(text: &str) -> Vec<u8> {
        let mut bits = 0u32;
        let mut count = 0u32;
        let mut out = Vec::new();
        for c in text.chars() {
            let value = match c {
                'A'..='Z' => c as u32 - 'A' as u32,
                '2'..='7' => c as u32 - '2' as u32 + 26,
                _ => panic!("bad base32 {c}"),
            };
            bits = (bits << 5) | value;
            count += 5;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    fn wrong_code(secret: &[u8]) -> String {
        let step = totp::step_at(chrono::Utc::now().timestamp());
        let window: Vec<String> = [step - 1, step, step + 1]
            .iter()
            .map(|s| totp::code_at(secret, *s))
            .collect();
        (0..1_000_000)
            .map(|n| format!("{n:06}"))
            .find(|c| !window.contains(c))
            .unwrap()
    }

    /// Enroll and confirm for the member; returns the secret
    /// bytes, the confirm code used, and the recovery codes.
    async fn enable(s: &Arc<AppState>) -> (Vec<u8>, String, Vec<String>) {
        let resp = enroll(
            State(s.clone()),
            Extension(member()),
            Json(EnrollBody {
                password: member_pass(),
            }),
        )
        .await
        .unwrap();
        let body = body_json(resp).await;
        let secret = base32_decode(body["secret"].as_str().unwrap());
        let code = totp::code_at(&secret, totp::step_at(chrono::Utc::now().timestamp()));
        let resp = confirm(
            State(s.clone()),
            Extension(member()),
            Json(ConfirmBody { code: code.clone() }),
        )
        .await
        .unwrap();
        let body = body_json(resp).await;
        let recovery: Vec<String> = body["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        (secret, code, recovery)
    }

    async fn login_attempt(
        s: &Arc<AppState>,
        code: Option<&str>,
    ) -> Result<axum::response::Response, ApiError> {
        crate::login(
            State(s.clone()),
            ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))),
            HeaderMap::new(),
            Json(crate::LoginBody {
                email: "member@x.id".into(),
                password: member_pass(),
                turnstile_token: None,
                totp_code: code.map(str::to_string),
            }),
        )
        .await
    }

    async fn clear_rate_buckets(s: &Arc<AppState>) {
        // Simulates the 15-minute window passing between phases.
        sqlx::query("DELETE FROM rate_limit_events")
            .execute(&s.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn enroll_confirm_login_replay_recovery_and_disable() {
        let fake = fake_mail().await;
        let s = test_state(&fake).await;

        // Enroll needs the password; a stolen session is not enough.
        let err = enroll(
            State(s.clone()),
            Extension(member()),
            Json(EnrollBody {
                password: wrong_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::UNAUTHORIZED, "invalid_credentials")
        );

        let resp = enroll(
            State(s.clone()),
            Extension(member()),
            Json(EnrollBody {
                password: member_pass(),
            }),
        )
        .await
        .unwrap();
        let body = body_json(resp).await;
        let secret_b32 = body["secret"].as_str().unwrap().to_string();
        assert_eq!(secret_b32.len(), 32);
        assert!(body["otpauth_url"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/IRIS:member@x.id?secret="));
        // Stored sealed, never as the shown secret or its hex.
        let sealed: String =
            sqlx::query_scalar("SELECT secret_sealed FROM user_totp WHERE user_id = 'u-member'")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert!(!sealed.contains(&secret_b32));
        let secret = base32_decode(&secret_b32);
        assert!(!sealed.contains(&hex_encode(&secret)));
        // Pending does not gate sign-in and status says so.
        let status = body_json(
            security_status(State(s.clone()), Extension(member()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status["totp_enabled"], false);
        assert_eq!(status["totp_pending"], true);
        assert_eq!(status["passkey_enabled"], false);

        // Wrong confirm code is refused and counted.
        let err = confirm(
            State(s.clone()),
            Extension(member()),
            Json(ConfirmBody {
                code: wrong_code(&secret),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));

        let confirm_code = totp::code_at(&secret, totp::step_at(chrono::Utc::now().timestamp()));
        let resp = confirm(
            State(s.clone()),
            Extension(member()),
            Json(ConfirmBody {
                code: confirm_code.clone(),
            }),
        )
        .await
        .unwrap();
        let body = body_json(resp).await;
        let recovery: Vec<String> = body["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        assert_eq!(recovery.len(), 10);
        // Only hashes stored.
        let stored: Vec<String> = sqlx::query_scalar("SELECT code_hash FROM totp_recovery_codes")
            .fetch_all(&s.pool)
            .await
            .unwrap();
        assert_eq!(stored.len(), 10);
        for code in &recovery {
            assert!(!stored.contains(code));
            assert!(stored.contains(&auth::hash_token(&totp::normalize_recovery_code(code))));
        }
        // Other sessions revoked, acting session kept, audit clean.
        let revoked: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT id, revoked_at FROM auth_sessions ORDER BY id")
                .fetch_all(&s.pool)
                .await
                .unwrap();
        assert!(revoked
            .iter()
            .find(|(id, _)| id == "sess-other")
            .unwrap()
            .1
            .is_some());
        assert!(revoked
            .iter()
            .find(|(id, _)| id == "sess-member")
            .unwrap()
            .1
            .is_none());
        let audit_text: String =
            sqlx::query_scalar("SELECT group_concat(action || '|' || detail) FROM audit_events")
                .fetch_one(&s.pool)
                .await
                .unwrap();
        assert!(audit_text.contains("security.totp_enable"));
        assert!(!audit_text.contains(&secret_b32));
        assert!(!audit_text.contains(&recovery[0]));

        // Enrolling again while active is a conflict.
        let err = enroll(
            State(s.clone()),
            Extension(member()),
            Json(EnrollBody {
                password: member_pass(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::CONFLICT, "totp_already_enabled")
        );

        clear_rate_buckets(&s).await;
        // Sign-in without a code prompts, and mints no app password.
        let creates_before = fake.app_password_creates.load(Ordering::SeqCst);
        let err = login_attempt(&s, None).await.unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_required"));
        assert_eq!(
            fake.app_password_creates.load(Ordering::SeqCst),
            creates_before,
            "no app password may be minted before the code check"
        );
        // The confirm code cannot be replayed at sign-in.
        let err = login_attempt(&s, Some(&confirm_code)).await.unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));
        // Wrong code refused.
        let err = login_attempt(&s, Some(&wrong_code(&secret)))
            .await
            .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));
        // Next-step code signs in, then cannot be replayed.
        let step = totp::step_at(chrono::Utc::now().timestamp());
        let next_code = totp::code_at(&secret, step + 1);
        let resp = login_attempt(&s, Some(&next_code)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let err = login_attempt(&s, Some(&next_code)).await.unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));

        clear_rate_buckets(&s).await;
        // A recovery code signs in once, typed loosely.
        let loose = recovery[0].to_lowercase().replace('-', " ");
        let resp = login_attempt(&s, Some(&loose)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let err = login_attempt(&s, Some(&recovery[0])).await.unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));
        let status = body_json(
            security_status(State(s.clone()), Extension(member()))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status["totp_enabled"], true);
        assert_eq!(status["recovery_codes_remaining"], 9);

        clear_rate_buckets(&s).await;
        // Disable needs password and code, both.
        let err = disable(
            State(s.clone()),
            Extension(member()),
            Json(DisableBody {
                password: wrong_pass(),
                code: recovery[1].clone(),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::UNAUTHORIZED, "invalid_credentials")
        );
        let err = disable(
            State(s.clone()),
            Extension(member()),
            Json(DisableBody {
                password: member_pass(),
                code: wrong_code(&secret),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_invalid"));
        let resp = disable(
            State(s.clone()),
            Extension(member()),
            Json(DisableBody {
                password: member_pass(),
                code: recovery[1].clone(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["totp_enabled"], false);
        // Password alone signs in again.
        let resp = login_attempt(&s, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn code_rate_limit_blocks_even_the_right_code() {
        let fake = fake_mail().await;
        let s = test_state(&fake).await;
        let (secret, _, _) = enable(&s).await;
        for _ in 0..MAX_FAILED_TOTP_CODES {
            let err = login_attempt(&s, Some(&wrong_code(&secret)))
                .await
                .unwrap_err();
            assert_eq!(err.1, "totp_invalid");
        }
        // Isolate the code bucket from the login buckets.
        sqlx::query("DELETE FROM rate_limit_events WHERE action = 'login'")
            .execute(&s.pool)
            .await
            .unwrap();
        let step = totp::step_at(chrono::Utc::now().timestamp());
        let err = login_attempt(&s, Some(&totp::code_at(&secret, step + 1)))
            .await
            .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
        );
    }

    #[tokio::test]
    async fn owner_reset_rules_and_audit() {
        let fake = fake_mail().await;
        let s = test_state(&fake).await;
        let _ = enable(&s).await;
        // Admin cannot reset; owner cannot reset themselves.
        let err = owner_reset(
            State(s.clone()),
            Extension(admin()),
            Path("u-member".into()),
            Json(reset_body(Some(&member_pass()), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-owner".into()),
            Json(reset_body(Some(&member_pass()), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::CONFLICT, "cannot_reset_own_totp")
        );
        // Step-up: a stolen owner session alone cannot reset.
        // No password and no code, then a wrong password, both
        // refused and the member factor stays on.
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(None, None)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::UNAUTHORIZED, "step_up_required")
        );
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(Some(&wrong_pass()), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::UNAUTHORIZED, "invalid_credentials")
        );
        let member_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_totp WHERE user_id = 'u-member' AND status = 'active'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(member_rows, 1);
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-ghost".into()),
            Json(reset_body(Some(&member_pass()), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        // The owner enrolls their own factor; a code from it is
        // accepted as step-up instead of the password.
        let resp = enroll(
            State(s.clone()),
            Extension(owner()),
            Json(EnrollBody {
                password: member_pass(),
            }),
        )
        .await
        .unwrap();
        let owner_secret = base32_decode(body_json(resp).await["secret"].as_str().unwrap());
        let owner_code =
            totp::code_at(&owner_secret, totp::step_at(chrono::Utc::now().timestamp()));
        let resp = confirm(
            State(s.clone()),
            Extension(owner()),
            Json(ConfirmBody { code: owner_code }),
        )
        .await
        .unwrap();
        let owner_recovery = body_json(resp).await["recovery_codes"][0]
            .as_str()
            .unwrap()
            .to_string();
        // Owner resets the member: factor gone, sessions revoked,
        // audit row names actor and target.
        let resp = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(None, Some(&owner_recovery))),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["totp_enabled"], false);
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_sessions WHERE user_id = 'u-member' AND revoked_at IS NULL",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(live, 0);
        let row: (String, String, String) = sqlx::query_as(
            "SELECT actor_email, action, detail FROM audit_events \
             WHERE action = 'security.totp_reset'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(row.0, "owner@x.id");
        assert!(row.2.contains("member@x.id"));
        // Password alone signs in; a second reset conflicts.
        let resp = login_attempt(&s, None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(Some(&member_pass()), None)),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::CONFLICT, "totp_not_enabled"));
    }

    #[tokio::test]
    async fn owner_reset_step_up_rejects_app_password_and_failed_reset_keeps_recovery_code() {
        let fake = fake_mail().await;
        let s = test_state(&fake).await;
        let _ = enable(&s).await;
        // The fake mail server accepts this secret on Basic login,
        // as Stalwart accepts an app password. The step-up must
        // still refuse it: only the account password or a code
        // from the owner's own factor counts.
        let app_secret = ["app_", "generatedsecret"].concat();
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(Some(&app_secret), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::UNAUTHORIZED, "invalid_credentials")
        );
        let api_secret = ["API_", "generatedsecret"].concat();
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(Some(&api_secret), None)),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "invalid_credentials");
        // Enroll is guarded the same way.
        let err = enroll(
            State(s.clone()),
            Extension(owner()),
            Json(EnrollBody {
                password: app_secret,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "invalid_credentials");
        let member_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_totp WHERE user_id = 'u-member' AND status = 'active'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(member_rows, 1, "app password must not reset the factor");

        // The owner enrolls; failed resets must not spend the
        // owner's recovery code.
        clear_rate_buckets(&s).await;
        let resp = enroll(
            State(s.clone()),
            Extension(owner()),
            Json(EnrollBody {
                password: member_pass(),
            }),
        )
        .await
        .unwrap();
        let owner_secret = base32_decode(body_json(resp).await["secret"].as_str().unwrap());
        let owner_code =
            totp::code_at(&owner_secret, totp::step_at(chrono::Utc::now().timestamp()));
        let resp = confirm(
            State(s.clone()),
            Extension(owner()),
            Json(ConfirmBody { code: owner_code }),
        )
        .await
        .unwrap();
        let owner_recovery = body_json(resp).await["recovery_codes"][0]
            .as_str()
            .unwrap()
            .to_string();
        // Missing target: 404, code unspent.
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-ghost".into()),
            Json(reset_body(None, Some(&owner_recovery))),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);
        // Already-reset target: reset the member with the account
        // password, then a recovery-code reset conflicts, 409,
        // and still must not spend the code.
        owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(Some(&member_pass()), None)),
        )
        .await
        .unwrap();
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(None, Some(&owner_recovery))),
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::CONFLICT, "totp_not_enabled"));
        // The same code still works on a real target, once.
        let _ = enable(&s).await;
        let resp = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(None, Some(&owner_recovery))),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["totp_enabled"], false);
        let _ = enable(&s).await;
        clear_rate_buckets(&s).await;
        let err = owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(None, Some(&owner_recovery))),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "totp_invalid", "spent code stays spent");
    }

    /// Major 7 race: a sign-in that passed the gate before an
    /// enroll confirm must not write its session after the
    /// confirm revoked every other session. The interleaving is
    /// driven at the function boundary (gate, then confirm, then
    /// persist), which is exactly the order two concurrent
    /// requests can commit in.
    #[tokio::test]
    async fn login_started_before_enroll_confirm_writes_no_session() {
        let fake = fake_mail().await;
        let s = test_state(&fake).await;
        // Enroll starts; pending does not gate sign-in.
        let resp = enroll(
            State(s.clone()),
            Extension(member()),
            Json(EnrollBody {
                password: member_pass(),
            }),
        )
        .await
        .unwrap();
        let secret = base32_decode(body_json(resp).await["secret"].as_str().unwrap());
        // The racing sign-in verifies its password and passes the
        // gate with no code, because nothing is active yet.
        let proof = check_login_factor(&s, "member@x.id", "127.0.0.1", None)
            .await
            .unwrap();
        assert_eq!(proof.factor(), LoginFactor::None);
        // Confirm lands and revokes the member's other sessions.
        let code = totp::code_at(&secret, totp::step_at(chrono::Utc::now().timestamp()));
        let resp = confirm(
            State(s.clone()),
            Extension(member()),
            Json(ConfirmBody { code }),
        )
        .await
        .unwrap();
        let recovery_code = body_json(resp).await["recovery_codes"][0]
            .as_str()
            .unwrap()
            .to_string();
        // The in-flight sign-in now tries to persist its session:
        // refused, and no new live session exists for the member
        // beyond the acting one the confirm kept.
        let expiry = auth::expiry_at();
        let err = crate::apply::persist_login(
            &s,
            "member@x.id",
            "acct-1",
            "racing-token",
            &expiry,
            "app-secret",
            "cred-racing",
            &proof,
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_required"));
        let live: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM auth_sessions WHERE user_id = 'u-member' AND revoked_at IS NULL",
        )
        .fetch_all(&s.pool)
        .await
        .unwrap();
        assert_eq!(live, vec!["sess-member".to_string()]);
        // A fresh sign-in without a code prompts as usual, and
        // one with the next-step code still gets in: the recheck
        // binds to the same enrollment, it does not block it.
        let err = login_attempt(&s, None).await.unwrap_err();
        assert_eq!(err.1, "totp_required");
        let step = totp::step_at(chrono::Utc::now().timestamp());
        let resp = login_attempt(&s, Some(&totp::code_at(&secret, step + 1)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // The mirror race: a sign-in that proved the factor, then
        // the factor is removed (owner reset) before persist.
        // The proof names an enrollment that no longer exists, so
        // the session is refused and the retry runs password-only.
        clear_rate_buckets(&s).await;
        let proof = check_login_factor(&s, "member@x.id", "127.0.0.1", Some(&recovery_code))
            .await
            .unwrap();
        assert_eq!(proof.factor(), LoginFactor::RecoveryCode);
        owner_reset(
            State(s.clone()),
            Extension(owner()),
            Path("u-member".into()),
            Json(reset_body(Some(&member_pass()), None)),
        )
        .await
        .unwrap();
        let err = crate::apply::persist_login(
            &s,
            "member@x.id",
            "acct-1",
            "racing-token-2",
            &expiry,
            "app-secret",
            "cred-racing-2",
            &proof,
        )
        .await
        .unwrap_err();
        assert_eq!((err.0, err.1), (StatusCode::UNAUTHORIZED, "totp_required"));
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM auth_sessions WHERE user_id = 'u-member' AND revoked_at IS NULL",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(live, 0, "owner reset revoked all, racing login added none");
    }

    #[tokio::test]
    async fn enroll_rotation_and_expiry() {
        let fake = fake_mail().await;
        let s = test_state(&fake).await;
        let first = body_json(
            enroll(
                State(s.clone()),
                Extension(member()),
                Json(EnrollBody {
                    password: member_pass(),
                }),
            )
            .await
            .unwrap(),
        )
        .await;
        let second = body_json(
            enroll(
                State(s.clone()),
                Extension(member()),
                Json(EnrollBody {
                    password: member_pass(),
                }),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_ne!(first["secret"], second["secret"]);
        // The rotated-away secret's code no longer confirms.
        let old_secret = base32_decode(first["secret"].as_str().unwrap());
        let old_code = totp::code_at(&old_secret, totp::step_at(chrono::Utc::now().timestamp()));
        let err = confirm(
            State(s.clone()),
            Extension(member()),
            Json(ConfirmBody { code: old_code }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.1, "totp_invalid");
        // An expired pending enroll must start over.
        sqlx::query(
            "UPDATE user_totp SET pending_expires_at = '2020-01-01T00:00:00Z' \
             WHERE user_id = 'u-member'",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        let new_secret = base32_decode(second["secret"].as_str().unwrap());
        let code = totp::code_at(&new_secret, totp::step_at(chrono::Utc::now().timestamp()));
        let err = confirm(
            State(s.clone()),
            Extension(member()),
            Json(ConfirmBody { code }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            (err.0, err.1),
            (StatusCode::BAD_REQUEST, "totp_enroll_expired")
        );
    }
}
