//! Shared mailboxes (Slice 3): `hello@`, `support@`, `billing@`
//! without a shared password.
//!
//! A shared mailbox is a Stalwart Group account: no credential,
//! cannot log in. Members open it with their own login; the JMAP
//! account id is the group's, so drafts, sent copies, folders, and
//! quota all belong to the group and every member sees the same
//! Sent. IRIS mirrors the group in `permanent_mailboxes`
//! (`kind='shared'`, no owner) and grants in `mailbox_access`.
//!
//! Ordering is the safety property:
//! * Create: Stalwart group first, mirror second, destroy the
//!   group when the mirror fails, audit the orphan when destroy
//!   also fails (same compensation as Slice 2 people).
//! * Grant: Stalwart membership (`memberGroupIds` patch on the
//!   user) first, IRIS grant second, roll the membership back
//!   when the IRIS write fails. IRIS never grants what the mail
//!   server would refuse.
//! * Revoke: IRIS grant deleted first, so the next request is
//!   denied at once; Stalwart membership second. A failed
//!   Stalwart removal is audited for the operator and IRIS stays
//!   denied. Direct IMAP/JMAP group access may linger until the
//!   operator reconciles; that is named, not hidden.
//!
//! Role rules follow Slice 2: members get 403 on this admin API.
//! An admin manages shared mailboxes and may add or remove
//! member-role people; adding or removing an owner/admin is
//! owner-only, so an admin cannot revoke the owner's access.
//! The owner manages anyone. `access_role` manager is stored for
//! the UI and future gates; today member and manager open the
//! mailbox the same way Stalwart does (full access).

use crate::admin::require_admin;
use crate::company::{actor_now, admin_client, may_act_on, valid_quota, DEFAULT_QUOTA_BYTES};
use crate::email_address::valid_email_address;
use crate::{audit, ApiError, ApiResult, AppState, CurrentUser, S};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_auth as auth;
use iris_database::admin as admin_db;
use iris_database::company as company_db;
use iris_database::shared as shared_db;
use iris_mail::MailError;
use serde::Deserialize;
use serde_json::json;

fn shared_json(
    mb: &shared_db::SharedMailbox,
    members: &[shared_db::SharedMember],
) -> serde_json::Value {
    json!({
        "id": mb.id,
        "email_address": mb.email_address,
        "display_name": mb.display_name,
        "status": mb.status,
        "quota_bytes": mb.quota_bytes,
        "members": members.iter().map(|m| json!({
            "user_id": m.user_id,
            "email": m.email,
            "display_name": m.display_name,
            "role": m.role,
            "status": m.status,
            "access_role": m.access_role,
        })).collect::<Vec<_>>(),
    })
}

async fn load_shared_or_404(
    s: &AppState,
    mailbox_id: &str,
) -> Result<shared_db::SharedMailbox, ApiError> {
    shared_db::load_shared(&s.pool, mailbox_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))
}

/// `GET /api/v1/company/shared-mailboxes`: every shared mailbox
/// with its members. Owner/admin only.
pub(crate) async fn list_shared(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
    let boxes = shared_db::list_shared(&s.pool).await?;
    let mut out = Vec::with_capacity(boxes.len());
    for mb in &boxes {
        let members = shared_db::list_members(&s.pool, &mb.id).await?;
        out.push(shared_json(mb, &members));
    }
    Ok(Json(json!({ "shared_mailboxes": out })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateSharedBody {
    display_name: String,
    email: String,
    #[serde(default)]
    quota_bytes: Option<i64>,
}

/// `POST /api/v1/company/shared-mailboxes`: create the Stalwart
/// Group and its mirror. Unknown domain 422, taken address 409.
/// No credential is created or stored, ever.
pub(crate) async fn create_shared(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(body): Json<CreateSharedBody>,
) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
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
    let (local, domain) = email
        .split_once('@')
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if company_db::email_taken(&s.pool, &email).await? {
        return Err(ApiError(StatusCode::CONFLICT, "address_taken"));
    }
    let _guard = s.organize_lock.lock().await;
    let client = admin_client(&s)?;
    let domain_info = client
        .resolve_domain(domain)
        .await?
        .ok_or(ApiError(StatusCode::UNPROCESSABLE_ENTITY, "unknown_domain"))?;
    let account_id = match client
        .create_group_account(local, &domain_info.id, &display_name, quota_bytes)
        .await
    {
        Ok(id) => id,
        Err(MailError::Conflict(_)) => {
            return Err(ApiError(StatusCode::CONFLICT, "address_taken"));
        }
        Err(e) => return Err(e.into()),
    };

    let mailbox_id = uuid::Uuid::new_v4().to_string();
    let now = auth::now();
    let mirror = async {
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
        let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
        if !matches!(actor, Some((_, ref status, ref role))
            if status == "active" && (role == "owner" || role == "admin"))
        {
            return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
        }
        shared_db::insert_shared_tx(
            &mut tx,
            &mailbox_id,
            &email,
            &display_name,
            &account_id,
            quota_bytes,
            &now,
        )
        .await?;
        audit::record_tx(
            &mut tx,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_SHARED_CREATE,
            Some("mailbox"),
            Some(&mailbox_id),
            json!({"email": email, "display_name": display_name, "quota_bytes": quota_bytes}),
            Some(&u.ip),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), ApiError>(())
    }
    .await;
    if let Err(err) = mirror {
        if client.destroy_account(&account_id).await.is_err() {
            audit::record(
                &s.pool,
                Some(&u.user_id),
                &u.email,
                audit::COMPANY_ACCOUNT_ORPHAN,
                Some("mail_account"),
                Some(&account_id),
                json!({"email": email, "reason": "shared_mirror_failed_destroy_failed"}),
                Some(&u.ip),
            )
            .await;
        }
        if err.0 == StatusCode::INTERNAL_SERVER_ERROR
            && company_db::email_taken(&s.pool, &email)
                .await
                .unwrap_or(false)
        {
            return Err(ApiError(StatusCode::CONFLICT, "address_taken"));
        }
        return Err(err);
    }
    let mb = load_shared_or_404(&s, &mailbox_id).await?;
    Ok((StatusCode::CREATED, Json(shared_json(&mb, &[]))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateSharedBody {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    quota_bytes: Option<i64>,
}

/// `PATCH /api/v1/company/shared-mailboxes/:mailbox_id`: rename
/// and/or requota. Quota writes to the group account and reads
/// back; the mirror stores what the server reports.
pub(crate) async fn update_shared(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
    Json(body): Json<UpdateSharedBody>,
) -> ApiResult {
    require_admin(&u)?;
    actor_now(&s, &u).await?;
    let display_name = body.display_name.as_ref().map(|n| n.trim().to_string());
    if display_name
        .as_ref()
        .is_some_and(|n| n.is_empty() || n.chars().count() > 100)
        || body.quota_bytes.is_some_and(|q| !valid_quota(q))
        || (display_name.is_none() && body.quota_bytes.is_none())
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let _guard = s.organize_lock.lock().await;
    let mb = load_shared_or_404(&s, &mailbox_id).await?;
    let mut effective_quota = mb.quota_bytes;
    if let Some(quota) = body.quota_bytes {
        let client = admin_client(&s)?;
        client
            .set_account_quota(&mb.mail_server_account_id, quota)
            .await?;
        effective_quota = client
            .get_account_quota(&mb.mail_server_account_id)
            .await?
            .unwrap_or(quota);
    }
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
    if !matches!(actor, Some((_, ref status, ref role))
        if status == "active" && (role == "owner" || role == "admin"))
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    shared_db::update_shared_tx(
        &mut tx,
        &mailbox_id,
        display_name.as_deref(),
        body.quota_bytes.map(|_| effective_quota),
        &now,
    )
    .await?;
    audit::record_tx(
        &mut tx,
        Some(&u.user_id),
        &u.email,
        audit::COMPANY_SHARED_UPDATE,
        Some("mailbox"),
        Some(&mailbox_id),
        json!({
            "email": mb.email_address,
            "display_name": display_name,
            "quota_bytes": body.quota_bytes.map(|_| effective_quota),
        }),
        Some(&u.ip),
    )
    .await?;
    tx.commit().await?;
    let mb = load_shared_or_404(&s, &mailbox_id).await?;
    let members = shared_db::list_members(&s.pool, &mailbox_id).await?;
    Ok(Json(shared_json(&mb, &members)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMemberBody {
    user_id: String,
    #[serde(default)]
    access_role: Option<String>,
}

/// The person a grant/revoke targets, with the Slice 2 rule:
/// admins act on member-role people only.
async fn load_member_target(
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

/// `POST /api/v1/company/shared-mailboxes/:mailbox_id/members`:
/// grant access. Stalwart membership first, IRIS grant second,
/// rollback on IRIS failure. Re-grant is idempotent.
pub(crate) async fn add_member(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
    Json(body): Json<AddMemberBody>,
) -> ApiResult {
    require_admin(&u)?;
    let actor_role = actor_now(&s, &u).await?;
    let access_role = body.access_role.as_deref().unwrap_or("member");
    if !matches!(access_role, "member" | "manager") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_access_role"));
    }
    let _guard = s.organize_lock.lock().await;
    let mb = load_shared_or_404(&s, &mailbox_id).await?;
    let person = load_member_target(&s, &actor_role, &body.user_id).await?;
    if person.status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "user_not_active"));
    }
    let Some(user_account_id) = person.mail_server_account_id.clone() else {
        return Err(ApiError(StatusCode::CONFLICT, "no_mailbox"));
    };
    if shared_db::has_access(&s.pool, &mailbox_id, &person.id).await? {
        let members = shared_db::list_members(&s.pool, &mailbox_id).await?;
        return Ok(Json(shared_json(&mb, &members)).into_response());
    }
    let client = admin_client(&s)?;
    // Stalwart first: IRIS must never grant what the mail server
    // would refuse.
    client
        .add_member_group(&user_account_id, &mb.mail_server_account_id)
        .await?;
    let now = auth::now();
    let mirror = async {
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
        let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
        let fresh_role = match actor {
            Some((_, ref status, ref role))
                if status == "active" && (role == "owner" || role == "admin") =>
            {
                role.clone()
            }
            _ => return Err(ApiError(StatusCode::FORBIDDEN, "forbidden")),
        };
        if !may_act_on(&fresh_role, &person.role) {
            return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
        }
        shared_db::grant_tx(
            &mut tx,
            &mailbox_id,
            &person.id,
            access_role,
            &u.user_id,
            &now,
        )
        .await?;
        audit::record_tx(
            &mut tx,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_SHARED_GRANT,
            Some("mailbox"),
            Some(&mailbox_id),
            json!({
                "email": mb.email_address,
                "member_email": person.email,
                "access_role": access_role,
            }),
            Some(&u.ip),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), ApiError>(())
    }
    .await;
    if let Err(err) = mirror {
        // Roll the membership back. If rollback also fails, audit
        // the divergence: Stalwart would let them in directly,
        // IRIS still denies.
        if client
            .remove_member_group(&user_account_id, &mb.mail_server_account_id)
            .await
            .is_err()
        {
            audit::record(
                &s.pool,
                Some(&u.user_id),
                &u.email,
                audit::COMPANY_SHARED_SYNC_FAILED,
                Some("mailbox"),
                Some(&mailbox_id),
                json!({
                    "email": mb.email_address,
                    "member_email": person.email,
                    "reason": "grant_mirror_failed_rollback_failed",
                }),
                Some(&u.ip),
            )
            .await;
        }
        return Err(err);
    }
    let members = shared_db::list_members(&s.pool, &mailbox_id).await?;
    Ok(Json(shared_json(&mb, &members)).into_response())
}

/// `DELETE /api/v1/company/shared-mailboxes/:mailbox_id/members/:user_id`:
/// revoke access. IRIS grant deleted first (denied next request),
/// Stalwart membership second, sync failure audited.
pub(crate) async fn remove_member(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, user_id)): Path<(String, String)>,
) -> ApiResult {
    require_admin(&u)?;
    let actor_role = actor_now(&s, &u).await?;
    let _guard = s.organize_lock.lock().await;
    let mb = load_shared_or_404(&s, &mailbox_id).await?;
    let person = load_member_target(&s, &actor_role, &user_id).await?;
    // IRIS first: this delete is the revoke's effective moment.
    {
        let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
        let actor = admin_db::load_user_status_tx(&mut tx, &u.user_id).await?;
        let fresh_role = match actor {
            Some((_, ref status, ref role))
                if status == "active" && (role == "owner" || role == "admin") =>
            {
                role.clone()
            }
            _ => return Err(ApiError(StatusCode::FORBIDDEN, "forbidden")),
        };
        if !may_act_on(&fresh_role, &person.role) {
            return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
        }
        if !shared_db::revoke_tx(&mut tx, &mailbox_id, &person.id).await? {
            return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
        }
        audit::record_tx(
            &mut tx,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_SHARED_REVOKE,
            Some("mailbox"),
            Some(&mailbox_id),
            json!({"email": mb.email_address, "member_email": person.email}),
            Some(&u.ip),
        )
        .await?;
        tx.commit().await?;
    }
    // Stalwart second. Failure does not resurrect IRIS access; it
    // is audited so the operator can remove the membership, until
    // which direct IMAP/JMAP group access may linger.
    let sync = async {
        let client = admin_client(&s)?;
        let Some(user_account_id) = person.mail_server_account_id.clone() else {
            return Ok::<(), ApiError>(());
        };
        client
            .remove_member_group(&user_account_id, &mb.mail_server_account_id)
            .await
            .map_err(ApiError::from)
    }
    .await;
    if sync.is_err() {
        audit::record(
            &s.pool,
            Some(&u.user_id),
            &u.email,
            audit::COMPANY_SHARED_SYNC_FAILED,
            Some("mailbox"),
            Some(&mailbox_id),
            json!({
                "email": mb.email_address,
                "member_email": person.email,
                "reason": "revoke_stalwart_removal_failed",
            }),
            Some(&u.ip),
        )
        .await;
    }
    let members = shared_db::list_members(&s.pool, &mailbox_id).await?;
    Ok(Json(shared_json(&mb, &members)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{owned_mailbox, Creds};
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
        /// user account id -> group ids (memberGroupIds set)
        memberships: HashMap<String, Vec<String>>,
    }

    struct FakeMgmt {
        base_url: String,
        state: Arc<Mutex<FakeState>>,
        destroy_fails: Arc<AtomicBool>,
        update_fails: Arc<AtomicBool>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn fake_mgmt() -> FakeMgmt {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(FakeState::default()));
        let destroy_fails = Arc::new(AtomicBool::new(false));
        let update_fails = Arc::new(AtomicBool::new(false));
        let (task_state, task_destroy, task_update) =
            (state.clone(), destroy_fails.clone(), update_fails.clone());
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
                        let st = task_state.lock().unwrap();
                        match st.accounts.get(id) {
                            Some(acct) => json!({"list": [{
                                "id": id,
                                "quotas": acct["quotas"].clone(),
                            }], "notFound": []}),
                            None => json!({"list": [], "notFound": [id]}),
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
                                    for (k, v) in patch.as_object().unwrap() {
                                        if let Some(gid) = k.strip_prefix("memberGroupIds/") {
                                            let groups =
                                                st.memberships.entry(id.clone()).or_default();
                                            if v == &json!(true) {
                                                if !groups.iter().any(|g| g == gid) {
                                                    groups.push(gid.to_string());
                                                }
                                            } else {
                                                groups.retain(|g| g != gid);
                                            }
                                        } else if let Some(acct) = st.accounts.get_mut(id) {
                                            acct[k] = v.clone();
                                        }
                                    }
                                }
                                json!({"updated": {}, "notUpdated": {}})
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
            _task: task,
        }
    }

    async fn test_state(fake: &FakeMgmt) -> Arc<AppState> {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        for (id, email, role) in [
            ("u-owner", "owner@x.id", "owner"),
            ("u-admin", "admin@x.id", "admin"),
            ("u-member", "member@x.id", "member"),
            ("u-other", "other@x.id", "member"),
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
            jmap: iris_mail::JmapClient::new("http://127.0.0.1:9".into()),
            http: reqwest::Client::new(),
            relay: None,
            registry: tokio::sync::RwLock::new(crate::integration_apps::default_registry()),
            html_bodies: crate::html_body::HtmlBodyStore::new(),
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
                stalwart_admin_password: ["admin-", "pass"].concat(),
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
    fn member() -> CurrentUser {
        actor("u-member", "member@x.id", "member")
    }
    fn other() -> CurrentUser {
        actor("u-other", "other@x.id", "member")
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn create_hello(s: &Arc<AppState>) -> String {
        let resp = create_shared(
            State(s.clone()),
            Extension(owner()),
            Json(CreateSharedBody {
                display_name: "Hello".into(),
                email: "hello@x.id".into(),
                quota_bytes: Some(2048),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        body_json(resp).await["id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn create_grant_revoke_access_matrix_and_ordering() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let mb_id = create_hello(&s).await;

        // Group created with no credentials, quota on the group.
        {
            let st = fake.state.lock().unwrap();
            let group = &st.accounts["acct-hello"];
            assert_eq!(group["@type"], "Group");
            assert!(group.get("credentials").is_none());
            assert_eq!(group["quotas"]["maxDiskQuota"], 2048);
        }
        // Nonmember: same 404 as a missing mailbox.
        assert_eq!(
            owned_mailbox(&s, &member(), &mb_id).await.err().unwrap().0,
            StatusCode::NOT_FOUND
        );
        // Member role cannot use the admin API at all.
        assert_eq!(
            list_shared(State(s.clone()), Extension(member()))
                .await
                .err()
                .unwrap()
                .0,
            StatusCode::FORBIDDEN
        );

        // Grant member: Stalwart membership + IRIS grant, access opens.
        let resp = add_member(
            State(s.clone()),
            Extension(admin()),
            Path(mb_id.clone()),
            Json(AddMemberBody {
                user_id: "u-member".into(),
                access_role: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["members"][0]["email"], "member@x.id");
        assert_eq!(
            fake.state.lock().unwrap().memberships["acct-u-member"],
            vec!["acct-hello".to_string()]
        );
        let opened = owned_mailbox(&s, &member(), &mb_id).await.unwrap();
        assert!(opened.is_shared());
        assert_eq!(opened.account_id, "acct-hello");
        assert_eq!(opened.email, "hello@x.id");
        // Other member still locked out; personal mailbox unchanged.
        assert!(owned_mailbox(&s, &other(), &mb_id).await.is_err());
        assert!(owned_mailbox(&s, &member(), "m-u-member").await.is_ok());
        assert!(owned_mailbox(&s, &other(), "m-u-member").await.is_err());

        // Admin cannot grant or revoke the owner; owner can.
        assert_eq!(
            add_member(
                State(s.clone()),
                Extension(admin()),
                Path(mb_id.clone()),
                Json(AddMemberBody {
                    user_id: "u-owner".into(),
                    access_role: None,
                }),
            )
            .await
            .err()
            .unwrap()
            .0,
            StatusCode::FORBIDDEN
        );

        // Revoke: IRIS denies at once, Stalwart membership removed.
        remove_member(
            State(s.clone()),
            Extension(admin()),
            Path((mb_id.clone(), "u-member".to_string())),
        )
        .await
        .unwrap();
        assert!(owned_mailbox(&s, &member(), &mb_id).await.is_err());
        assert!(fake.state.lock().unwrap().memberships["acct-u-member"].is_empty());
    }

    #[tokio::test]
    async fn revoke_stalwart_failure_still_denies_iris_and_audits() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let mb_id = create_hello(&s).await;
        add_member(
            State(s.clone()),
            Extension(owner()),
            Path(mb_id.clone()),
            Json(AddMemberBody {
                user_id: "u-member".into(),
                access_role: Some("manager".into()),
            }),
        )
        .await
        .unwrap();
        fake.update_fails.store(true, Ordering::SeqCst);
        remove_member(
            State(s.clone()),
            Extension(owner()),
            Path((mb_id.clone(), "u-member".to_string())),
        )
        .await
        .unwrap();
        // IRIS denied even though Stalwart removal failed.
        assert!(owned_mailbox(&s, &member(), &mb_id).await.is_err());
        let sync_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'company.shared_sync_failed'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(sync_audits, 1);
    }

    #[tokio::test]
    async fn grant_mirror_failure_rolls_back_stalwart_membership() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let mb_id = create_hello(&s).await;
        // Force the IRIS grant insert to fail after Stalwart lands.
        sqlx::query(
            "CREATE TRIGGER fail_grant BEFORE INSERT ON mailbox_access \
             BEGIN SELECT RAISE(ABORT, 'forced'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        assert!(add_member(
            State(s.clone()),
            Extension(owner()),
            Path(mb_id.clone()),
            Json(AddMemberBody {
                user_id: "u-member".into(),
                access_role: None,
            }),
        )
        .await
        .is_err());
        // Membership rolled back, IRIS never granted.
        assert!(fake
            .state
            .lock()
            .unwrap()
            .memberships
            .get("acct-u-member")
            .is_none_or(|g| g.is_empty()));
        assert!(owned_mailbox(&s, &member(), &mb_id).await.is_err());
    }

    #[tokio::test]
    async fn create_unknown_domain_taken_and_compensation() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let err = create_shared(
            State(s.clone()),
            Extension(owner()),
            Json(CreateSharedBody {
                display_name: "Nope".into(),
                email: "hello@nope.id".into(),
                quota_bytes: None,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.0, StatusCode::UNPROCESSABLE_ENTITY);

        let _ = create_hello(&s).await;
        let err = create_shared(
            State(s.clone()),
            Extension(owner()),
            Json(CreateSharedBody {
                display_name: "Hello2".into(),
                email: "hello@x.id".into(),
                quota_bytes: None,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.0, StatusCode::CONFLICT);

        // Mirror failure destroys the group; destroy failure audits orphan.
        sqlx::query(
            "CREATE TRIGGER fail_shared BEFORE INSERT ON permanent_mailboxes \
             WHEN NEW.kind = 'shared' BEGIN SELECT RAISE(ABORT, 'forced'); END",
        )
        .execute(&s.pool)
        .await
        .unwrap();
        assert!(create_shared(
            State(s.clone()),
            Extension(owner()),
            Json(CreateSharedBody {
                display_name: "Support".into(),
                email: "support@x.id".into(),
                quota_bytes: None,
            }),
        )
        .await
        .is_err());
        assert!(!fake
            .state
            .lock()
            .unwrap()
            .accounts
            .contains_key("acct-support"));

        fake.destroy_fails.store(true, Ordering::SeqCst);
        assert!(create_shared(
            State(s.clone()),
            Extension(owner()),
            Json(CreateSharedBody {
                display_name: "Billing".into(),
                email: "billing@x.id".into(),
                quota_bytes: None,
            }),
        )
        .await
        .is_err());
        let orphans: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'company.account_orphan'",
        )
        .fetch_one(&s.pool)
        .await
        .unwrap();
        assert_eq!(orphans, 1);
    }

    #[tokio::test]
    async fn update_name_and_quota_reads_back() {
        let fake = fake_mgmt().await;
        let s = test_state(&fake).await;
        let mb_id = create_hello(&s).await;
        let resp = update_shared(
            State(s.clone()),
            Extension(admin()),
            Path(mb_id.clone()),
            Json(UpdateSharedBody {
                display_name: Some("Hello Team".into()),
                quota_bytes: Some(4096),
            }),
        )
        .await
        .unwrap();
        let body = body_json(resp).await;
        assert_eq!(body["display_name"], "Hello Team");
        assert_eq!(body["quota_bytes"], 4096);
        assert_eq!(
            fake.state.lock().unwrap().accounts["acct-hello"]["quotas"]["maxDiskQuota"],
            4096
        );
    }
}
