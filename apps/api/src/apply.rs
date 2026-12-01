//! The apply path (Pakem Finding 001, PR 1): the single way the
//! Mailbox context's rows change.
//!
//! Handlers validate input and render responses; they never issue
//! sqlx directly. Every Mailbox write runs through one of the three
//! orchestrators here, in the same order the alias code has always
//! used, now formalized:
//!
//! 1. **Snapshot**: load the `Mailbox` aggregate (repository) plus
//!    the server state, under `organize_lock`. The lock stays: it is
//!    the aggregate's serializer because the external write cannot
//!    join the transaction.
//! 2. **Mutate** (pure): run the aggregate's decision function on
//!    the snapshot. No I/O, no sqlx, no HTTP here.
//! 3. **Save, external first**: the Stalwart change, through the
//!    verify-and-retry whole-list loop (`update_alias_list`).
//! 4. **Save, mirror second**: the mirror rows in one repository
//!    transaction.
//! 5. **Restore on failure**: if the mirror write fails, undo the
//!    server change; if the server write fails, nothing was saved.
//!    If the process dies between 3 and 4, the self-heal
//!    (`reconcile_server_alias`) adopts the orphaned server entry
//!    on the next create.
//! 6. **Audit last**: `audit::record` after commit, best-effort,
//!    result ignored, exactly as before.
//!
//! Pure-SQLite mutations would skip steps 3 and 5; the alias and
//! catch-all writes here both span SQLite and Stalwart, so both
//! keep the full shape. `organize_lock` is NOT removed: a SQLite
//! transaction cannot cover the Stalwart write (see the lock's
//! comment in `main.rs`).

use crate::{audit, ApiError, AppState, CurrentUser};
use axum::http::StatusCode;
use iris_config::{is_admin_email, limits::MAX_ALIASES_PER_USER};
use iris_database::mailbox::{self, AliasError, MailAlias};
use iris_mail::{
    admin::{AdminClient, DomainInfo, EmailAlias},
    MailError,
};
use serde_json::json;

pub(crate) fn domain_of(address: &str) -> Option<&str> {
    address.rsplit_once('@').map(|(_, domain)| domain)
}

/// True when `list` already holds an alias with this local part on
/// this domain. Dedupe key everywhere the list is merged: lowercased
/// name plus domain id.
fn alias_present(list: &[EmailAlias], name: &str, domain_id: &str) -> bool {
    list.iter()
        .any(|a| a.name.eq_ignore_ascii_case(name) && a.domain_id == domain_id)
}

/// True when two alias lists hold the same entries, ignoring order:
/// list order carries no meaning, and an out-of-band writer may
/// return the entries in a different order than we wrote them.
fn same_alias_list(a: &[EmailAlias], b: &[EmailAlias]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut a: Vec<&EmailAlias> = a.iter().collect();
    let mut b: Vec<&EmailAlias> = b.iter().collect();
    let key = |e: &&EmailAlias| (e.name.to_lowercase(), e.domain_id.clone(), e.enabled);
    a.sort_by_key(key);
    b.sort_by_key(key);
    a == b
}

/// Maximum rounds of the read-compare-write-verify loop for one
/// whole-list alias write. One round is enough when nothing moves
/// under us; three bounds the retry while a concurrent writer is
/// actively rewriting the same list.
const ALIAS_WRITE_ROUNDS: usize = 3;

/// Applies `mutate` to the account's current server alias list and
/// writes it back, with a bounded verify-and-retry loop.
///
/// Each round re-reads the list, applies `mutate` to what the server
/// holds now (never to a stale snapshot), writes the result, and
/// re-reads again to verify the wanted state stuck. The round is
/// skipped with no write when the state already holds, and retried
/// when the verify shows a concurrent whole-list writer overwrote
/// our change. Returns the verified post-write list and whether a
/// `set` was issued that the server holds (callers need the flag to
/// know whether a failed later step must undo a change of ours, or
/// leave an entry that predates us alone).
///
/// Error semantics, kept from the callers' previous inline code: a
/// `Conflict`/`Protocol` refusal is definitive and returns at once
/// (retrying the same list cannot help); an `Unavailable` (transport
/// or timeout, where the write may have landed while the response
/// was lost) re-reads once, and only a list that already holds the
/// wanted state counts as landed, otherwise the original error is
/// returned. Rounds exhausted without the state sticking is an
/// `Unavailable`: the request may be retried, and no mirror row is
/// written on the strength of an unconfirmed server list.
async fn update_alias_list(
    admin: &AdminClient,
    account_id: &str,
    mut mutate: impl FnMut(&mut Vec<EmailAlias>),
) -> Result<(Vec<EmailAlias>, bool), MailError> {
    for _ in 0..ALIAS_WRITE_ROUNDS {
        let fresh = admin.get_account_aliases(account_id).await?;
        let mut desired = fresh.clone();
        mutate(&mut desired);
        if same_alias_list(&desired, &fresh) {
            // The wanted state already holds: another attempt, or an
            // out-of-band writer, already made this change. No write.
            return Ok((fresh, false));
        }
        match admin.set_account_aliases(account_id, &desired).await {
            Ok(()) => {
                let verified = admin.get_account_aliases(account_id).await?;
                let mut after = verified.clone();
                mutate(&mut after);
                if same_alias_list(&after, &verified) {
                    return Ok((verified, true));
                }
                // Our write did not stick: a concurrent whole-list
                // writer overwrote it after our set. Loop and
                // re-apply on top of what the server holds now.
            }
            Err(e) => {
                if matches!(e, MailError::Unavailable(_)) {
                    // Ambiguous: the write may have landed while the
                    // response was lost. Re-read; only a list that
                    // already holds the wanted state counts as
                    // landed. (A Conflict refusal is definitive and
                    // needs no reconcile.)
                    match admin.get_account_aliases(account_id).await {
                        Ok(current) => {
                            let mut after = current.clone();
                            mutate(&mut after);
                            if same_alias_list(&after, &current) {
                                return Ok((current, true));
                            }
                            return Err(e);
                        }
                        Err(read_err) => {
                            tracing::error!(
                                "update_alias_list: reconcile re-read failed for account {account_id}: {read_err}"
                            );
                            return Err(e);
                        }
                    }
                }
                return Err(e);
            }
        }
    }
    Err(MailError::Unavailable(
        "alias list did not converge after repeated writes; retry the request".into(),
    ))
}

/// What a successful alias create leaves behind: the new mirror row.
pub(crate) struct CreatedAlias {
    pub id: String,
    pub address: String,
    pub mailbox_id: String,
    pub enabled: bool,
    pub created_at: String,
}

/// The server side of a create: resolves the alias domain, then
/// adds the entry to the account's server list when it is not there
/// already, through the verify-and-retry loop (see
/// `update_alias_list`). Returns the resolved domain, the verified
/// post-write list, and whether a `set` of ours landed.
async fn ensure_alias_on_server(
    admin: &AdminClient,
    account_id: &str,
    local: &str,
    domain: &str,
) -> Result<(DomainInfo, Vec<EmailAlias>, bool), ApiError> {
    let domain_info = admin
        .resolve_domain(domain)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    let mut aliases = admin.get_account_aliases(account_id).await?;
    // Whether the server change actually landed: only then does a
    // failed mirror insert need to undo it.
    let mut server_changed = false;
    if !alias_present(&aliases, local, &domain_info.id) {
        // Write through the verify-and-retry loop (see
        // `update_alias_list`): the change is computed from a fresh
        // read, so an alias added out of band between the reads is
        // kept instead of erased by our whole-list write, and a
        // concurrent writer overwriting our change is repaired.
        (aliases, server_changed) = update_alias_list(admin, account_id, |list| {
            if !alias_present(list, local, &domain_info.id) {
                list.push(EmailAlias {
                    name: local.to_string(),
                    domain_id: domain_info.id.clone(),
                    enabled: true,
                });
            }
        })
        .await?;
    }
    Ok((domain_info, aliases, server_changed))
}

/// Mirror reconciliation for a create: the server list must hold an
/// enabled entry for the alias. The entry we now own on the server
/// was written by us above, a leftover of a previous attempt whose
/// mirror write never landed (self-heal), or added out of band
/// while we worked. Self-heal only reconciles an entry that can be
/// ours. IRIS only ever creates enabled aliases and has no toggle
/// endpoint, so a disabled entry is provably not from a failed IRIS
/// create: it is refused as taken, never adopted and never reported
/// as enabled while Stalwart still rejects its mail. An enabled
/// entry with no mirror row cannot be proven either way from the
/// server data (an EmailAlias carries no owner marker), so it is
/// adopted: adoption changes nothing on the server, it only records
/// the mirror row for an alias that already delivers into the
/// caller's own mailbox, and refusing it would orphan every alias
/// whose mirror write failed, which is the failure the self-heal
/// exists for.
fn reconcile_server_alias(
    aliases: &[EmailAlias],
    local: &str,
    domain_id: &str,
) -> Result<bool, ApiError> {
    let Some(server_entry) = aliases
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(local) && a.domain_id == domain_id)
    else {
        return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_unavailable"));
    };
    if !server_entry.enabled {
        return Err(ApiError(StatusCode::CONFLICT, "alias_taken"));
    }
    Ok(server_entry.enabled)
}

/// Best-effort compensation for a failed mirror insert: removes
/// exactly our entry from the server list as it now stands, never
/// by popping the last entry: the list is re-read first, so
/// out-of-band aliases added since are kept, and the
/// verify-and-retry loop applies here too. Failures are logged,
/// never reported: the mirror error is already the answer.
async fn undo_alias_on_server(admin: &AdminClient, account_id: &str, local: &str, domain_id: &str) {
    if let Err(undo_err) = update_alias_list(admin, account_id, |list| {
        list.retain(|a| !(a.name.eq_ignore_ascii_case(local) && a.domain_id == domain_id));
    })
    .await
    {
        tracing::error!(
            "create_alias: failed to undo server alias for account {account_id}: {undo_err}"
        );
    }
}

/// Creates an alias on one of the caller's own mailboxes, through
/// the apply path: snapshot the aggregate under `organize_lock`,
/// decide purely, write the server first, mirror second, undo the
/// server change when the mirror write fails, audit last. The
/// mailbox need not be unlocked: the change is made with the admin
/// credential, never the mailbox's own.
///
/// `address`, `domain`, and `local` come from the handler's
/// validated, normalized input; the decision itself lives on the
/// aggregate (`Mailbox::plan_create_alias`).
pub(crate) async fn create_alias(
    s: &AppState,
    u: &CurrentUser,
    admin: &AdminClient,
    mailbox_id: &str,
    address: &str,
    domain: &str,
    local: &str,
) -> Result<CreatedAlias, ApiError> {
    // Serialize the whole read-modify-write: the snapshot, the cap
    // and mirror checks, the server read and the mirror insert all
    // happen under the lock, so two concurrent creates cannot both
    // pass at 19 aliases and insert the 20th and 21st, and a
    // concurrent unlink cannot delete the mailbox between the lookup
    // and the server write (the lookup would then be stale and the
    // alias would land on a deleted mailbox).
    let _guard = s.organize_lock.lock().await;
    // Snapshot: the mailbox aggregate the caller owns, or 404.
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    // Mutate (pure): domain match, not the mailbox's own address,
    // under the cap, not already mirrored on this mailbox.
    let count = mailbox::user_alias_count(&s.pool, &u.user_id).await?;
    let plan = mb
        .plan_create_alias(address, count, MAX_ALIASES_PER_USER)
        .map_err(|e| match e {
            AliasError::NotFound => ApiError(StatusCode::NOT_FOUND, "not_found"),
            AliasError::AliasTaken => ApiError(StatusCode::CONFLICT, "alias_taken"),
            AliasError::AliasLimitReached => ApiError(StatusCode::CONFLICT, "alias_limit_reached"),
        })?;
    debug_assert_eq!(plan.local, local);
    debug_assert_eq!(plan.domain, domain);
    // The address is globally unique, so a mirror row on any other
    // mailbox refuses the create before any server write.
    if mailbox::is_address_taken(&s.pool, address).await? {
        return Err(ApiError(StatusCode::CONFLICT, "alias_taken"));
    }
    // Save, external first.
    let (domain_info, aliases, server_changed) =
        ensure_alias_on_server(admin, &mb.account_id, local, domain).await?;
    let enabled = reconcile_server_alias(&aliases, local, &domain_info.id)?;
    // Save, mirror second. The Stalwart change landed; a failed
    // mirror write undoes it, so no live alias is ever left without
    // its IRIS row (and the next create of the same address does not
    // hit a phantom conflict).
    let alias_id = uuid::Uuid::new_v4().to_string();
    let now = iris_auth::now();
    let row = MailAlias {
        id: alias_id.clone(),
        user_id: u.user_id.clone(),
        mailbox_id: mailbox_id.to_string(),
        address: address.to_string(),
        stalwart_account_id: mb.account_id.clone(),
        enabled,
        created_at: now.clone(),
    };
    if let Err(e) = mailbox::insert_alias_mirror(&s.pool, &row).await {
        if server_changed {
            undo_alias_on_server(admin, &mb.account_id, local, &domain_info.id).await;
        }
        return Err(match e {
            sqlx::Error::Database(ref d) if d.is_unique_violation() => {
                ApiError(StatusCode::CONFLICT, "alias_taken")
            }
            e => ApiError::from(e),
        });
    }
    // Audit last, best-effort, outside any transaction.
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::ALIAS_CREATE,
        Some("alias"),
        Some(&alias_id),
        json!({"address": address, "mailbox_id": mailbox_id}),
        Some(&u.ip),
    )
    .await;
    Ok(CreatedAlias {
        id: alias_id,
        address: address.to_string(),
        mailbox_id: mailbox_id.to_string(),
        enabled,
        created_at: now,
    })
}

/// What a successful alias delete leaves behind: the removed mirror
/// row's id, for the response.
pub(crate) struct DeletedAlias {
    pub id: String,
}

/// Removes an alias from the server list and the mirror, through
/// the apply path: snapshot the mirror row under `organize_lock`
/// (the owner, or an admin, may delete it; anyone else gets 404,
/// never a hint the row exists), remove from the server first,
/// delete the mirror row second, restore the server entry when the
/// mirror delete fails, audit last. A server list that no longer
/// contains the address still converges: the mirror row goes away.
pub(crate) async fn delete_alias(
    s: &AppState,
    u: &CurrentUser,
    admin: &AdminClient,
    alias_id: &str,
) -> Result<DeletedAlias, ApiError> {
    // The row is loaded and authorized only after the lock is held: a
    // delete that waited behind a delete-and-recreate must see the new
    // row, never remove the new server alias while deleting the old
    // mirror id.
    let _guard = s.organize_lock.lock().await;
    let row = mailbox::load_alias_by_id(&s.pool, alias_id).await?;
    let Some(row) = row else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    if row.user_id != u.user_id && !is_admin_email(&s.config.admin_emails, &u.email) {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    // The aggregate the row belongs to: the delete decision is that
    // the alias is in the snapshot. (The foreign key guarantees it;
    // the load is the check, not a second query for the row.)
    let mb = mailbox::load_mailbox(&s.pool, &row.mailbox_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if mb.find_alias(alias_id).is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    let Some(domain) = domain_of(&row.address) else {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    let local = row
        .address
        .split_once('@')
        .map(|(local, _)| local)
        .unwrap_or_default();
    let domain_id = admin
        .resolve_domain(domain)
        .await?
        .map(|d| d.id)
        .unwrap_or_default();
    // The mirror row is deleted only once the server list is updated;
    // a missing account (mailbox deleted out of band) still converges
    // by dropping the orphan row. `removed` remembers the entry the
    // server write took away, so a failed mirror delete can put it
    // back. It is set only when this request actually removed the
    // entry: when the server no longer holds it, there is nothing to
    // restore.
    let mut removed: Option<EmailAlias> = None;
    match admin.get_account_aliases(&row.stalwart_account_id).await {
        Ok(aliases) => {
            if alias_present(&aliases, local, &domain_id) {
                // The removal goes through the same verify-and-retry
                // loop as create (see `update_alias_list`): an alias
                // added out of band between the reads survives our
                // whole-list write, and a concurrent writer putting
                // our entry back is retried instead of leaving a
                // live alias with no mirror row. What this request's
                // accepted write removed is captured inside the
                // mutate closure: the closure runs on the fresh list
                // each round, so it sees the entry exactly as the
                // server held it when the write was computed —
                // including an out-of-band disable that landed after
                // the preliminary read above. Each round re-captures
                // (the closure also runs on the verify copy, where
                // the entry is already gone), so the value reflects
                // the last write attempt. Restoring that entry,
                // rather than the preliminary snapshot, is what keeps
                // a failed mirror delete from silently re-enabling an
                // alias somebody else disabled.
                let mut removed_entry: Option<EmailAlias> = None;
                let (_after, wrote) = update_alias_list(admin, &row.stalwart_account_id, |list| {
                    list.retain(|a| {
                        let hit = a.name.eq_ignore_ascii_case(local) && a.domain_id == domain_id;
                        if hit {
                            removed_entry = Some(a.clone());
                        }
                        !hit
                    });
                })
                .await?;
                if wrote {
                    removed = removed_entry;
                }
            }
        }
        Err(MailError::NotFound) => {}
        Err(e) => return Err(e.into()),
    }
    if let Err(e) = mailbox::delete_alias_mirror(&s.pool, alias_id).await {
        // The server alias is already gone: put it back rather than
        // leaving server and mirror inconsistent. The restore is a
        // fresh read-modify-write through the same loop, not a
        // replay of a stale list, so out-of-band aliases added
        // since are kept.
        if let Some(entry) = removed {
            if let Err(undo_err) = update_alias_list(admin, &row.stalwart_account_id, |list| {
                if !alias_present(list, &entry.name, &entry.domain_id) {
                    list.push(entry.clone());
                }
            })
            .await
            {
                tracing::error!(
                    "delete_alias: failed to restore server alias for account {} address {}: {undo_err}",
                    row.stalwart_account_id,
                    row.address
                );
            }
        }
        return Err(e.into());
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::ALIAS_DELETE,
        Some("alias"),
        Some(alias_id),
        json!({"address": row.address, "mailbox_id": row.mailbox_id}),
        Some(&u.ip),
    )
    .await;
    Ok(DeletedAlias {
        id: alias_id.to_string(),
    })
}

/// True when the caller may manage `domain`'s catch-all: they own a
/// mailbox on that domain, or they are on the admin allow-list.
pub(crate) async fn can_manage_domain(
    s: &AppState,
    u: &CurrentUser,
    domain: &str,
) -> Result<bool, ApiError> {
    if is_admin_email(&s.config.admin_emails, &u.email) {
        return Ok(true);
    }
    let emails = mailbox::active_mailbox_emails(&s.pool, &u.user_id).await?;
    Ok(emails
        .iter()
        .any(|e| domain_of(e).is_some_and(|d| d.eq_ignore_ascii_case(domain))))
}

/// What the server write of a catch-all leaves behind: the domain
/// id to write the mirror against, and the target the server held
/// before, for compensation if the mirror write fails.
struct CatchAllServerState {
    domain_id: String,
    previous_target: Option<String>,
}

/// The server side of a catch-all change: resolves the domain and
/// applies the target. An ambiguous write is reconciled by reading
/// the domain back: if the requested target is there, the write
/// landed and the mirror/audit steps below still run; if the server
/// still holds something else, the original error is returned; if
/// the readback itself fails, the original error is returned and
/// the failure is logged, the mirror keeps the old target and the
/// next GET refreshes it from the server, so the disagreement stays
/// visible instead of silent. Ambiguous means the outcome is
/// unknown: a transport failure (`Unavailable`, response lost) or a
/// malformed HTTP-200 response (`Protocol`, the server may have
/// committed before the response broke). A definitive refusal, the
/// `notUpdated` Protocol from `set_catch_all`, is reconciled too,
/// harmlessly: the readback shows the old target still in place, so
/// the original error is returned unchanged, at the cost of one
/// extra read.
async fn apply_catch_all_on_server(
    admin: &AdminClient,
    domain: &str,
    target: Option<&str>,
) -> Result<CatchAllServerState, ApiError> {
    let info = admin
        .resolve_domain(domain)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    let previous_target = info.catch_all.clone();
    if let Err(e) = admin.set_catch_all(&info.id, target).await {
        if matches!(e, MailError::Unavailable(_) | MailError::Protocol(_)) {
            match admin.resolve_domain(domain).await {
                Ok(Some(current)) if current.catch_all.as_deref() == target => {}
                Ok(_) => return Err(e.into()),
                Err(read_err) => {
                    tracing::error!(
                        "set_catch_all: reconcile readback failed for domain {domain}: {read_err}"
                    );
                    return Err(e.into());
                }
            }
        } else {
            return Err(e.into());
        }
    }
    Ok(CatchAllServerState {
        domain_id: info.id,
        previous_target,
    })
}

/// Best-effort compensation for a failed mirror write: restores the
/// previous target on the server rather than leaving server and
/// mirror disagreeing. Failures are logged, never reported: the
/// mirror error is already the answer.
async fn restore_previous_catch_all(
    admin: &AdminClient,
    domain: &str,
    state: &CatchAllServerState,
) {
    if let Err(restore_err) = admin
        .set_catch_all(&state.domain_id, state.previous_target.as_deref())
        .await
    {
        tracing::error!(
            "set_catch_all: failed to restore previous catch-all for domain {domain}: {restore_err}"
        );
    }
}

/// Sets the catch-all target for a domain through the apply path:
/// the lock comes before the ownership check (a mailbox that
/// passes `can_manage_domain` could be unlinked before this PUT
/// takes the lock, and the PUT would then change a domain the
/// caller no longer owns), the server write lands first, the mirror
/// upsert second, a failed mirror write restores the previous
/// target, audit last. Returns the target the server now holds.
pub(crate) async fn set_catch_all(
    s: &AppState,
    u: &CurrentUser,
    admin: &AdminClient,
    domain: &str,
    target: Option<String>,
) -> Result<Option<String>, ApiError> {
    let _guard = s.organize_lock.lock().await;
    if !can_manage_domain(s, u, domain).await? {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let server = apply_catch_all_on_server(admin, domain, target.as_deref()).await?;
    if let Err(e) =
        mailbox::upsert_catch_all_mirror(&s.pool, domain, target.as_deref(), &iris_auth::now())
            .await
    {
        // The Stalwart change already landed: restore the previous
        // target rather than leaving server and mirror disagreeing.
        restore_previous_catch_all(admin, domain, &server).await;
        return Err(e.into());
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::CATCHALL_SET,
        Some("domain"),
        Some(domain),
        json!({"domain": domain, "target_address": target}),
        Some(&u.ip),
    )
    .await;
    Ok(target)
}
