//! The apply path (Pakem Finding 001, PR 1): the single way the
//! Mailbox context's rows change.
//!
//! Handlers validate input and render responses; they never issue
//! sqlx directly. Every Mailbox write runs through one of the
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
//! Pure-SQLite mutations would skip steps 3 and 5; the alias,
//! catch-all, and linked-mailbox writes here span SQLite and the
//! mail server, so they keep the full shape. `unlock` takes the
//! lock too: its mint, destroy of the old password, and upsert
//! must serialize, or two concurrent unlocks orphan a live
//! password (see `unlock_mailbox`). `organize_lock` is NOT removed:
//! a SQLite transaction cannot cover the mail-server write (see the
//! lock's comment in `main.rs`).
//!
//! The TempInbox orchestrators at the end of this file are the
//! pure-SQLite shape: snapshot, pure decide, one repository
//! transaction, no audit (temp inboxes were never audited).
//! `create_temp_inbox` is the one exception: it takes
//! `organize_lock`, because the limit counts are read outside the
//! insert transaction and check+insert must serialize (see its
//! comment). The capability check (`authorize_temp_inbox`) is the
//! one place the token is compared and the expiry flip and access
//! touch happen, so every temp endpoint shares it.
//!
//! The Sending orchestrators after them are the same pure-SQLite
//! shape, with two guards of their own that replace the lock: the
//! dispatch claim is one conditional UPDATE (see
//! `claim_pending_send`), and the transactional send runs its
//! insert, replay lookup, and quota count inside one
//! `BEGIN IMMEDIATE` transaction. No `organize_lock` is needed
//! here: nothing under it spans SQLite and the mail server in a
//! way a single statement or transaction cannot already guard.
//!
//! The Integration orchestrators at the end are the same
//! pure-SQLite shape: snapshot the registry, decide purely
//! (`validate_app`, `scope_allowed`), one repository transaction,
//! refresh the in-memory registry after commit, audit last (keys
//! only; app mutations were never audited). No `organize_lock`:
//! the write lock is `BEGIN IMMEDIATE` inside the repository, and
//! the mint's EXISTS guard closes the mint-vs-delete race the same
//! way. `refresh_registry` retries once and logs loudly; when it
//! still fails it answers 500 and the registry stays stale until
//! the next successful refresh or restart, because the database
//! write already committed.
//!
//! The Admin, Contacts, and Session orchestrators after them are
//! the same pure-SQLite shape (slice 7): snapshot, pure decide,
//! one repository call or transaction, audit last. Admin has no
//! aggregate struct (each write is one conditional statement,
//! atomic by itself); contacts is its own small aggregate; the
//! login transaction (`persist_login`) spans the user, mailbox,
//! and session rows in one tx, with the disabled check inside it.
//! The DMARC scan and the retention job have no orchestrator here:
//! their SQL moved to the repository, but the flows themselves
//! span JMAP and stay where they are (`dmarc::scan`,
//! `cleanup::once`).

use crate::{
    audit, mailbox_creds, organize, valid_message_id, ApiError, AppState, Creds, CurrentUser,
};
use axum::http::StatusCode;
use iris_auth as auth;
use iris_config::{
    is_admin_email,
    limits::{
        ACTIVE_PER_CLIENT, IP_CREATES_PER_HOUR, MAX_ALIASES_PER_USER, MAX_CONTACTS_PER_USER,
        MAX_FAILED_LOGINS, MAX_FAILED_LOGINS_PER_IP, MAX_FAILED_LOGINS_PER_IP_PER_MINUTE,
        MAX_FILTERS, MAX_FILTER_VALUE_CHARS, MAX_LABELS, SENDS_PER_HOUR,
    },
};
use iris_database::admin as admin_db;
use iris_database::contacts as contacts_db;
use iris_database::integration as integration_db;
use iris_database::mailbox::{self, AliasError, CreateLabel, FilterError, LabelError, MailAlias};
use iris_database::sending as sending_db;
use iris_database::session as session_db;
use iris_database::temp as temp_db;
use iris_mail::{
    admin::{AdminClient, DomainInfo, EmailAlias},
    MailError, CUSTOM_ROLE,
};
use serde_json::json;
use std::collections::HashMap;

use crate::compose::{self, ComposeBody};
use crate::contacts::Contact;
use crate::filters::{self, Rule};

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

/// Local parts that name a company function. Members may not claim
/// them as personal aliases; owner/admin may. A reserved prefix
/// counts with or without a separator, so `admin-team`,
/// `support.id`, `billing+2026` and `supportteam` are reserved too.
const RESERVED_ALIAS_LOCALS: &[&str] = &[
    "abuse",
    "admin",
    "administrator",
    "billing",
    "finance",
    "helpdesk",
    "hostmaster",
    "legal",
    "mailer-daemon",
    "no-reply",
    "noreply",
    "owner",
    "postmaster",
    "root",
    "security",
    "support",
    "system",
    "webmaster",
];

fn is_reserved_alias_local(local: &str) -> bool {
    let lower = local.to_lowercase();
    RESERVED_ALIAS_LOCALS.iter().any(|reserved| {
        // Exact, separator suffix (admin-team, support.id,
        // billing+2026, mailer-daemon-team, no-reply-x), or
        // no-separator suffix (supportteam). A reserved word only
        // counts at the start, so legit names that merely contain
        // it mid-word (mysupport, teamadmin) stay allowed.
        lower == *reserved
            || lower.strip_prefix(reserved).is_some_and(|rest| {
                rest.starts_with(['+', '.', '_', '-'])
                    || rest
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric())
            })
    })
}

/// Creates an alias on one of the caller's own mailboxes, through
/// the apply path: snapshot the aggregate under `organize_lock`,
/// decide purely, write the server first, mirror second, undo the
/// server change when the mirror write fails, audit last. The
/// mailbox need not be unlocked: the change is made with the admin
/// credential, never the mailbox's own.
///
/// `address` comes from the handler's validated, normalized input;
/// `local` and `domain` come from the plan, the single source of
/// truth for the split, so no second derivation can drift from it.
pub(crate) async fn create_alias(
    s: &AppState,
    u: &CurrentUser,
    admin: &AdminClient,
    mailbox_id: &str,
    address: &str,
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
    // Aliases are personal-mailbox only (Slice 3): an alias on a
    // shared group would be owned by its creator in the mirror,
    // invisible to other members, and orphaned when they leave.
    // Shared addresses are managed as shared mailboxes instead.
    if mb.is_shared() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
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
    // Authoritative local parts are company functions, not personal
    // aliases: a member claiming admin@ or billing@ impersonates the
    // function and receives its mail. Owner/admin may still create
    // them (that is how the function gets staffed).
    if !u.is_admin() && is_reserved_alias_local(&plan.local) {
        return Err(ApiError(StatusCode::FORBIDDEN, "alias_reserved"));
    }
    // The address is globally unique, so a mirror row on any other
    // mailbox refuses the create before any server write.
    if mailbox::is_address_taken(&s.pool, address).await? {
        return Err(ApiError(StatusCode::CONFLICT, "alias_taken"));
    }
    // Save, external first.
    let (domain_info, aliases, server_changed) =
        ensure_alias_on_server(admin, &mb.account_id, &plan.local, &plan.domain).await?;
    let enabled = reconcile_server_alias(&aliases, &plan.local, &domain_info.id)?;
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
            undo_alias_on_server(admin, &mb.account_id, &plan.local, &domain_info.id).await;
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
    if row.user_id != u.user_id && !u.is_admin() {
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

/// True when the caller may manage `domain`'s catch-all. Catch-all
/// intercepts mail for the whole domain, so it is an owner/admin
/// power only. Owning a mailbox on the domain is not enough: in the
/// company model every member has one, and the old mailbox check
/// let any member take over the domain's catch-all.
pub(crate) async fn can_manage_domain(
    _s: &AppState,
    u: &CurrentUser,
    _domain: &str,
) -> Result<bool, ApiError> {
    Ok(u.is_admin())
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

/// Rate limit for mailbox credential checks (link and unlock),
/// mirroring login: failed attempts count against the target
/// account, the calling user, and the caller IP, in the same
/// `rate_limit_events` table and with the same caps as login.
/// Link and unlock share one bucket per target: both verify the
/// same password, so separate buckets would double the guesses.
/// Admission reserves a slot in every bucket before the JMAP
/// check, so concurrent attempts against distinct targets cannot
/// all spend the same shared user or IP allowance.
fn mailbox_credential_subjects(u: &CurrentUser, email: &str) -> [String; 3] {
    [
        auth::hash_token(&format!("mailbox-cred:{email}")),
        auth::hash_token(&format!("mailbox-cred-user:{}", u.user_id)),
        auth::hash_token(&format!("mailbox-cred-ip:{}", u.ip)),
    ]
}

/// In-flight credential attempts per rate-limit subject, in this
/// process (the same scope as the per-target credential lock).
/// A reservation counts against the failure caps from admission
/// until the outcome is recorded, so the shared user and IP
/// budgets stay exact while link and unlock serialize per target
/// instead of globally.
fn credential_attempt_reservations() -> &'static std::sync::Mutex<HashMap<String, i64>> {
    use std::sync::OnceLock;
    static RESERVATIONS: OnceLock<std::sync::Mutex<HashMap<String, i64>>> = OnceLock::new();
    RESERVATIONS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Decide admission and reserve in one step. `checks` holds
/// (subject index, recorded failures, cap) per bucket; the IP
/// subject appears twice (15-minute and 1-minute caps) but is
/// reserved once. Nothing is reserved when any bucket is full.
fn try_reserve_credential_attempt(
    map: &mut HashMap<String, i64>,
    subjects: &[String; 3],
    checks: &[(usize, i64, i64)],
) -> bool {
    let full = checks.iter().any(|(index, failures, cap)| {
        failures + map.get(&subjects[*index]).copied().unwrap_or(0) >= *cap
    });
    if full {
        return false;
    }
    for subject in subjects {
        *map.entry(subject.clone()).or_insert(0) += 1;
    }
    true
}

fn release_credential_attempt(map: &mut HashMap<String, i64>, subjects: &[String; 3]) {
    for subject in subjects {
        if let Some(count) = map.get_mut(subject) {
            *count -= 1;
            if *count <= 0 {
                map.remove(subject);
            }
        }
    }
}

/// One admitted credential attempt. Dropping releases the
/// reservation: on an auth failure the caller records the failure
/// first, so the recorded count takes over from the reservation
/// with no gap; on success or a non-auth error the slot frees.
struct CredentialAttemptReservation {
    subjects: [String; 3],
}

impl Drop for CredentialAttemptReservation {
    fn drop(&mut self) {
        let mut map = credential_attempt_reservations()
            .lock()
            .expect("credential reservation map");
        release_credential_attempt(&mut map, &self.subjects);
    }
}

/// Admit one credential attempt against the target, user, and IP
/// failure budgets, reserving its slot before any JMAP I/O. The
/// admission lock covers only the counts plus reservation, never
/// the verification itself.
async fn reserve_mailbox_credential_attempt(
    s: &AppState,
    u: &CurrentUser,
    email: &str,
) -> Result<CredentialAttemptReservation, ApiError> {
    use std::sync::OnceLock;
    static ADMISSION: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    let _admission = ADMISSION
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let subjects = mailbox_credential_subjects(u, email);
    let caps = [
        MAX_FAILED_LOGINS,
        MAX_FAILED_LOGINS,
        MAX_FAILED_LOGINS_PER_IP,
    ];
    let since = (chrono::Utc::now() - chrono::Duration::minutes(15)).to_rfc3339();
    let mut checks: Vec<(usize, i64, i64)> = Vec::new();
    for (index, (subject, cap)) in subjects.iter().zip(caps).enumerate() {
        let failures: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM rate_limit_events \
             WHERE subject_hash=? AND action='mailbox_cred' \
             AND outcome='blocked' AND occurred_at>?",
        )
        .bind(subject)
        .bind(&since)
        .fetch_one(&s.pool)
        .await?;
        checks.push((index, failures, cap));
    }
    // Burst bucket, same shape as login: at most 5 failures per
    // minute per IP.
    let since_minute = (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
    let ip_failures_minute: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM rate_limit_events \
         WHERE subject_hash=? AND action='mailbox_cred' \
         AND outcome='blocked' AND occurred_at>?",
    )
    .bind(&subjects[2])
    .bind(&since_minute)
    .fetch_one(&s.pool)
    .await?;
    checks.push((2, ip_failures_minute, MAX_FAILED_LOGINS_PER_IP_PER_MINUTE));
    let reserved = {
        let mut map = credential_attempt_reservations()
            .lock()
            .expect("credential reservation map");
        try_reserve_credential_attempt(&mut map, &subjects, &checks)
    };
    if !reserved {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"));
    }
    Ok(CredentialAttemptReservation { subjects })
}

async fn record_mailbox_credential_failure(s: &AppState, u: &CurrentUser, email: &str) {
    // All buckets in one transaction: a partial write would leave
    // some buckets uncounted, and a swallowed error fails the rate
    // limit open. Log loudly instead of discarding.
    let recorded = async {
        let mut tx = s.pool.begin().await?;
        for subject in mailbox_credential_subjects(u, email) {
            sqlx::query(
                "INSERT INTO rate_limit_events (id,subject_hash,action,occurred_at,outcome) \
                 VALUES (?,?,'mailbox_cred',?,'blocked')",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&subject)
            .bind(auth::now())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await
    }
    .await;
    if let Err(e) = recorded {
        tracing::error!(error = %e, "rate limit failure recording failed; buckets uncounted");
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::LOGIN_FAILURE,
        Some("mailbox"),
        None,
        json!({ "target_email": email }),
        Some(&u.ip),
    )
    .await;
}

/// Verify credentials with a real JMAP login under the rate limit
/// above. A wrong password answers 401 and records a failure in
/// every bucket, exactly like login. Returns the account id.
async fn verify_mailbox_credentials(
    s: &AppState,
    u: &CurrentUser,
    email: &str,
    password: &str,
) -> Result<String, ApiError> {
    let reservation = reserve_mailbox_credential_attempt(s, u, email).await?;
    match s.jmap.login(email, password).await {
        Ok(account_id) => {
            drop(reservation);
            Ok(account_id)
        }
        Err(iris_mail::MailError::Auth) => {
            record_mailbox_credential_failure(s, u, email).await;
            drop(reservation);
            Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_credentials"))
        }
        Err(e) => {
            drop(reservation);
            Err(e.into())
        }
    }
}

/// Mint a per-session app password for a verified account.
/// Returns (credential id, app secret).
async fn mint_app_password(
    s: &AppState,
    email: &str,
    password: &str,
) -> Result<(String, String), ApiError> {
    let expiry = auth::expiry_at();
    let minted = s
        .jmap
        .create_app_password(
            email,
            password,
            "IRIS web session",
            &expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )
        .await?;
    Ok(minted)
}

/// Best-effort compensation for a minted app password whose mirror
/// write never landed: destroy it on the server so no live password
/// is left without its IRIS rows. Failures are logged, never
/// reported: the mirror error is already the answer.
async fn destroy_minted(s: &AppState, email: &str, app_secret: &str, cred_id: &str) {
    let _ = s
        .jmap
        .destroy_app_password(email, app_secret, cred_id)
        .await;
}

/// What a successful link leaves behind: the new mailbox id and
/// address, for the response.
pub(crate) struct LinkedMailbox {
    pub id: String,
    pub email: String,
}

/// Per-target locks for mailbox credential work (L19), two
/// namespaced domains in one registry:
///
/// * `mailbox:{user_id}:{mailbox_id}` serializes unlock and
///   unlink of one mailbox for one user.
/// * `address:{normalized_email}` serializes every operation
///   that creates or deletes the mailbox row for an address,
///   across all users: link, unlink, and shared-mailbox
///   create. The duplicate invariant is global per email
///   (`UNIQUE(email_address)`, one address belongs to one
///   user), so keying link by user let two users link the
///   same address concurrently and race the taken check, the
///   mint, and an unlink of that address.
///
/// Lock ordering, the only order any path takes them in:
/// `organize_lock`, then the per-mailbox credential lock,
/// then the per-address lock. Link takes the address lock
/// alone and never takes organize or credential while holding
/// it, so no cycle exists: unlink/create hold organize (and
/// unlink the credential lock) while waiting on an address a
/// link holds, and that link needs nothing they hold. Idle
/// entries are removed when the last guard drops, so distinct
/// nonexistent targets cannot grow the registry without
/// bound.
fn credential_locks(
) -> &'static std::sync::Mutex<HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>> {
    use std::sync::OnceLock;
    static LOCKS: OnceLock<
        std::sync::Mutex<HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    > = OnceLock::new();
    LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

pub(crate) struct MailboxCredentialGuard {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    key: String,
}

impl Drop for MailboxCredentialGuard {
    fn drop(&mut self) {
        let mut map = credential_locks().lock().expect("credential lock map");
        // The map and this guard hold the only references when no
        // waiter has cloned the lock. A waiter keeps the count
        // above two, and its own drop removes the entry instead.
        // The map lock makes check-and-remove atomic against a
        // new caller cloning the entry.
        if let Some(lock) = map.get(&self.key) {
            if std::sync::Arc::strong_count(lock) <= 2 {
                map.remove(&self.key);
            }
        }
    }
}

async fn credential_lock(key: String) -> MailboxCredentialGuard {
    let lock = {
        let mut map = credential_locks().lock().expect("credential lock map");
        map.entry(key.clone())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let guard = lock.lock_owned().await;
    MailboxCredentialGuard { _guard: guard, key }
}

/// Per-mailbox credential lock: unlock and unlink of one
/// mailbox for one user serialize on this key.
async fn mailbox_credential_lock(user_id: &str, mailbox_id: &str) -> MailboxCredentialGuard {
    credential_lock(format!("mailbox:{user_id}:{mailbox_id}")).await
}

/// Per-address lock, global across users: link, unlink, and
/// shared-mailbox create for the same normalized address
/// serialize on this key. Normalization happens here so no
/// caller can split the domain with case or padding.
pub(crate) async fn mailbox_address_lock(email: &str) -> MailboxCredentialGuard {
    credential_lock(format!("address:{}", email.trim().to_lowercase())).await
}

#[cfg(test)]
fn credential_lock_registered(key: &str) -> bool {
    credential_locks()
        .lock()
        .expect("credential lock map")
        .contains_key(key)
}

/// Links a mail-server account to this login, through the apply
/// path: under the global per-address lock, refuse an address
/// already linked to anyone (409), verify the credentials and
/// mint a per-session app
/// password on the server, mirror the mailbox row and the sealed
/// credential in one repository transaction, destroy the minted
/// credential when the mirror write fails, audit last.
///
/// The lock is keyed by the normalized address alone, not by
/// user: the duplicate invariant is global, so two users
/// linking the same address, a link racing an unlink of that
/// address, and a link racing a shared-mailbox create all
/// serialize. The second link then sees the address taken and
/// refuses before any mint; a link behind an unlink sees the
/// row gone and proceeds. Link takes no `organize_lock` and no
/// per-mailbox credential lock while holding the address lock
/// (see the ordering note on the registry), so it cannot
/// deadlock against unlink. The `UNIQUE(email_address)`
/// constraint stays the backstop. `email` comes from the
/// handler normalized (trimmed, lowercased) and validated; the
/// lock normalizes again. The JMAP calls under the lock are
/// bounded: `JmapClient` carries a 15s request timeout, so a
/// hung server stalls other work on this one address for at
/// most ~30s, not organize work for everyone.
pub(crate) async fn link_mailbox(
    s: &AppState,
    u: &CurrentUser,
    email: &str,
    password: &str,
) -> Result<LinkedMailbox, ApiError> {
    let _guard = mailbox_address_lock(email).await;
    // Verify first, duplicate check second: answering 409 before
    // the password check told any caller which addresses are
    // already linked. A wrong password now answers the same 401
    // whether the address is taken or not, and the failure counts
    // against the rate limit. The mint still runs after the
    // duplicate check, so a refused link leaves no credential.
    let account_id = verify_mailbox_credentials(s, u, email, password).await?;
    if mailbox::is_mailbox_address_taken(&s.pool, email).await? {
        return Err(ApiError(StatusCode::CONFLICT, "mailbox_already_linked"));
    }
    let (cred_id, app_secret) = mint_app_password(s, email, password).await?;
    let now = auth::now();
    let mailbox_id = uuid::Uuid::new_v4().to_string();
    let mirror = mailbox::LinkedMailboxMirror {
        mailbox_id: mailbox_id.clone(),
        user_id: u.user_id.clone(),
        email: email.to_string(),
        account_id,
        session_id: u.session_id.clone(),
        sealed_credential: auth::seal(&s.config.session_secret, &u.session_token, &app_secret),
        credential_id: cred_id.clone(),
        created_at: now,
    };
    if let Err(e) = mailbox::insert_linked_mailbox_mirror(&s.pool, &mirror).await {
        destroy_minted(s, email, &app_secret, &cred_id).await;
        return Err(match e {
            sqlx::Error::Database(ref d) if d.is_unique_violation() => {
                ApiError(StatusCode::CONFLICT, "mailbox_already_linked")
            }
            e => ApiError::from(e),
        });
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::MAILBOX_LINK,
        Some("mailbox"),
        Some(&mailbox_id),
        json!({"email": email}),
        Some(&u.ip),
    )
    .await;
    Ok(LinkedMailbox {
        id: mailbox_id,
        email: email.to_string(),
    })
}

/// Unlocks a linked mailbox for this session, through the apply
/// path: under the per-mailbox credential lock, snapshot the
/// aggregate the caller
/// owns (404 otherwise), refuse the primary (409) and an empty
/// password (400), verify the password and mint a fresh app
/// password, destroy the previous one first, store the new sealed
/// credential, destroy the minted one when the store fails, audit
/// last.
///
/// The lock serializes the whole rotation: mint, destroy of the
/// old password, and upsert. Without it two concurrent unlocks
/// both mint and both read the old row, and the loser's upsert
/// leaves the winner's app password live on the server with no
/// IRIS row pointing at it. A stored credential that no longer
/// opens is refused outright instead of overwritten: overwriting
/// its id would orphan the live password with no way to destroy
/// it. The mint runs under the lock like link, bounded by the
/// JMAP client's 15s request timeout. Unlock takes no address
/// lock: it neither creates nor deletes the address row, and a
/// concurrent link of the same address still hits the taken
/// check against the existing row and refuses before minting.
/// Unlink takes this same per-mailbox key, so unlock and
/// unlink of one mailbox serialize.
pub(crate) async fn unlock_mailbox(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    password: &str,
) -> Result<(), ApiError> {
    let _guard = mailbox_credential_lock(&u.user_id, mailbox_id).await;
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    // A shared mailbox has no password to unlock with: the
    // member's own login already opens it (Slice 3).
    if mb.is_shared() {
        return Err(ApiError(StatusCode::CONFLICT, "already_unlocked"));
    }
    if mb.email == u.email {
        return Err(ApiError(StatusCode::CONFLICT, "already_unlocked"));
    }
    if password.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    // The previous credential must still open: if the sealed value
    // no longer opens (a rotated session secret, a corrupt row),
    // its live password cannot be destroyed, so refusing before
    // any mint is the only safe answer.
    let old = mailbox::load_session_credential(&s.pool, &u.session_id, mailbox_id).await?;
    let old_pass = match &old {
        Some((sealed, _)) => match auth::open(&s.config.session_secret, &u.session_token, sealed) {
            Some(pass) => Some(pass),
            None => {
                return Err(ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                ));
            }
        },
        None => None,
    };
    verify_mailbox_credentials(s, u, &mb.email, password).await?;
    let (cred_id, app_secret) = mint_app_password(s, &mb.email, password).await?;
    if let (Some((_, old_id)), Some(old_pass)) = (&old, &old_pass) {
        let _ = s
            .jmap
            .destroy_app_password(&mb.email, old_pass, old_id)
            .await;
    }
    if let Err(e) = mailbox::upsert_session_credential(
        &s.pool,
        &u.session_id,
        mailbox_id,
        &auth::seal(&s.config.session_secret, &u.session_token, &app_secret),
        &cred_id,
        &auth::now(),
    )
    .await
    {
        let _ = s
            .jmap
            .destroy_app_password(&mb.email, &app_secret, &cred_id)
            .await;
        return Err(e.into());
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::MAILBOX_UNLOCK,
        Some("mailbox"),
        Some(mailbox_id),
        json!({"email": mb.email}),
        Some(&u.ip),
    )
    .await;
    Ok(())
}

/// Unlinks a linked mailbox, through the apply path: under
/// `organize_lock`, the same per-mailbox credential lock
/// unlock takes, and the global per-address lock for the
/// mailbox's address, snapshot the aggregate the caller owns (404
/// otherwise), refuse the primary and any mailbox that still owns
/// aliases (409, decided purely from the snapshot), destroy this
/// session's server-side app password (best effort), delete the
/// mailbox and every IRIS row it owns in one repository
/// transaction, audit last.
///
/// `organize_lock` is taken before the snapshot: a
/// `create_alias` that
/// waited behind it sees the mailbox gone afterwards and fails to
/// find it, and an alias created before the lock lands in the
/// snapshot and refuses the unlink. The address lock is taken
/// after the snapshot and its refusals (the email is only known
/// from the loaded row), in the documented order organize,
/// credential, address, and held through the delete: a link of
/// the same address either runs first and refuses as taken
/// against the still-present row, or waits and then links the
/// freed address. The snapshot cannot go stale while waiting:
/// alias writes need organize, unlock needs the credential
/// lock, and grants need organize, all held here. The
/// credential destroy runs
/// before the delete, as before: the sealed row survives a failed
/// delete, so the unlink can be retried and the destroy repeated
/// harmlessly.
pub(crate) async fn unlink_mailbox(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
) -> Result<(), ApiError> {
    let _organize_guard = s.organize_lock.lock().await;
    // Same lock as unlock, held through credential cleanup and
    // mirror deletion: a concurrent unlock cannot mint a
    // replacement credential whose reference unlink then deletes
    // without a revocation attempt.
    let _credential_guard = mailbox_credential_lock(&u.user_id, mailbox_id).await;
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    // Unlink deletes the mailbox mirror and its rows: personal
    // linked mailboxes only. A member must never unlink a shared
    // mailbox out from under the team (Slice 3); leaving a shared
    // mailbox is an admin revoke.
    if mb.is_shared() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    if mb.email == u.email {
        return Err(ApiError(StatusCode::CONFLICT, "cannot_unlink_primary"));
    }
    if !mb.aliases.is_empty() {
        return Err(ApiError(StatusCode::CONFLICT, "mailbox_has_aliases"));
    }
    // Serialize against link/create of this address through
    // the delete below. Taken last, per the ordering note on
    // the lock registry; link holds only this lock, so waiting
    // here cannot deadlock.
    let _address_guard = mailbox_address_lock(&mb.email).await;
    // Agent keys bound to this mailbox hold dedicated app
    // passwords on the mail server. Deleting the mirror would
    // orphan a live credential, so unlink refuses while any
    // key credential is undestroyed (revoke the keys first;
    // the owner list sweeps the destroy). Rows whose credential
    // is verified destroyed are removed here so the RESTRICT
    // foreign key lets the mirror delete proceed. Create and
    // rotate insert under this same organize_lock (the mint
    // itself runs outside it and rechecks the binding inside
    // the insert transaction), so no key row can land between
    // this check and the delete.
    let live_agent_credentials: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agent_keys \
         WHERE mailbox_id=? AND credential_destroyed_at IS NULL",
    )
    .bind(mailbox_id)
    .fetch_one(&s.pool)
    .await?;
    if live_agent_credentials > 0 {
        return Err(ApiError(StatusCode::CONFLICT, "mailbox_has_agent_keys"));
    }
    sqlx::query(
        "DELETE FROM agent_keys \
         WHERE mailbox_id=? AND credential_destroyed_at IS NOT NULL",
    )
    .bind(mailbox_id)
    .execute(&s.pool)
    .await?;
    // Destroy this session's app password for the mailbox (best effort):
    // the row delete below removes the sealed copies for every session,
    // but only the current session can still open its own.
    let own_cred: Option<String> =
        mailbox::load_session_credential(&s.pool, &u.session_id, mailbox_id)
            .await?
            .map(|(_, cred_id)| cred_id);
    if let (Some(creds), Some(cred_id)) = (u.creds_for(mailbox_id), own_cred) {
        let _ = s
            .jmap
            .destroy_app_password(&mb.email, &creds.pass, &cred_id)
            .await;
    }
    mailbox::delete_linked_mailbox_mirror(&s.pool, &u.user_id, mailbox_id).await?;
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::MAILBOX_UNLINK,
        Some("mailbox"),
        Some(mailbox_id),
        json!({"email": mb.email}),
        Some(&u.ip),
    )
    .await;
    Ok(())
}

/// Creates a label on one of the caller's own mailboxes, through
/// the apply path: snapshot the aggregate the caller owns (404
/// otherwise), clean the name (400), decide purely (a name that
/// already exists is an idempotent success, the cap refuses 409),
/// write the row through the repository's atomic cap statement.
/// The name is cleaned after the snapshot, so a bad name on
/// someone else's mailbox answers 404, as the handler did before.
/// No lock: the single statement is the guard, exactly as before,
/// so a label create never blocks organize work. No audit: labels
/// were never audited. Returns the cleaned name, for the response.
pub(crate) async fn create_label(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    name: &str,
) -> Result<String, ApiError> {
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !mb.can_write() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let name = organize::clean_label(name)?;
    match mb
        .plan_create_label(&name, MAX_LABELS)
        .map_err(|e| match e {
            LabelError::TooManyLabels => ApiError(StatusCode::CONFLICT, "too_many_labels"),
        })? {
        CreateLabel::AlreadyExists => return Ok(name),
        CreateLabel::New => {}
    }
    let rows = mailbox::insert_label(&s.pool, mailbox_id, &name, MAX_LABELS, &auth::now()).await?;
    if rows == 0 {
        // The atomic insert refused: either a concurrent create won
        // the name (idempotent success) or the cap was hit first.
        if mailbox::label_exists(&s.pool, mailbox_id, &name).await? {
            return Ok(name);
        }
        return Err(ApiError(StatusCode::CONFLICT, "too_many_labels"));
    }
    Ok(name)
}

/// Deletes a label on one of the caller's own mailboxes, through
/// the apply path: under `organize_lock`, snapshot the aggregate
/// the caller owns (404 otherwise), clean the name (400), refuse
/// a label a filter still uses (409, decided purely from the
/// snapshot), clear the keyword from the messages that carry it,
/// delete the row, audit: none (labels were never audited). The
/// name is cleaned after the snapshot, so a bad name on someone
/// else's mailbox answers 404, as the handler did before.
///
/// The lock is taken before the snapshot: a filter created between
/// the in-use check and the delete would otherwise keep pointing
/// at a label that no longer exists. The keyword clear runs before
/// the row delete, as before: a failed delete leaves the row in
/// place, so the delete can be retried and the clear repeated
/// harmlessly. There is no faithful restore for a cleared keyword
/// (the server does not say which messages carried it), so a
/// failed mirror delete only logs: the row survives, the next
/// delete attempt re-clears and deletes.
pub(crate) async fn delete_label(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    name: &str,
) -> Result<(), ApiError> {
    let _guard = s.organize_lock.lock().await;
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !mb.can_write() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let name = organize::clean_label(name)?;
    let creds = mailbox_creds(u, mailbox_id)?;
    if mb.find_label(&name).is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    if mb.label_in_use(&name) {
        return Err(ApiError(StatusCode::CONFLICT, "label_in_use_by_filter"));
    }
    s.jmap
        .clear_keyword(&creds.user, &creds.pass, &mb.account_id, &name)
        .await?;
    if let Err(e) = mailbox::delete_label(&s.pool, mailbox_id, &name).await {
        tracing::error!(
            "delete_label: mirror delete failed for mailbox {mailbox_id} label {name}: {e}"
        );
        return Err(e.into());
    }
    Ok(())
}

/// The mailbox's rules as the API type, for the Sieve build: the
/// repository's `Filter` is the same shape without `created_at`.
fn rules_as_api(filters: &[mailbox::Filter]) -> Vec<Rule> {
    filters.iter().map(Rule::from).collect()
}

/// Installs the Sieve script built from `rules` (or removes the
/// script when there are none) on the mail server.
async fn install_filter_script(
    s: &AppState,
    creds: &crate::Creds,
    account: &str,
    rules: &[Rule],
    folder_names: &HashMap<String, String>,
) -> Result<(), ApiError> {
    let script = filters::sieve_script(rules, folder_names);
    s.jmap
        .put_filter_script(&creds.user, &creds.pass, account, script.as_deref())
        .await?;
    Ok(())
}

/// Best-effort restore of the previous script after a failed mirror
/// write: reinstalls the script the snapshot's rules build, so the
/// running script still matches the stored rules. Failures are
/// logged, never reported: the mirror error is already the answer.
/// If the process dies between install and mirror, or the restore
/// itself fails, the next filter change rebuilds from the stored
/// rules and installs, which heals the disagreement.
async fn restore_filter_script(
    s: &AppState,
    creds: &crate::Creds,
    account: &str,
    rules: &[Rule],
    folder_names: &HashMap<String, String>,
) {
    if let Err(restore_err) = install_filter_script(s, creds, account, rules, folder_names).await {
        tracing::error!(
            "filter: failed to restore previous Sieve script for account {account}: {} {}",
            restore_err.0,
            restore_err.1
        );
    }
}

/// Creates a filter rule on one of the caller's own mailboxes,
/// through the apply path: under `organize_lock`, snapshot the
/// aggregate the caller owns (404 otherwise), decide purely
/// (field, value, action, label target), validate the move target
/// against the server's folder list when the rule moves mail
/// (400), refuse at the cap (409), install the rebuilt Sieve
/// script first, write the mirror row second, restore the
/// previous script when the mirror write fails, audit: none
/// (filters were never audited). The checks run in the order the
/// handler has always answered them: bad shape first, bad folder
/// second, cap last.
///
/// `field`, `value`, and `target` arrive normalized by the handler
/// (value trimmed, a label target cleaned, a star/read target
/// dropped). Returns the created rule, for the response.
pub(crate) async fn create_filter(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    field: &str,
    value: &str,
    action: &str,
    target: Option<String>,
) -> Result<Rule, ApiError> {
    let _guard = s.organize_lock.lock().await;
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !mb.can_write() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let creds = mailbox_creds(u, mailbox_id)?;
    mb.plan_create_filter(
        field,
        value,
        action,
        target.as_deref(),
        MAX_FILTER_VALUE_CHARS as i64,
    )
    .map_err(|e| match e {
        FilterError::InvalidFilter => ApiError(StatusCode::BAD_REQUEST, "invalid_filter"),
        FilterError::UnknownLabel => ApiError(StatusCode::NOT_FOUND, "unknown_label"),
        FilterError::TooManyFilters => ApiError(StatusCode::CONFLICT, "too_many_filters"),
    })?;
    // The move target is server state: validate it against the
    // folder list after the pure decision, so a bad field still
    // beats a bad folder, and an invalid folder still beats the
    // cap, as the handler did before.
    let mut folders: Option<Vec<iris_mail::Folder>> = None;
    if action == "move" {
        let list = s
            .jmap
            .folders(&creds.user, &creds.pass, &mb.account_id)
            .await?;
        let Some(id) = target.as_deref() else {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_folder"));
        };
        if !valid_message_id(id)
            || !list
                .iter()
                .any(|f| f.id == id && ["archive", "trash", CUSTOM_ROLE].contains(&f.role.as_str()))
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_folder"));
        }
        folders = Some(list);
    }
    if let Err(FilterError::TooManyFilters) = mb.check_filter_cap(MAX_FILTERS) {
        return Err(ApiError(StatusCode::CONFLICT, "too_many_filters"));
    }
    let now = auth::now();
    let new_rule = mailbox::Filter {
        id: uuid::Uuid::new_v4().to_string(),
        field: field.to_string(),
        value: value.to_string(),
        action: action.to_string(),
        target: target.clone(),
        created_at: now,
    };
    // The script is built from the merged rule set (snapshot plus
    // the new rule); the folder names come from the list read above
    // when the rule moves mail, or a fresh read when an older move
    // rule needs its name.
    let mut merged = rules_as_api(&mb.filters);
    merged.push(Rule::from(&new_rule));
    let folder_names: HashMap<String, String> = match folders {
        Some(list) => list.into_iter().map(|f| (f.id, f.name)).collect(),
        None => {
            if merged.iter().any(|r| r.action == "move") {
                s.jmap
                    .folders(&creds.user, &creds.pass, &mb.account_id)
                    .await?
                    .into_iter()
                    .map(|f| (f.id, f.name))
                    .collect()
            } else {
                HashMap::new()
            }
        }
    };
    // Save, external first: the new script must install before the
    // rule is stored, or the stored rules and the running script
    // disagree.
    install_filter_script(s, creds, &mb.account_id, &merged, &folder_names).await?;
    let old_rules = rules_as_api(&mb.filters);
    let rows = mailbox::insert_filter(&s.pool, mailbox_id, &new_rule, MAX_FILTERS).await;
    match rows {
        Ok(1) => Ok(Rule::from(&new_rule)),
        Ok(_) => {
            // The atomic cap statement refused: the installed script
            // holds a rule that is not stored, so restore the old one.
            restore_filter_script(s, creds, &mb.account_id, &old_rules, &folder_names).await;
            Err(ApiError(StatusCode::CONFLICT, "too_many_filters"))
        }
        Err(e) => {
            restore_filter_script(s, creds, &mb.account_id, &old_rules, &folder_names).await;
            Err(e.into())
        }
    }
}

/// Deletes a filter rule on one of the caller's own mailboxes,
/// through the apply path: under `organize_lock`, snapshot the
/// aggregate the caller owns (404 otherwise), refuse a missing rule
/// (404), install the rebuilt Sieve script first, delete the mirror
/// row second, restore the previous script when the mirror delete
/// fails, audit: none (filters were never audited).
pub(crate) async fn delete_filter(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    filter_id: &str,
) -> Result<(), ApiError> {
    let _guard = s.organize_lock.lock().await;
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !mb.can_write() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let creds = mailbox_creds(u, mailbox_id)?;
    if mb.find_filter(filter_id).is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    // The folder names come from the server when any stored rule
    // moves mail: the new script and the restore script both need
    // them.
    let folder_names: HashMap<String, String> = if mb.filters.iter().any(|r| r.action == "move") {
        s.jmap
            .folders(&creds.user, &creds.pass, &mb.account_id)
            .await?
            .into_iter()
            .map(|f| (f.id, f.name))
            .collect()
    } else {
        HashMap::new()
    };
    let old_rules = rules_as_api(&mb.filters);
    let mut remaining = old_rules.clone();
    remaining.retain(|r| r.id != filter_id);
    install_filter_script(s, creds, &mb.account_id, &remaining, &folder_names).await?;
    if let Err(e) = mailbox::delete_filter(&s.pool, filter_id).await {
        restore_filter_script(s, creds, &mb.account_id, &old_rules, &folder_names).await;
        return Err(e.into());
    }
    Ok(())
}

/// Sets the signature of one of the caller's own mailboxes, through
/// the apply path: snapshot the aggregate the caller owns (404
/// otherwise), derive the missing form purely (the sanitize and
/// derive are pure text transforms), write the row in one
/// repository statement (upsert, or delete when both forms are
/// empty), audit last. No lock: a pure-SQLite write, the single
/// statement is the guard, exactly as before.
pub(crate) async fn set_signature(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    text: &str,
    html: &str,
) -> Result<crate::signatures::SignatureBody, ApiError> {
    let mb = mailbox::load_mailbox_for_user(&s.pool, mailbox_id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if !mb.can_write() {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let (text, html) = crate::signatures::derive_forms(text, html);
    let cleared = text.is_empty() && html.trim().is_empty();
    if cleared {
        mailbox::delete_signature(&s.pool, &u.user_id, mailbox_id).await?;
    } else {
        mailbox::upsert_signature(&s.pool, &u.user_id, mailbox_id, &text, &html, &auth::now())
            .await?;
    }
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::SIGNATURE_SAVE,
        Some("mailbox"),
        Some(mailbox_id),
        json!({"mailbox_id": mailbox_id, "cleared": cleared}),
        Some(&u.ip),
    )
    .await;
    Ok(crate::signatures::SignatureBody { text, html })
}

// ----- temp inboxes (slice 4) -----

/// What a temp-inbox create leaves behind, for the response.
pub(crate) struct CreatedTempInbox {
    pub id: String,
    pub address: String,
    pub access_token: String,
    pub created_at: String,
    pub expires_at: String,
    pub expires_in_seconds: i64,
}

/// Input a temp-inbox create needs beyond the clock. The handler
/// derives these (client cookie, client IP, random local part,
/// token); the orchestrator only decides and saves. All timestamps
/// are seconds-precision RFC3339 UTC, the format `temp::ts`
/// produces and the table stores.
pub(crate) struct NewTempInbox<'a> {
    pub id: &'a str,
    pub address: &'a str,
    pub token: &'a str,
    pub ip_subject: &'a str,
    pub client_subject: &'a str,
    pub created_at: &'a str,
    pub expires_at: &'a str,
    pub expires_in_seconds: i64,
    pub ip_window_start: &'a str,
    pub client_window_start: &'a str,
}

/// Creates a temporary inbox, through the apply path: read both
/// recent-creation counts, decide the limit purely (IP first, as
/// the handler has always answered it), save the inbox row and the
/// two "allowed" rate-limit events in one repository transaction,
/// audit: none (temp inboxes were never audited). No lock: a
/// pure-SQLite write, the transaction is the guard. A blocked
/// attempt still logs its "blocked" event, as before, then answers
/// 429. Only the token's hash is stored; the raw token is returned
/// once, for the response.
pub(crate) async fn create_temp_inbox(
    s: &AppState,
    input: &NewTempInbox<'_>,
) -> Result<CreatedTempInbox, ApiError> {
    // The two counts and the insert must serialize: without the lock,
    // two concurrent creates can both read a count below the limit and
    // both land, overshooting the quota. Same pattern as link_mailbox
    // (check under lock + the insert in one transaction). No external
    // I/O happens under this lock, only two indexed COUNTs and one
    // insert, so the hold is short.
    let _guard = s.organize_lock.lock().await;
    // Both counts are read up front so the limit decision is one
    // pure function. Reading the client count on an IP-blocked
    // request costs one extra indexed COUNT and writes nothing.
    let ip_count =
        temp_db::count_temp_creates(&s.pool, input.ip_subject, input.ip_window_start).await?;
    let client_count =
        temp_db::count_temp_creates(&s.pool, input.client_subject, input.client_window_start)
            .await?;
    if let Err(limit) = temp_db::check_temp_create_limits(
        ip_count,
        client_count,
        IP_CREATES_PER_HOUR,
        ACTIVE_PER_CLIENT,
    ) {
        let (subject, code) = match limit {
            temp_db::TempCreateLimit::RateLimited => (input.ip_subject, "rate_limited"),
            temp_db::TempCreateLimit::QuotaExceeded => (input.client_subject, "quota_exceeded"),
        };
        let event_id = uuid::Uuid::new_v4().to_string();
        temp_db::log_temp_create(&s.pool, &event_id, subject, input.created_at, "blocked").await?;
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, code));
    }
    let inbox = temp_db::TempInbox {
        id: input.id.to_string(),
        address: input.address.to_string(),
        access_token_hash: auth::hash_token(input.token),
        status: "active".to_string(),
        created_at: input.created_at.to_string(),
        expires_at: input.expires_at.to_string(),
        last_accessed_at: None,
        extensions: 0,
        created_ip_hash: Some(input.ip_subject.to_string()),
    };
    let ip_event_id = uuid::Uuid::new_v4().to_string();
    let client_event_id = uuid::Uuid::new_v4().to_string();
    let create = temp_db::TempInboxCreate {
        inbox: &inbox,
        ip_subject_hash: input.ip_subject,
        client_subject_hash: input.client_subject,
        ip_event_id: &ip_event_id,
        client_event_id: &client_event_id,
    };
    temp_db::insert_temp_inbox(&s.pool, &create).await?;
    Ok(CreatedTempInbox {
        id: input.id.to_string(),
        address: input.address.to_string(),
        access_token: input.token.to_string(),
        created_at: input.created_at.to_string(),
        expires_at: input.expires_at.to_string(),
        expires_in_seconds: input.expires_in_seconds,
    })
}

/// The capability-checked inbox a temp endpoint works with: the
/// row's address and lifetime, after the token matched and the
/// expiry check passed.
pub(crate) struct TempInboxView {
    pub address: String,
    pub created_at: String,
    pub expires_at: String,
    pub extensions: i64,
}

/// Capability check: the Bearer token must match, the inbox must
/// be active and unexpired. Expired inboxes are flipped to
/// `expired` and answer 410 Gone. Same 404 for an unknown id and
/// a wrong token: no inbox enumeration. The access touch lands on
/// every authorized call, as before.
pub(crate) async fn authorize_temp_inbox(
    s: &AppState,
    id: &str,
    token: &str,
) -> Result<TempInboxView, ApiError> {
    let inbox = temp_db::load_temp_inbox(&s.pool, id)
        .await?
        .filter(|row| auth::ct_eq(&row.access_token_hash, &auth::hash_token(token)))
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    let now = crate::temp::ts(chrono::Utc::now());
    if inbox.is_expired(&now) {
        if inbox.status == "active" {
            temp_db::mark_expired(&s.pool, id).await?;
        }
        return Err(ApiError(StatusCode::GONE, "expired"));
    }
    temp_db::touch_last_accessed(&s.pool, id, &now).await?;
    Ok(TempInboxView {
        address: inbox.address,
        created_at: inbox.created_at,
        expires_at: inbox.expires_at,
        extensions: inbox.extensions,
    })
}

/// What a temp-inbox extension leaves behind, for the response.
pub(crate) struct ExtendedTempInbox {
    pub address: String,
    pub created_at: String,
    pub expires_at: String,
    pub expires_in_seconds: i64,
    pub extensions: i64,
}

/// Pushes the expiry forward by one hour from now (or from the
/// current expiry, whichever is later), capped at 24 hours total
/// life and at five extensions. Same Bearer-token check as every
/// other temp endpoint, so one browser can never extend another
/// browser's inbox. The conditional update is the race guard: if
/// the row stopped being active between the authorize check and
/// this write (expiry, delete), nothing changes and the caller
/// hears 410 instead of a phantom extension.
pub(crate) async fn extend_temp_inbox(
    s: &AppState,
    id: &str,
    token: &str,
) -> Result<ExtendedTempInbox, ApiError> {
    let view = authorize_temp_inbox(s, id, token).await?;
    let now = chrono::Utc::now();
    let created_at = crate::temp::parse_ts(&view.created_at).ok_or(ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
    ))?;
    let expires_at = crate::temp::parse_ts(&view.expires_at).ok_or(ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
    ))?;
    let Some(next) = crate::temp::extended_expiry(now, expires_at, created_at, view.extensions)
    else {
        return Err(ApiError(StatusCode::CONFLICT, "extension_limit_reached"));
    };
    let updated = temp_db::extend_temp_inbox(&s.pool, id, &crate::temp::ts(next)).await?;
    if updated == 0 {
        return Err(ApiError(StatusCode::GONE, "expired"));
    }
    Ok(ExtendedTempInbox {
        address: view.address,
        created_at: view.created_at,
        expires_at: crate::temp::ts(next),
        expires_in_seconds: (next - now).num_seconds().max(0),
        extensions: view.extensions + 1,
    })
}

/// What a temp-inbox delete leaves behind, for the response.
pub(crate) struct DeletedTempInbox {
    pub address: String,
    pub deleted_at: String,
}

/// Deletes an address early, through the apply path: same Bearer
/// check as every other temp endpoint, then the shared delete
/// write (the row goes to `deletion_pending`, the queue the
/// retention job already purges through JMAP). A delete that finds
/// no active row answers 410, as before.
pub(crate) async fn delete_temp_inbox(
    s: &AppState,
    id: &str,
    token: &str,
) -> Result<DeletedTempInbox, ApiError> {
    let view = authorize_temp_inbox(s, id, token).await?;
    let Some(deleted_at) =
        temp_db::mark_deletion_pending(&s.pool, id, &crate::temp::ts(chrono::Utc::now())).await?
    else {
        return Err(ApiError(StatusCode::GONE, "expired"));
    };
    Ok(DeletedTempInbox {
        address: view.address,
        deleted_at,
    })
}

/// What queueing a compose send leaves behind, for the response.
pub(crate) struct Queued {
    pub(crate) id: String,
    pub(crate) send_at: String,
    /// True when this submit answered from an identical row queued
    /// moments ago (N5 dedupe), instead of queueing a second send.
    pub(crate) deduped: bool,
}

/// What undoing a pending send leaves behind.
pub(crate) enum UndoOutcome {
    Cancelled,
    AlreadySent,
    Unknown,
}

/// Persist a validated compose request for the undo window. The
/// caller (the send handler) already validated the request and
/// checked the external-sending gate; the hourly cap is enforced
/// at dispatch time. `from` and `creds` are the sending mailbox's
/// own address and app password, so a queued send from a linked
/// mailbox dispatches as that mailbox even after the session that
/// queued it is gone (the credential is sealed with the server
/// secret alone, like the primary's). One INSERT: no lock, the
/// statement is atomic by itself.
///
/// A double-submit answers from the row that is already there:
/// same user, mailbox, and byte-identical payload, still `pending`
/// and created within the undo window, returns the existing row
/// instead of queueing a second send. The lookup and the insert
/// run in one `BEGIN IMMEDIATE` transaction, so two concurrent
/// double-submits cannot both pass the lookup. Deliberate
/// trade-off, no schema change and no Idempotency-Key header: two
/// intentionally identical emails inside 10 seconds collapse to
/// one.
#[allow(clippy::too_many_arguments)] // state, user, mailbox identity, creds, body, key
pub(crate) async fn queue_pending_send(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    account: &str,
    from: &str,
    creds: &Creds,
    body: ComposeBody,
    idempotency_key: Option<&str>,
) -> Result<Queued, ApiError> {
    let now = chrono::Utc::now();
    let send_at = now + chrono::Duration::seconds(sending_db::UNDO_WINDOW_SECS);
    let id = uuid::Uuid::new_v4().to_string();
    let payload = serde_json::to_string(&body)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    // The key is bound to this exact payload and mailbox: the
    // same key with a different body is a 409, not a success
    // that silently drops the second mail (finding 25).
    let payload_hash = match idempotency_key {
        Some(_) => Some(crate::compose::payload_hash(mailbox_id, &body)?),
        None => None,
    };
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    // Idempotency-Key (offline queue replay): a retry of a send
    // whose response was lost answers from the first queueing,
    // even after the undo window and after dispatch. Keys are
    // pruned after 7 days, matching the client queue expiry.
    if let (Some(key), Some(hash)) = (idempotency_key, &payload_hash) {
        match crate::compose::lookup_send_key(
            &mut tx,
            &u.user_id,
            key,
            hash,
            &crate::temp::ts(now - chrono::Duration::days(7)),
        )
        .await?
        {
            crate::compose::SendKeyLookup::Fresh => {}
            crate::compose::SendKeyLookup::Replay {
                pending_id,
                send_at,
            } => {
                tx.commit().await?;
                return Ok(Queued {
                    id: pending_id,
                    send_at,
                    deduped: true,
                });
            }
        }
    }
    if let Some(existing) = sending_db::find_duplicate_pending_send(
        &mut tx,
        &u.user_id,
        mailbox_id,
        &payload,
        &crate::temp::ts(now - chrono::Duration::seconds(sending_db::UNDO_WINDOW_SECS)),
    )
    .await?
    {
        // Record the key on a dedupe hit too (finding 16):
        // without it, a replay after the undo window finds no
        // key and no duplicate row, and sends a second copy.
        if let (Some(key), Some(hash)) = (idempotency_key, &payload_hash) {
            crate::compose::record_send_key(
                &mut tx,
                &u.user_id,
                key,
                &existing.id,
                &existing.send_at,
                hash,
                &crate::temp::ts(now),
            )
            .await?;
        }
        tx.commit().await?;
        return Ok(Queued {
            id: existing.id,
            send_at: existing.send_at,
            deduped: true,
        });
    }
    let send = sending_db::PendingSend {
        id: id.clone(),
        user_id: u.user_id.clone(),
        mailbox_id: mailbox_id.to_string(),
        account_id: account.to_string(),
        email: from.to_string(),
        // Whose credential this is: for a shared mailbox `from`
        // is the group address and the credential is the sending
        // member's own, so the sweeper authenticates as the
        // member, never as the group (Slice 3).
        auth_email: Some(creds.user.clone()),
        payload,
        credential_sealed: auth::seal_server(&s.config.session_secret, &creds.pass),
        send_at: crate::temp::ts(send_at),
        retry_until: crate::temp::ts(
            send_at + chrono::Duration::seconds(sending_db::RETRY_WINDOW_SECS),
        ),
        next_try_at: None,
        attempts: 0,
        status: "pending".to_string(),
        error: None,
        created_at: crate::temp::ts(now),
    };
    sending_db::insert_pending_send_tx(&mut tx, &send).await?;
    if let (Some(key), Some(hash)) = (idempotency_key, &payload_hash) {
        crate::compose::record_send_key(
            &mut tx,
            &u.user_id,
            key,
            &id,
            &crate::temp::ts(send_at),
            hash,
            &crate::temp::ts(now),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Queued {
        id,
        send_at: crate::temp::ts(send_at),
        deduped: false,
    })
}

/// Undo a send inside the window: 204 when the send is
/// cancelled, 409 when it is already being dispatched, 404 when
/// it already went out (or never existed). Only the owning user
/// and mailbox can cancel a row.
pub(crate) async fn undo_pending_send(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
    id: &str,
) -> Result<UndoOutcome, ApiError> {
    Ok(
        match sending_db::cancel_pending_send(&s.pool, &u.user_id, mailbox_id, id).await? {
            sending_db::CancelOutcome::Cancelled => UndoOutcome::Cancelled,
            sending_db::CancelOutcome::AlreadySent => UndoOutcome::AlreadySent,
            sending_db::CancelOutcome::Unknown => UndoOutcome::Unknown,
        },
    )
}

/// Rows left `sending` by a previous process go back to the
/// queue. Runs once at startup; single-process is enforced before
/// the sweeper spawns (see `single_instance`), so no other
/// process can hold a live claim while this reset runs.
pub(crate) async fn reset_stuck_claims(s: &AppState) -> Result<(), ApiError> {
    sending_db::reset_stuck_claims(&s.pool).await?;
    Ok(())
}

/// One sweep: fail rows past their retry deadline, then dispatch
/// every due row. Past-due rows dispatch on the next sweep after
/// a restart, which is what makes the queue survive one.
pub(crate) async fn sweep_pending_sends(s: &AppState) -> anyhow::Result<()> {
    let now = crate::temp::ts(chrono::Utc::now());
    sending_db::fail_expired_pending_sends(&s.pool, &now).await?;
    let due = sending_db::due_pending_send_ids(&s.pool, &now, sending_db::SWEEP_BATCH).await?;
    for id in due {
        dispatch_pending_send(s, &id).await;
    }
    Ok(())
}

/// How many times one idempotent pending-send row write is
/// attempted, including the first try (B2). Same policy as B1's
/// transactional outcome retry: a transient DB failure must not
/// silently drop a dispatch step. Backoff between attempts, in
/// milliseconds: 100ms, then 200ms.
const ROW_UPDATE_ATTEMPTS: u32 = 3;
const ROW_UPDATE_BACKOFF_MS: [u64; 2] = [100, 200];

/// Retry one idempotent row write (B2): the defer, delete, and
/// mark-failed UPDATEs below. Each retry is logged with what failed
/// and the row id. When every attempt fails the last error is
/// returned unchanged, so the caller's behaviour on exhaustion is
/// exactly as before.
async fn retry_row_update<F, Fut>(what: &str, id: &str, mut op: F) -> Result<(), sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), sqlx::Error>>,
{
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match op().await {
            Ok(()) => return Ok(()),
            Err(err) if attempt < ROW_UPDATE_ATTEMPTS => {
                tracing::warn!(
                    pending_send_id = %id,
                    attempt,
                    what = %what,
                    error = %err,
                    "pending send row update failed, retrying"
                );
                tokio::time::sleep(std::time::Duration::from_millis(
                    ROW_UPDATE_BACKOFF_MS[(attempt - 1) as usize],
                ))
                .await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Release a won claim back to the queue after the load failed
/// (B2): the row is `sending` with its attempts already bumped, so
/// without this it would sit unretried until a restart. The
/// release carries one backoff step (5s): the sweeper runs every
/// second, and the load may keep failing, so releasing without a
/// delay would hot-loop. The row is unknown here (the load
/// failed), so its attempt count cannot be read; one step is the
/// conservative choice. Best-effort: if the release itself fails
/// it is logged and the row waits for the startup reset like
/// before, but visibly.
async fn release_claim_after_load_failure(s: &AppState, id: &str) {
    let next_try_at = crate::temp::ts(
        chrono::Utc::now() + chrono::Duration::seconds(sending_db::backoff_delay_secs(1)),
    );
    match sending_db::release_pending_send_claim(&s.pool, id, &next_try_at).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("pending send {id} claim release affected no row");
        }
        Err(e) => {
            tracing::error!("pending send {id} claim release failed: {e}");
        }
    }
}

/// Claim one row and dispatch it. The claim is a conditional
/// UPDATE, so two sweeps racing the same row cannot both send it.
async fn dispatch_pending_send(s: &AppState, id: &str) {
    let claimed = match sending_db::claim_pending_send(&s.pool, id).await {
        Ok(claimed) => claimed,
        Err(e) => {
            // The row is still `pending`: the next sweep retries it.
            // Only the silence is fixed here, with a loud log (B2).
            tracing::error!("pending send {id} claim failed: {e}");
            return;
        }
    };
    if !claimed {
        return;
    }
    let row = match sending_db::load_pending_send(&s.pool, id).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            // Cancel only deletes `pending`/`failed` rows, so a won
            // claim cannot lose its row; if it happens anyway, warn
            // loudly instead of failing silently (B2).
            tracing::warn!("pending send {id} claimed but row is gone");
            return;
        }
        Err(e) => {
            tracing::error!("pending send {id} load failed after claim: {e}");
            release_claim_after_load_failure(s, id).await;
            return;
        }
    };
    if let Err(reason) = deliver_pending_send(s, &row).await {
        // Capped like the reason stored in the row: a relay
        // rejection can carry the recipient address, so the raw
        // reason never goes to the log.
        tracing::warn!(
            "pending send {} failed: {}",
            row.id,
            sending_db::cap_error(&reason)
        );
    }
}

/// Put one claimed row back in the queue for another try, after
/// the backoff for its attempt count. The defer UPDATE itself is
/// retried (B2): a transient DB failure used to swallow the defer
/// and leave the row `sending` until a restart. When every attempt
/// fails the error is logged and the row stays `sending` for the
/// startup reset, like before but visibly. The row is NOT released
/// without its backoff: the only pending-state that respects the
/// backoff IS this defer, and the sweeper runs every second, so a
/// bare release would dispatch immediately and hammer a failing
/// relay or quota.
async fn defer_pending_send(s: &AppState, id: &str, attempts: i64) {
    let delay = sending_db::backoff_delay_secs(attempts);
    let next_try_at = crate::temp::ts(chrono::Utc::now() + chrono::Duration::seconds(delay));
    if let Err(e) = retry_row_update("defer", id, || {
        sending_db::defer_pending_send(&s.pool, id, &next_try_at)
    })
    .await
    {
        tracing::error!("pending send {id} defer failed after retries: {e}");
    }
}

/// Mark one row failed, retrying transient DB failures; if the mark
/// itself keeps failing, release the claim back to pending with
/// backoff (B2) so the retry-until-deadline machine can still
/// terminate the row instead of leaving it `sending` until a
/// restart. The backoff bounds the re-dispatch rate: the sweeper
/// runs every second, and a permanent refusal would otherwise spin
/// once a second and burn a quota slot per attempt on the rejected
/// path.
async fn mark_failed_or_release(s: &AppState, row: &sending_db::PendingSend, reason: &str) {
    if retry_row_update("mark_failed", &row.id, || {
        sending_db::mark_pending_send_failed(&s.pool, &row.id, reason)
    })
    .await
    .is_ok()
    {
        return;
    }
    tracing::error!(
        "pending send {} mark_failed failed after retries, releasing claim: {}",
        row.id,
        sending_db::cap_error(reason)
    );
    let next_try_at = crate::temp::ts(
        chrono::Utc::now()
            + chrono::Duration::seconds(sending_db::backoff_delay_secs(row.attempts)),
    );
    if let Err(e) = sending_db::release_pending_send_claim(&s.pool, &row.id, &next_try_at).await {
        tracing::error!(
            "pending send {} claim release failed after mark_failed failure: {e}",
            row.id
        );
    }
}

/// Dispatch decision for the shared-access re-check. Anything
/// that cannot confirm access blocks the send: `CheckFailed`
/// defers for retry, the rest fail the row. Only a confirmed
/// personal mailbox, or a shared mailbox where the sender still
/// holds an editor or owner grant, proceeds: a sender demoted
/// to viewer (or revoked) after queueing must not send as the
/// group (bug-hunt L3).
#[derive(Debug, PartialEq, Eq)]
enum DispatchGate {
    Proceed,
    SharedAccessRevoked,
    MailboxMissing,
    CheckFailed,
}

fn dispatch_gate(state: &Result<Option<(String, Option<String>)>, sqlx::Error>) -> DispatchGate {
    match state {
        Err(_) => DispatchGate::CheckFailed,
        Ok(None) => DispatchGate::MailboxMissing,
        Ok(Some((kind, role)))
            if kind == "shared"
                && !role
                    .as_deref()
                    .is_some_and(iris_database::shared::access_can_write) =>
        {
            DispatchGate::SharedAccessRevoked
        }
        Ok(Some(_)) => DispatchGate::Proceed,
    }
}

/// Deliver one claimed row through the same code path an immediate
/// send used to take: hourly cap first, then the relay for other
/// domains (with the Sent copy filed afterwards) or JMAP submission
/// for local domains. Returns the failure reason for the log; the
/// row state was already set. Only a permanent refusal marks the
/// row failed; anything else goes back to pending for another try
/// until the retry deadline.
async fn deliver_pending_send(s: &AppState, row: &sending_db::PendingSend) -> Result<(), String> {
    let Some(pass) = auth::open_server(&s.config.session_secret, &row.credential_sealed) else {
        // A rotated server secret unseals nothing: this is a
        // transient failure, not a refusal. Defer the row like any
        // other transient failure, so the send still goes out if
        // the old secret comes back (or the credential is re-sealed
        // by hand) before the retry deadline fails it. Failing it
        // outright here would drop every queued send on rotation.
        // (B2's mark_failed_or_release stays the failure path for
        // the other branches below; only this branch defers.)
        defer_pending_send(s, &row.id, row.attempts).await;
        return Err("credential_unsealed".into());
    };
    // L14: a user disabled after queueing must not send.
    match admin_db::load_user_status(&s.pool, &row.user_id).await {
        Ok(Some((_, status, _))) if status == "active" => {}
        Ok(_) => {
            mark_failed_or_release(s, row, "user_not_active").await;
            return Err("user_not_active".into());
        }
        Err(e) => {
            defer_pending_send(s, &row.id, row.attempts).await;
            return Err(e.to_string());
        }
    }
    let Ok(body) = serde_json::from_str::<ComposeBody>(&row.payload) else {
        mark_failed_or_release(s, row, "payload_unreadable").await;
        return Err("payload_unreadable".into());
    };
    // A shared mailbox send queued before a revoke must not go
    // out as the group after it: re-check access at dispatch.
    // Fail closed: a query error defers for retry and a missing
    // mailbox row fails the send, because neither can confirm
    // the sender still holds the mailbox it claims to send as.
    let shared_state: Result<Option<(String, Option<String>)>, sqlx::Error> = sqlx::query_as(
        "SELECT pm.kind, ma.access_role \
         FROM permanent_mailboxes pm \
         LEFT JOIN mailbox_access ma \
                ON ma.mailbox_id = pm.id AND ma.user_id = ? \
         WHERE pm.id = ?",
    )
    .bind(&row.user_id)
    .bind(&row.mailbox_id)
    .fetch_optional(&s.pool)
    .await;
    match dispatch_gate(&shared_state) {
        DispatchGate::Proceed => {}
        DispatchGate::SharedAccessRevoked => {
            mark_failed_or_release(s, row, "shared_access_revoked").await;
            return Err("shared_access_revoked".into());
        }
        DispatchGate::MailboxMissing => {
            mark_failed_or_release(s, row, "mailbox_missing").await;
            return Err("mailbox_missing".into());
        }
        DispatchGate::CheckFailed => {
            defer_pending_send(s, &row.id, row.attempts).await;
            return Err("shared_access_check_failed".into());
        }
    }
    // The row carries the sending mailbox's own address and sealed app
    // password (see `queue_pending_send`): the sweeper rebuilds the
    // sender from the row alone, so a linked mailbox's queued send
    // still goes out as that mailbox. For a shared mailbox the
    // From is the group address but the credential is the
    // member's, so authentication uses `auth_email` (Slice 3).
    // No session exists here, hence the empty session fields.
    let user = CurrentUser {
        user_id: row.user_id.clone(),
        email: row.email.clone(),
        role: "member".into(),
        creds: Creds {
            user: row.auth_email.clone().unwrap_or_else(|| row.email.clone()),
            pass,
        },
        session_id: String::new(),
        session_token: String::new(),
        ip: String::new(),
        mailbox_creds: Vec::new(),
    };
    let Ok((c, draft)) = compose::build(&user.email, body) else {
        mark_failed_or_release(s, row, "payload_invalid").await;
        return Err("payload_invalid".into());
    };
    let now = chrono::Utc::now();
    let subject = auth::hash_token(&format!("send:{}", row.user_id));
    // The reservation id is kept so a transient failure can give
    // the slot back (see the refund in the transient arm below).
    let event_id = uuid::Uuid::new_v4().to_string();
    match sending_db::reserve_send_slot(
        &s.pool,
        &event_id,
        &subject,
        &crate::temp::ts(now),
        &crate::temp::ts(now - chrono::Duration::hours(1)),
        SENDS_PER_HOUR,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            defer_pending_send(s, &row.id, row.attempts).await;
            return Err("too_many_sends".into());
        }
        Err(e) => {
            defer_pending_send(s, &row.id, row.attempts).await;
            return Err(e.to_string());
        }
    }
    let external = compose::first_external(s, &c).is_some();
    let sent = match (&s.relay, external) {
        // Other domains go out through the relay (it also delivers our
        // local recipients via MX); the copy for Sent is filed afterwards.
        // A failed copy doesn't undo a sent message.
        (Some(relay), true) => match relay.send(&c).await {
            Ok(_) => {
                if let Err(e) = s
                    .jmap
                    .store_sent(
                        &user.creds.user,
                        &user.creds.pass,
                        &row.account_id,
                        &c,
                        draft.as_deref(),
                    )
                    .await
                {
                    tracing::error!(
                        "pending send {} delivered via relay but Sent copy failed: {e}",
                        row.id
                    );
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        _ => {
            s.jmap
                .send(
                    &user.creds.user,
                    &user.creds.pass,
                    &row.account_id,
                    &c,
                    draft.as_deref(),
                )
                .await
        }
    };
    match sent {
        Ok(()) => {
            if let Err(e) = retry_row_update("delete", &row.id, || {
                sending_db::delete_pending_send(&s.pool, &row.id)
            })
            .await
            {
                // The email is already delivered; the row stays
                // `sending` and the startup reset will re-dispatch
                // it (the documented at-least-once window). Nothing
                // else can be done here, but the failure is now
                // loud instead of swallowed (B2).
                tracing::error!(
                    "pending send {} delivered but delete failed after retries: {e}",
                    row.id
                );
            }
            Ok(())
        }
        Err(MailError::Rejected(detail)) => {
            mark_failed_or_release(s, row, &detail).await;
            Err(detail)
        }
        Err(e) => {
            // A transient failure must not eat the hourly cap: give
            // this attempt's slot back, so a flapping relay cannot
            // burn SENDS_PER_HOUR one slot per retry. A permanent
            // refusal above keeps its slot (the row is failed).
            // A refund that itself fails only gets logged: the row
            // still defers, and the worst case is one lost slot.
            if let Err(refund_err) = sending_db::refund_send_slot(&s.pool, &event_id).await {
                tracing::warn!("pending send {} slot refund failed: {refund_err}", row.id);
            }
            defer_pending_send(s, &row.id, row.attempts).await;
            Err(e.to_string())
        }
    }
}

/// How many times storing a transactional outcome is attempted,
/// including the first try (B1): a transient DB failure after the
/// relay already answered must not turn the send into a 503 with
/// the row stuck `sending` and the replay answering 503 forever.
/// Backoff between attempts, in milliseconds: 100ms, then 200ms.
const OUTCOME_UPDATE_ATTEMPTS: u32 = 3;
const OUTCOME_UPDATE_BACKOFF_MS: [u64; 2] = [100, 200];

/// Store one transactional outcome, retrying transient DB failures
/// (B1): lock contention (SQLITE_BUSY / SQLITE_LOCKED) and pool
/// exhaustion. A permanent failure (missing table, bad SQL,
/// constraint, ...) is returned after the first attempt with no
/// backoff. Each retry is logged with the request id. When every
/// attempt fails the last error is returned unchanged, so the
/// caller's behaviour on exhaustion is exactly as before: the
/// handler still propagates the error.
/// Whether a failed outcome update is worth retrying (nit fix on
/// B1): only SQLite lock contention and pool exhaustion are
/// transient. `sqlx::Error::as_database_error().code()` returns
/// the decimal string of the *extended* SQLite result code
/// (sqlx-sqlite `SqliteError::code`, built from
/// `sqlite3_extended_errcode`), and the primary code lives in
/// its low byte, so `code & 0xFF` is 5 for every SQLITE_BUSY
/// variant and 6 for every SQLITE_LOCKED variant. Anything else
/// (missing table, bad SQL, constraint failure, ...) is
/// permanent and must fail fast instead of burning two backoffs.
/// `DatabaseError::kind()` cannot tell them apart: sqlx-sqlite
/// maps busy/locked to `ErrorKind::Other`.
pub(crate) fn is_transient_outcome_error(err: &sqlx::Error) -> bool {
    if matches!(err, sqlx::Error::PoolTimedOut) {
        return true;
    }
    let Some(db_err) = err.as_database_error() else {
        return false;
    };
    let Some(code) = db_err.code() else {
        return false;
    };
    match code.parse::<i32>() {
        Ok(code) => matches!(code & 0xFF, 5 | 6),
        Err(_) => false,
    }
}

pub(crate) async fn update_request_outcome_with_retry(
    pool: &sqlx::SqlitePool,
    request_id: &str,
    status: &str,
    provider: Option<&str>,
    provider_message_id: Option<&str>,
    error_message: Option<&str>,
    now: &str,
) -> Result<(), sqlx::Error> {
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match sending_db::update_request_outcome(
            pool,
            request_id,
            status,
            provider,
            provider_message_id,
            error_message,
            now,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(err) if attempt < OUTCOME_UPDATE_ATTEMPTS && is_transient_outcome_error(&err) => {
                tracing::warn!(
                    request_id = %request_id,
                    attempt,
                    status = %status,
                    error = %err,
                    "transactional email outcome update failed, retrying"
                );
                tokio::time::sleep(std::time::Duration::from_millis(
                    OUTCOME_UPDATE_BACKOFF_MS[(attempt - 1) as usize],
                ))
                .await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Send one transactional template email for an integration key:
/// authenticate, render from the live registry, reserve the
/// request in one `BEGIN IMMEDIATE` transaction (insert +
/// idempotency replay + daily quota), then relay it and record
/// the outcome. The relay call itself cannot join the
/// transaction, so the terminal status lands after it, as before.
pub(crate) async fn send_transactional_email(
    s: &AppState,
    token: &str,
    body: crate::transactional_email::SendEmailBody,
    idempotency_key: &str,
) -> crate::ApiResult {
    let required_scope = format!("email:template:{}", body.template_id);
    // The delivery gate runs before authentication: a request that
    // cannot be delivered must not touch the key's `last_used_at`.
    if !s.config.integration_email_enabled
        || s.relay.is_none()
        || !crate::email_address::valid_email_address(&s.config.integration_email_from)
    {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "delivery_disabled",
        ));
    }
    let principal =
        crate::transactional_email::authenticate(&s.pool, token, &required_scope).await?;
    let mut message = {
        // The app behind the key, from the live registry: an app
        // deleted from the dashboard after the key was issued can no
        // longer send, instead of falling back to a stale registry.
        let apps = s.registry.read().await;
        let Some(app) = crate::integration_apps::app(&apps, &principal.app_id) else {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
        };
        crate::transactional_email::render_message(
            &app,
            &body.template_id,
            &body.recipient,
            &body.action_url,
            body.body_text.as_deref(),
        )
    }
    .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    message.from = s.config.integration_email_from.clone();

    let request_hash = auth::hash_token(
        &serde_json::to_string(&(principal.app_id.as_str(), &body))
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?,
    );
    let recipient_hash = auth::hash_token(&body.recipient.trim().to_ascii_lowercase());
    let request_id = uuid::Uuid::new_v4().to_string();
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let req = sending_db::NewEmailRequest {
        id: &request_id,
        key_id: &principal.key_id,
        idempotency_key,
        template_id: &body.template_id,
        recipient_hash: &recipient_hash,
        request_hash: &request_hash,
        created_at: &now,
        updated_at: &now,
    };
    let inserted = sending_db::insert_email_request(&mut tx, &req).await?;

    if inserted == 0 {
        let existing =
            sending_db::load_request_by_idempotency(&mut tx, &principal.key_id, idempotency_key)
                .await?
                .ok_or(ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                ))?;
        tx.commit().await?;
        if !auth::ct_eq(&existing.request_hash, &request_hash) {
            return Err(ApiError(StatusCode::CONFLICT, "idempotency_conflict"));
        }
        return match existing.status.as_str() {
            "accepted" => crate::transactional_email::send_response(
                StatusCode::ACCEPTED,
                &existing.id,
                "accepted",
            ),
            "failed" => crate::transactional_email::send_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                &existing.id,
                "failed",
            ),
            "unknown" | "sending" => crate::transactional_email::send_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &existing.id,
                &existing.status,
            ),
            _ => crate::transactional_email::send_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &existing.id,
                "unknown",
            ),
        };
    }

    let utc_start = chrono::Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .expect("midnight is always a valid time of day")
        .and_utc()
        .to_rfc3339();
    // Daily quota counts accepted sends plus in-flight (`sending`) rows of
    // OTHER requests for the same key. Counting only `accepted` allowed two
    // concurrent sends to both pass when the count sat at limit-1 (TOCTOU);
    // counting `sending` rows (excluding this request's own row, which is
    // still `sending` here) closes the window. BEGIN IMMEDIATE serializes
    // the transactions so a concurrent commit is visible before this
    // count runs.
    // The key was authenticated moments ago, but it can be deleted
    // from the dashboard in between. A missing key answers
    // `unauthorized`, the same code `authenticate` gives for an
    // unknown key, not a 503 that would blame the database.
    let Some((accepted_today, daily_limit)) =
        sending_db::count_requests_today(&mut tx, &principal.key_id, &utc_start, &request_id)
            .await?
    else {
        tx.rollback().await?;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if !sending_db::check_daily_quota(accepted_today, daily_limit) {
        tx.rollback().await?;
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "daily_limit_reached",
        ));
    }
    tx.commit().await?;

    // The delivery gate above already verified a relay is
    // configured, and `AppState.relay` is set once at startup, so
    // this is always `Some` here.
    let relay = s
        .relay
        .as_ref()
        .expect("delivery gate above guarantees a relay is configured");
    match relay.send(&message).await {
        Ok(receipt) if !receipt.message_id.trim().is_empty() => {
            update_request_outcome_with_retry(
                &s.pool,
                &request_id,
                "accepted",
                Some(receipt.provider),
                Some(&receipt.message_id),
                None,
                &auth::now(),
            )
            .await?;
            crate::transactional_email::send_response(StatusCode::ACCEPTED, &request_id, "accepted")
        }
        Ok(receipt) => {
            // The relay answered 2xx with no provider id: nothing was
            // proven delivered, so the request stays `unknown` and the
            // reason is stored the same way. The provider is known
            // (it answered), so it is recorded too.
            let reason = "relay returned an empty provider id";
            tracing::warn!(
                request_id = %request_id,
                app_id = %principal.app_id,
                template_id = %body.template_id,
                reason = reason,
                "transactional email relay returned no provider id"
            );
            update_request_outcome_with_retry(
                &s.pool,
                &request_id,
                "unknown",
                Some(receipt.provider),
                None,
                Some(reason),
                &auth::now(),
            )
            .await?;
            crate::transactional_email::send_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &request_id,
                "unknown",
            )
        }
        Err(err) => {
            // Which relay the error came from (the last one attempted),
            // for the `provider` column; `None` when the error was not
            // produced by this chain.
            let provider = relay.provider_of_error(&err);
            match err {
                // The relay refused the message: store its reason so the failure
                // is diagnosable from the admin dashboard instead of a bare
                // `failed` status with no cause.
                iris_mail::MailError::Rejected(detail) => {
                    let reason = sending_db::cap_error(&detail);
                    tracing::warn!(
                        request_id = %request_id,
                        app_id = %principal.app_id,
                        template_id = %body.template_id,
                        reason = %reason,
                        "transactional email rejected by relay"
                    );
                    update_request_outcome_with_retry(
                        &s.pool,
                        &request_id,
                        "failed",
                        provider,
                        None,
                        Some(&reason),
                        &auth::now(),
                    )
                    .await?;
                    crate::transactional_email::send_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &request_id,
                        "failed",
                    )
                }
                other => {
                    let reason = sending_db::cap_error(&other.to_string());
                    tracing::warn!(
                        request_id = %request_id,
                        app_id = %principal.app_id,
                        template_id = %body.template_id,
                        reason = %reason,
                        "transactional email relay error"
                    );
                    update_request_outcome_with_retry(
                        &s.pool,
                        &request_id,
                        "unknown",
                        provider,
                        None,
                        Some(&reason),
                        &auth::now(),
                    )
                    .await?;
                    crate::transactional_email::send_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &request_id,
                        "unknown",
                    )
                }
            }
        }
    }
}

/// The status of one transactional request, for its owning key.
/// A request under another key answers 404, never its status.
pub(crate) async fn transactional_email_status(
    s: &AppState,
    token: &str,
    request_id: &str,
) -> crate::ApiResult {
    let principal =
        crate::transactional_email::authenticate(&s.pool, token, "email:status").await?;
    let row = sending_db::load_request_status(&s.pool, request_id, &principal.key_id).await?;
    match row {
        Some(delivery_status) => {
            crate::transactional_email::send_response(StatusCode::OK, request_id, &delivery_status)
        }
        None => Err(ApiError(StatusCode::NOT_FOUND, "not_found")),
    }
}

// ---------------------------------------------------------------------------
// Integration (Pakem Finding 001, slice 6)
// ---------------------------------------------------------------------------

/// Refresh the in-memory registry from the database after an app
/// mutation, so the send path and key creation see the change at
/// once with no restart. Called after the database write commits,
/// never inside the transaction: the registry is process state, not
/// a row. A failed reload is retried once after a short pause; if
/// it still fails the answer is 500 and the registry stays stale
/// until the next successful refresh or restart. That staleness is
/// the documented trade-off of refreshing after commit: the
/// database is right and the memory copy lags, and the error log
/// says so loudly instead of pretending the refresh happened.
pub(crate) async fn refresh_registry(s: &AppState) -> Result<(), ApiError> {
    let mut attempts = 0;
    loop {
        match crate::integration_apps::load_apps(&s.pool).await {
            Ok(apps) => {
                *s.registry.write().await = apps;
                return Ok(());
            }
            Err(err) => {
                attempts += 1;
                if attempts > 1 {
                    tracing::error!(
                        "refresh_registry: registry is stale after an app mutation: {err}"
                    );
                    return Err(err.into());
                }
                tracing::warn!("refresh_registry: reload failed ({err}), retrying once");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

fn integration_new_app(app: &crate::integration_apps::IntegrationApp) -> integration_db::NewApp {
    integration_db::NewApp {
        id: app.id.clone(),
        host: app.host.clone(),
        templates: app
            .templates
            .iter()
            .map(|template| integration_db::NewTemplate {
                id: template.id.clone(),
                subject: template.subject.clone(),
                intro: template.intro.clone(),
                closing: template.closing.clone(),
            })
            .collect(),
    }
}

/// Register an app, through the apply path: the handler already
/// ran the pure shape validation (`validate_app`); the repository
/// decides the duplicate id / host inside its transaction, then
/// the registry is refreshed. Returns the registration time the
/// response renders. No audit: app mutations were never audited.
pub(crate) async fn create_integration_app(
    s: &AppState,
    app: &crate::integration_apps::IntegrationApp,
) -> Result<String, ApiError> {
    let now = auth::now();
    match integration_db::insert_app(&s.pool, &integration_new_app(app), &now).await? {
        integration_db::InsertAppOutcome::Inserted => {}
        integration_db::InsertAppOutcome::DuplicateId => {
            return Err(ApiError(StatusCode::CONFLICT, "duplicate_app"));
        }
        integration_db::InsertAppOutcome::DuplicateHost => {
            return Err(ApiError(StatusCode::CONFLICT, "duplicate_host"));
        }
    }
    refresh_registry(s).await?;
    Ok(now)
}

/// Replace an app's host and templates, through the apply path.
/// The id itself is immutable and comes from the path; a template
/// the new list omits is gone, and a key scoped to it stops
/// authenticating. Returns the row's original registration time.
/// No audit: app mutations were never audited.
pub(crate) async fn update_integration_app(
    s: &AppState,
    id: &str,
    app: &crate::integration_apps::IntegrationApp,
) -> Result<String, ApiError> {
    let new_app = integration_new_app(app);
    match integration_db::replace_app(&s.pool, id, &app.host, &new_app.templates).await? {
        integration_db::ReplaceAppOutcome::Replaced { created_at } => {
            refresh_registry(s).await?;
            Ok(created_at)
        }
        integration_db::ReplaceAppOutcome::NotFound => {
            Err(ApiError(StatusCode::NOT_FOUND, "unknown_app"))
        }
        integration_db::ReplaceAppOutcome::DuplicateHost => {
            Err(ApiError(StatusCode::CONFLICT, "duplicate_host"))
        }
    }
}

/// Delete an app, through the apply path: refused while any key
/// for the app is still live (not revoked and not expired). The
/// repository decides that inside its transaction; the registry is
/// refreshed after the delete commits. No audit: app mutations were
/// never audited.
pub(crate) async fn delete_integration_app(s: &AppState, id: &str) -> Result<(), ApiError> {
    match integration_db::delete_app(&s.pool, id, &auth::now()).await? {
        integration_db::DeleteAppOutcome::Deleted => {
            refresh_registry(s).await?;
            Ok(())
        }
        integration_db::DeleteAppOutcome::NotFound => {
            Err(ApiError(StatusCode::NOT_FOUND, "unknown_app"))
        }
        integration_db::DeleteAppOutcome::HasActiveKeys => {
            Err(ApiError(StatusCode::CONFLICT, "app_has_active_keys"))
        }
    }
}

/// A minted key, with the secret and the stored values the response
/// renders. The secret exists only here and in the one response:
/// the database holds the hash.
pub(crate) struct CreatedIntegrationKey {
    pub(crate) key_id: String,
    pub(crate) app: String,
    pub(crate) secret: String,
    pub(crate) expires_at: String,
    pub(crate) daily_limit: u32,
    pub(crate) scopes: Vec<String>,
}

/// Mint an integration key, through the apply path: snapshot the
/// registry, decide purely (the app must exist in the snapshot;
/// omitted scopes default to every scope the app may hold; the
/// scope list must be non-empty, unique, allowed for this app, and
/// hold at least one template scope), mint through the shared CLI
/// minting logic (whose repository transaction refuses the mint
/// when the app was deleted after the snapshot), read the stored
/// row back, audit last. The handler already checked the slug
/// shape and the limits range; the rest is decided here.
pub(crate) async fn create_integration_key(
    s: &AppState,
    u: &CurrentUser,
    app_id: &str,
    expires_days: u32,
    daily_limit: u32,
    scopes: Option<Vec<String>>,
) -> Result<CreatedIntegrationKey, ApiError> {
    // One snapshot for the whole orchestrator: the registry cannot
    // change under the checks below, so the gate and the mint agree.
    let apps = s.registry.read().await.clone();
    let Some(app) = crate::integration_apps::app(&apps, app_id) else {
        return Err(ApiError(StatusCode::BAD_REQUEST, "unsupported_app"));
    };
    let scopes = match scopes {
        Some(scopes) => {
            if scopes.is_empty() {
                return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_scopes"));
            }
            scopes
        }
        None => app.all_scopes(),
    };
    // Validate before minting so a bad scope answers 400 with a clear
    // code; `issue` re-checks everything, so the rules live in one place.
    let mut seen = std::collections::HashSet::new();
    if scopes.len() > 4
        || scopes.iter().any(|scope| {
            !seen.insert(scope) || !crate::integration_apps::scope_allowed(&apps, app_id, scope)
        })
        || !scopes
            .iter()
            .any(|scope| scope.starts_with("email:template:"))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_scopes"));
    }
    let generated = crate::integration_keys::issue(
        &s.pool,
        &apps,
        app_id,
        &scopes.join(","),
        expires_days,
        daily_limit,
    )
    .await
    .map_err(|err| match err {
        "unsupported_app" => ApiError(StatusCode::BAD_REQUEST, "unsupported_app"),
        "invalid_limits" => ApiError(StatusCode::BAD_REQUEST, "invalid_limits"),
        "invalid_scopes" => ApiError(StatusCode::BAD_REQUEST, "invalid_scopes"),
        _ => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    })?;
    // Read the stored row back so the response carries exactly what was
    // stored (expiry and scopes), never a recomputed copy.
    let (expires_at, scopes_json) = integration_db::load_key_row(&s.pool, &generated.key_id)
        .await?
        .ok_or(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
        ))?;
    let stored_scopes: Vec<String> = serde_json::from_str(&scopes_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    // The secret is returned in this one response only; the trail
    // records the key id and the app, never the secret.
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::KEY_CREATE,
        Some("integration_key"),
        Some(&generated.key_id),
        json!({"app": app_id, "daily_limit": daily_limit, "expires_days": expires_days}),
        Some(&u.ip),
    )
    .await;
    Ok(CreatedIntegrationKey {
        key_id: generated.key_id,
        app: app_id.to_string(),
        secret: generated.token,
        expires_at,
        daily_limit,
        scopes: stored_scopes,
    })
}

/// Revoke an integration key, through the apply path: the handler
/// already checked the key-id shape; the repository decides
/// existence and liveness, the shared revoke writes the row, audit
/// last. Returns the owning app id the response renders.
pub(crate) async fn revoke_integration_key(
    s: &AppState,
    u: &CurrentUser,
    key_id: &str,
) -> Result<String, ApiError> {
    let row = integration_db::load_key(&s.pool, key_id).await?;
    let Some((app_id, status)) = row else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    if status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "key_not_active"));
    }
    crate::integration_keys::revoke(&s.pool, key_id)
        .await
        .map_err(|err| match err {
            "invalid_key_id" => ApiError(StatusCode::BAD_REQUEST, "invalid_key_id"),
            _ => ApiError(StatusCode::CONFLICT, "key_not_active"),
        })?;
    audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        audit::KEY_REVOKE,
        Some("integration_key"),
        Some(key_id),
        json!({"app_id": app_id}),
        Some(&u.ip),
    )
    .await;
    Ok(app_id)
}

/// What a successful contact create or update leaves behind, for
/// the response.
pub(crate) async fn create_contact(
    s: &AppState,
    u: &CurrentUser,
    name: &str,
    email: &str,
) -> Result<Contact, ApiError> {
    let id = uuid::Uuid::new_v4().to_string();
    let now = auth::now();
    let inserted = contacts_db::insert_contact(
        &s.pool,
        &contacts_db::NewContact {
            id: &id,
            user_id: &u.user_id,
            name,
            email,
            created_at: &now,
            max_per_user: MAX_CONTACTS_PER_USER,
        },
    )
    .await?;
    if !inserted {
        // Distinguish the two reasons the insert did not happen.
        if contacts_db::contact_email_exists(&s.pool, &u.user_id, email).await? {
            return Err(ApiError(StatusCode::CONFLICT, "contact_exists"));
        }
        return Err(ApiError(StatusCode::CONFLICT, "too_many_contacts"));
    }
    Ok(Contact {
        id,
        name: name.to_string(),
        email: email.to_string(),
    })
}

/// Update a contact's name and/or email (`None` keeps the current
/// value). 404 when the id is not this user's contact; 409 when
/// the new email already belongs to another of their contacts.
/// The unique-violation map closes the pre-check race: two
/// concurrent updates to the same email both pass the check, and
/// the loser's UPDATE hits the UNIQUE backstop instead of
/// answering 500.
pub(crate) async fn update_contact(
    s: &AppState,
    u: &CurrentUser,
    id: &str,
    name: Option<&str>,
    email: Option<&str>,
) -> Result<Contact, ApiError> {
    if contacts_db::load_contact(&s.pool, id, &u.user_id)
        .await?
        .is_none()
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    if let Some(email) = email {
        if contacts_db::contact_email_taken_by_other(&s.pool, &u.user_id, email, id).await? {
            return Err(ApiError(StatusCode::CONFLICT, "contact_exists"));
        }
    }
    let updated =
        match contacts_db::update_contact(&s.pool, id, &u.user_id, name, email, &auth::now()).await
        {
            Ok(updated) => updated,
            Err(sqlx::Error::Database(ref d)) if d.is_unique_violation() => {
                return Err(ApiError(StatusCode::CONFLICT, "contact_exists"));
            }
            Err(e) => return Err(ApiError::from(e)),
        };
    if !updated {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    let row = contacts_db::load_contact(&s.pool, id, &u.user_id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    Ok(Contact {
        id: row.id,
        name: row.name,
        email: row.email,
    })
}

/// Delete one contact. 404 when the id is unknown or not this
/// user's.
pub(crate) async fn delete_contact(
    s: &AppState,
    u: &CurrentUser,
    id: &str,
) -> Result<(), ApiError> {
    if !contacts_db::delete_contact(&s.pool, id, &u.user_id).await? {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    }
    Ok(())
}

/// What a successful user disable/enable leaves behind, for the
/// response.
pub(crate) struct UpdatedUserStatus {
    pub id: String,
    pub email: String,
    pub status: String,
}

/// Flip a user's status from `from` to `to`, through the apply
/// path: unknown id answers 404; a user in any other status
/// answers 409. The write is conditional on the old status, so a
/// second click (or a second admin) hears 409 instead of silently
/// succeeding. Audit last, best-effort, outside any transaction.
pub(crate) async fn set_user_status(
    s: &AppState,
    actor: &CurrentUser,
    id: &str,
    from: &str,
    to: &str,
) -> Result<UpdatedUserStatus, ApiError> {
    let code = if to == "disabled" {
        "user_not_active"
    } else {
        "user_not_disabled"
    };
    // Load, conditional write, and refusal classification share one
    // BEGIN IMMEDIATE transaction. Classifying from a reload after
    // the write could report last_owner for what was really a
    // status conflict, when the target was disabled by a racing
    // request and re-enabled before the reload.
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let Some((email, status, role)) = admin_db::load_user_status_tx(&mut tx, id).await? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    // Same rule as the company endpoints: an admin flips members
    // only, never a peer admin or the owner. Without this, the
    // legacy admin route would bypass the company guard.
    if actor.role == "admin" && role != "member" {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    if status != from {
        return Err(ApiError(StatusCode::CONFLICT, code));
    }
    let now = auth::now();
    if !admin_db::set_user_status_cond_tx(&mut tx, id, from, to, &now).await? {
        // The conditional write refused inside the same transaction,
        // so this reload sees the state the write saw: still an
        // active owner means the last-owner guard fired.
        if to == "disabled" {
            if let Some((_, status, role)) = admin_db::load_user_status_tx(&mut tx, id).await? {
                if status == "active" && role == "owner" {
                    return Err(ApiError(StatusCode::CONFLICT, "last_owner"));
                }
            }
        }
        return Err(ApiError(StatusCode::CONFLICT, code));
    }
    let agent_credentials = if to == "disabled" {
        crate::agent::revoke_all_for_user_tx(&mut tx, id).await?
    } else {
        Vec::new()
    };
    tx.commit().await?;
    // The disabled user's agent credentials die on the mail
    // server too, not only in this database.
    crate::agent::destroy_credentials(s, &agent_credentials).await;
    audit::record(
        &s.pool,
        Some(&actor.user_id),
        &actor.email,
        if to == "disabled" {
            audit::USER_DISABLE
        } else {
            audit::USER_ENABLE
        },
        Some("user"),
        Some(id),
        json!({"email": email}),
        Some(&actor.ip),
    )
    .await;
    Ok(UpdatedUserStatus {
        id: id.to_string(),
        email,
        status: to.to_string(),
    })
}

/// What a successful company role change leaves behind.
pub(crate) struct UpdatedCompanyRole {
    pub id: String,
    pub email: String,
    pub role: String,
}

/// Change one person's company role, through the apply path. The
/// handler has already proven the actor is the owner and the role
/// string is valid, but that proof reads the session snapshot: the
/// actor is reloaded inside the transaction, so an owner demoted or
/// disabled after `require_session` is refused with 403 instead of
/// acting on a stale snapshot. Unknown id answers 404; demoting the
/// last active owner answers 409 `last_owner`. Setting the role the
/// person already holds succeeds without an audit row, so a
/// double submit is harmless. Role write and audit row commit in
/// one `BEGIN IMMEDIATE` transaction: an audit failure rolls the
/// role back instead of committing an unaudited change.
pub(crate) async fn set_company_role(
    s: &AppState,
    actor: &CurrentUser,
    id: &str,
    to: &str,
) -> Result<UpdatedCompanyRole, ApiError> {
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let actor_now = admin_db::load_user_status_tx(&mut tx, &actor.user_id).await?;
    if !matches!(actor_now, Some((_, ref status, ref role)) if status == "active" && role == "owner")
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let Some((email, _status, from)) = admin_db::load_user_status_tx(&mut tx, id).await? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    if from == to {
        return Ok(UpdatedCompanyRole {
            id: id.to_string(),
            email,
            role: to.to_string(),
        });
    }
    let now = auth::now();
    if !admin_db::set_user_role_cond_tx(&mut tx, id, &from, to, &now).await? {
        if let Some((_, now_status, now_role)) = admin_db::load_user_status_tx(&mut tx, id).await? {
            if now_status == "active" && now_role == "owner" && from == "owner" {
                return Err(ApiError(StatusCode::CONFLICT, "last_owner"));
            }
        }
        return Err(ApiError(StatusCode::CONFLICT, "role_changed"));
    }
    // A live invite/reset link was issued under the old role. Kill
    // it in the same transaction so it cannot be accepted under
    // the new role; the owner or an admin reissues if still needed.
    iris_database::company::invalidate_live_tokens_tx(&mut tx, id, &now).await?;
    audit::record_tx(
        &mut tx,
        Some(&actor.user_id),
        &actor.email,
        audit::COMPANY_ROLE_CHANGE,
        Some("user"),
        Some(id),
        json!({"email": email, "from": from, "to": to}),
        Some(&actor.ip),
    )
    .await?;
    tx.commit().await?;
    Ok(UpdatedCompanyRole {
        id: id.to_string(),
        email,
        role: to.to_string(),
    })
}

/// Revoke all of a user's live sessions, signing them out
/// everywhere, through the apply path. Unknown user answers 404.
/// The peer rule is rechecked inside the write transaction,
/// against the target's fresh role: a target promoted to admin
/// or owner after the handler gate (or after any earlier read)
/// is refused here instead of signed out off a stale snapshot,
/// and the role-change write transaction serializes against
/// this one. A legacy admin must not sign out the owner or a
/// peer admin; an owner may sign out an admin, never another
/// owner; self-revoke stays allowed. Audit last, best-effort,
/// outside the transaction, as before.
pub(crate) async fn revoke_user_sessions(
    s: &AppState,
    actor: &CurrentUser,
    id: &str,
) -> Result<u64, ApiError> {
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let Some((_, _, role)) = admin_db::load_user_status_tx(&mut tx, id).await? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found"));
    };
    if id != actor.user_id && (role == "owner" || (role == "admin" && !actor.is_owner())) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let revoked = admin_db::revoke_user_sessions_tx(&mut tx, id, &auth::now()).await?;
    tx.commit().await?;
    audit::record(
        &s.pool,
        Some(&actor.user_id),
        &actor.email,
        audit::SESSIONS_REVOKE,
        Some("user"),
        Some(id),
        json!({"revoked": revoked}),
        Some(&actor.ip),
    )
    .await;
    Ok(revoked)
}

/// What an admin temp-inbox delete leaves behind, for the
/// response.
pub(crate) struct DeletedTempInboxAsAdmin {
    pub id: String,
    pub address: String,
    pub deleted_at: String,
}

/// Delete an active temp inbox early, through the apply path.
/// Same write as the user-facing delete
/// (`temp::mark_deletion_pending`): the address dies at once and
/// the retention job purges the mail. No Bearer token is involved:
/// the admin gate (in the handler) replaces the capability check.
/// Audit last, best-effort, outside any transaction.
pub(crate) async fn delete_temp_inbox_as_admin(
    s: &AppState,
    actor: &CurrentUser,
    id: &str,
) -> Result<DeletedTempInboxAsAdmin, ApiError> {
    let inbox = temp_db::load_temp_inbox(&s.pool, id)
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if inbox.status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "temp_inbox_not_active"));
    }
    let Some(deleted_at) =
        temp_db::mark_deletion_pending(&s.pool, id, &crate::temp::ts(chrono::Utc::now())).await?
    else {
        return Err(ApiError(StatusCode::CONFLICT, "temp_inbox_not_active"));
    };
    audit::record(
        &s.pool,
        Some(&actor.user_id),
        &actor.email,
        audit::TEMP_DELETE,
        Some("temp_inbox"),
        Some(id),
        json!({"address": inbox.address}),
        Some(&actor.ip),
    )
    .await;
    Ok(DeletedTempInboxAsAdmin {
        id: id.to_string(),
        address: inbox.address,
        deleted_at,
    })
}

/// Marker key in `app_settings` sealing the one-time owner
/// bootstrap. Once present, `IRIS_ADMIN_EMAILS` never changes a
/// role again.
const OWNER_BOOTSTRAP_MARKER: &str = "company_owner_bootstrap";

/// Run the one-time owner bootstrap inside an open write
/// transaction and return the user's role afterwards.
///
/// Only an *active* owner counts. A disabled or pending owner row
/// neither seals the marker nor blocks an env email from becoming
/// the first active owner. While the marker is unsealed:
/// - if an active owner already exists, seal without changing roles;
/// - else if this email is in `IRIS_ADMIN_EMAILS`, promote it to
///   owner, seal, and audit in the same transaction;
/// - else change nothing and leave the marker unsealed.
///
/// After sealing, the env list is inert, so a demoted owner stays
/// demoted. Callers hold `BEGIN IMMEDIATE`, so racing first
/// logins/sessions serialize and exactly one bootstrap can win.
async fn bootstrap_owner_in_tx(
    s: &AppState,
    tx: &mut iris_database::session::SqliteTx<'_>,
    user_id: &str,
    email: &str,
    current_role: &str,
    ip: Option<&str>,
    now: &str,
) -> Result<String, ApiError> {
    let (sealed, active_owner_exists) =
        session_db::owner_bootstrap_state(tx, OWNER_BOOTSTRAP_MARKER).await?;
    if sealed {
        return Ok(current_role.to_string());
    }
    if active_owner_exists {
        session_db::seal_owner_bootstrap(
            tx,
            OWNER_BOOTSTRAP_MARKER,
            &json!({"sealed": true}).to_string(),
            now,
            user_id,
        )
        .await?;
        return Ok(current_role.to_string());
    }
    if !is_admin_email(&s.config.admin_emails, email) {
        return Ok(current_role.to_string());
    }
    session_db::promote_to_owner(tx, user_id, now).await?;
    session_db::seal_owner_bootstrap(
        tx,
        OWNER_BOOTSTRAP_MARKER,
        &json!({"sealed": true, "owner_email": email}).to_string(),
        now,
        user_id,
    )
    .await?;
    audit::record_tx(
        tx,
        Some(user_id),
        email,
        audit::COMPANY_OWNER_BOOTSTRAP,
        Some("user"),
        Some(user_id),
        json!({"email": email, "from": current_role, "to": "owner", "source": "IRIS_ADMIN_EMAILS"}),
        ip,
    )
    .await?;
    Ok("owner".to_string())
}

/// Bootstrap check for a session that was already live when the
/// company-roles upgrade landed, so an env admin does not lose
/// access until their next login. A cheap pool pre-check avoids a
/// write lock on every request once the marker is sealed; the
/// decision is always rechecked under `BEGIN IMMEDIATE` with the
/// user's current status and role reloaded, so this cannot
/// escalate after sealing or while an active owner exists.
pub(crate) async fn bootstrap_owner_for_session(
    s: &AppState,
    user_id: &str,
    email: &str,
    current_role: &str,
    ip: &str,
) -> Result<String, ApiError> {
    if !is_admin_email(&s.config.admin_emails, email) {
        return Ok(current_role.to_string());
    }
    let (sealed, _) =
        session_db::owner_bootstrap_state_pool(&s.pool, OWNER_BOOTSTRAP_MARKER).await?;
    if sealed {
        return Ok(current_role.to_string());
    }
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    let Some((loaded_email, status, role)) =
        admin_db::load_user_status_tx(&mut tx, user_id).await?
    else {
        return Ok(current_role.to_string());
    };
    if loaded_email != email || status != "active" {
        return Ok(current_role.to_string());
    }
    let role = bootstrap_owner_in_tx(s, &mut tx, user_id, email, &role, Some(ip), &now).await?;
    tx.commit().await?;
    Ok(role)
}

/// Persist a successful login: upsert the user row, read their id,
/// status, and role, run the one-time owner bootstrap, upsert
/// their primary mailbox, recheck the TOTP proof, insert the
/// session, all in one
/// `BEGIN IMMEDIATE` transaction. A disabled account is a failed
/// login, not an infra error: the check runs inside the
/// transaction before the mailbox upsert, and the error returns
/// without a commit, so the dropped transaction rolls everything
/// back (the caller then destroys the just-minted app password,
/// since the session row never landed).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_login(
    s: &AppState,
    email: &str,
    account_id: &str,
    token: &str,
    session_expiry: &chrono::DateTime<chrono::Utc>,
    app_secret: &str,
    cred_id: &str,
    proof: &crate::two_factor::LoginProof,
) -> Result<String, ApiError> {
    let now = auth::now();
    let mut tx = s.pool.begin_with("BEGIN IMMEDIATE").await?;
    session_db::upsert_user(&mut tx, &uuid::Uuid::new_v4().to_string(), email, &now).await?;
    let (user_id, status, role) = session_db::load_user_id_status(&mut tx, email).await?;
    if status != "active" {
        return Err(ApiError(StatusCode::FORBIDDEN, "account_disabled"));
    }
    // The TOTP gate ran before the app password was minted, on
    // state that may have changed since: an enroll confirm (or
    // disable, or owner reset) that committed in between revoked
    // the sessions that existed then, and this in-flight sign-in
    // must not write a fresh session past it. Recheck the proof
    // against the enrollment active now, inside this write
    // transaction, before the session row exists.
    crate::two_factor::recheck_login_factor_tx(&mut tx, &user_id, proof).await?;
    bootstrap_owner_in_tx(s, &mut tx, &user_id, email, &role, None, &now).await?;
    session_db::upsert_mailbox(
        &mut tx,
        &uuid::Uuid::new_v4().to_string(),
        &user_id,
        email,
        account_id,
        &now,
    )
    .await?;
    let session_id = uuid::Uuid::new_v4().to_string();
    session_db::insert_session(
        &mut tx,
        &session_db::NewSession {
            id: &session_id,
            user_id: &user_id,
            token_hash: &auth::hash_token(token),
            expires_at: &session_expiry.to_rfc3339(),
            created_at: &now,
            credential_sealed: &auth::seal(&s.config.session_secret, token, app_secret),
            credential_id: cred_id,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(user_id)
}

#[cfg(test)]
mod dispatch_gate_tests {
    use super::{
        credential_lock_registered, dispatch_gate, mailbox_address_lock, mailbox_credential_lock,
        release_credential_attempt, try_reserve_credential_attempt, DispatchGate,
    };
    use std::collections::HashMap;

    #[test]
    fn confirmed_access_proceeds() {
        assert_eq!(
            dispatch_gate(&Ok(Some(("personal".into(), None)))),
            DispatchGate::Proceed
        );
        assert_eq!(
            dispatch_gate(&Ok(Some(("shared".into(), Some("editor".into()))))),
            DispatchGate::Proceed
        );
        assert_eq!(
            dispatch_gate(&Ok(Some(("shared".into(), Some("owner".into()))))),
            DispatchGate::Proceed
        );
    }

    #[test]
    fn revoked_shared_access_fails_the_send() {
        assert_eq!(
            dispatch_gate(&Ok(Some(("shared".into(), None)))),
            DispatchGate::SharedAccessRevoked
        );
        // Demoted to viewer after queueing: same refusal.
        assert_eq!(
            dispatch_gate(&Ok(Some(("shared".into(), Some("viewer".into()))))),
            DispatchGate::SharedAccessRevoked
        );
    }

    #[test]
    fn unconfirmable_access_never_proceeds() {
        // Query failure defers for retry; a missing mailbox row
        // fails. Neither may fall through to sending as the group.
        assert_eq!(
            dispatch_gate(&Err(sqlx::Error::PoolTimedOut)),
            DispatchGate::CheckFailed
        );
        assert_eq!(dispatch_gate(&Ok(None)), DispatchGate::MailboxMissing);
    }

    #[test]
    fn credential_reservation_holds_shared_budgets_across_targets() {
        let mut map: HashMap<String, i64> = HashMap::new();
        // Four recorded failures against a five-attempt user cap:
        // the first distinct target is admitted, the second is
        // not, even though its own target bucket is empty.
        let first = ["target-a".to_string(), "user".to_string(), "ip".to_string()];
        let checks = [(0, 0, 5), (1, 4, 5), (2, 0, 20), (2, 0, 5)];
        assert!(try_reserve_credential_attempt(&mut map, &first, &checks));
        assert_eq!(map["ip"], 1, "the burst check must not double-count the IP");
        let second = ["target-b".to_string(), "user".to_string(), "ip".to_string()];
        assert!(!try_reserve_credential_attempt(&mut map, &second, &checks));
        assert!(
            !map.contains_key("target-b"),
            "a refused attempt reserves nothing"
        );
        // Releasing the first slot admits the second.
        release_credential_attempt(&mut map, &first);
        assert!(map.is_empty(), "idle reservation entries are removed");
        assert!(try_reserve_credential_attempt(&mut map, &second, &checks));
    }

    #[tokio::test]
    async fn idle_credential_lock_entries_are_removed() {
        let key = "mailbox:u-idle-test:mb-idle-test";
        assert!(!credential_lock_registered(key));
        let guard = mailbox_credential_lock("u-idle-test", "mb-idle-test").await;
        assert!(credential_lock_registered(key));
        // A waiter keeps the entry alive past the first drop and
        // still gets exclusion.
        let waiter =
            tokio::spawn(async { mailbox_credential_lock("u-idle-test", "mb-idle-test").await });
        tokio::task::yield_now().await;
        drop(guard);
        let waiter_guard = waiter.await.unwrap();
        assert!(credential_lock_registered(key));
        drop(waiter_guard);
        assert!(!credential_lock_registered(key), "idle entry removed");
    }

    #[tokio::test]
    async fn address_lock_serializes_same_email_across_users() {
        // Two users linking the same address take the same key:
        // the lock is the normalized email alone, no user part.
        // Case and padding cannot split the domain.
        let guard = mailbox_address_lock("Shared-Link@x.id").await;
        assert!(credential_lock_registered("address:shared-link@x.id"));
        let waiter = tokio::spawn(async { mailbox_address_lock(" shared-link@X.id ").await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), async {
                // Poll the waiter without consuming it: it must
                // still be waiting while the first guard lives.
                while !waiter.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_err(),
            "second link of the same address must wait"
        );
        // A different address is not blocked.
        let other = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            mailbox_address_lock("other-link@x.id"),
        )
        .await
        .expect("different address must not wait");
        drop(other);
        drop(guard);
        let waiter_guard = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("waiter proceeds after release")
            .unwrap();
        drop(waiter_guard);
        assert!(
            !credential_lock_registered("address:shared-link@x.id"),
            "idle address entry removed"
        );
    }
}
