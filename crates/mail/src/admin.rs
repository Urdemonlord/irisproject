//! Stalwart management API client: account aliases and domain
//! catch-all settings.
//!
//! Unlike `JmapClient`, which always uses the end user's own credentials
//! (TRD §5), this client authenticates with a Stalwart admin credential.
//! Management and user JMAP share the single loopback HTTP listener on
//! 127.0.0.1:8080 (the installer binds one HTTP listener and deletes the
//! others; see `packaging/src/usr/lib/iris/iris-setup.py`). There is no
//! separate management listener: the admin credential, not a separate
//! port, is what isolates management calls. It is only constructed when
//! the admin credential is configured — the API layer fails closed with
//! 503 `aliases_unavailable` while it is not (see
//! `iris_config::Config::stalwart_admin_configured`).
//!
//! Wire shapes (verified against the Stalwart docs, "Managing
//! accounts" and the Account object reference):
//! * An alias is an `EmailAlias` entry of an account's `aliases` list:
//!   `{ "name": <local part>, "domainId": <domain id>, "enable": bool }`.
//!   (Live Stalwart v1.0.1 rejects `enabled` with "Invalid key for
//!   object" and accepts `enable`; verified live 26 Nov 2026. The
//!   Stalwart docs still say `enabled`, so do not "fix" this back.)
//! * Lists are index-keyed JSON objects in `x:Account/set` arguments,
//!   never arrays (`{"0": {...}, "1": {...}}`); a `get` answer may
//!   return either shape, so reads accept both.
//! * Catch-all is the domain's `catchAllAddress` field (`null`
//!   disables it); set with `x:Domain/set`.
//! * The caller needs `sysAccountGet`/`sysAccountUpdate` for aliases
//!   and `sysDomainGet`/`sysDomainUpdate` for catch-all, and must hold
//!   every permission of the account it changes.
//!
//! Company user provisioning (Slice 2) uses the same `x:Account/set`
//! object, per the Stalwart Account reference
//! (stalw.art/docs/ref/object/account, checked 15 Dec 2026):
//! * Create is `{"@type": "User", "name": <local part>,
//!   "domainId": <id>, "description": <display name>,
//!   "credentials": {"0": {"@type": "Password", "secret": ...}},
//!   "quotas": {"maxDiskQuota": <bytes>}}` under `create`, and the
//!   new id comes back as `created.<key>.id`. `emailAddress` is
//!   server-set and must not be sent.
//! * Destroy is `destroy: [<id>]` (`sysAccountDestroy`).
//! * Password change is a per-credential JSON Pointer patch, never
//!   a whole-`credentials` replace: live Stalwart (pilot, 17 Dec
//!   2026) refuses `{"credentials": {"0": {...}}}` in an update
//!   with `invalidPatch`, so invite accept failed while create
//!   with the same shape worked. Read the account's `credentials`
//!   first (dict `{"0": {"@type": "Password", ...}}` live; a list
//!   is also accepted), patch `credentials/<key>/secret` on the
//!   Password entry, and null every other entry
//!   (`credentials/<key>: null`) in the same update, so a reset
//!   still kills app passwords and passkeys. The kept entry also
//!   gets `credentials/<key>/expiresAt: null` and
//!   `credentials/<key>/allowedIps: {}` in that update: the live
//!   entry carries both fields, and patching only `secret` would
//!   let an old expiry or IP binding carry onto the new password,
//!   leaving a reset expired or IP-bound. Both clears are sent
//!   even when a field is absent. Live probe 18 Dec 2026:
//!   `allowedIps: null` is refused `invalidPatch` naming
//!   `credentials/<key>/allowedIps`, because `allowedIps` is a
//!   set/map (live value `{}`); `expiresAt: null` alone and
//!   `allowedIps: {}` alone are both accepted. Read and patch are separate calls, so a
//!   credential added by another admin between them would survive
//!   the reset; after patching, credentials are re-read and any
//!   extra entry is nulled, bounded, failing `Protocol` if extras
//!   keep appearing. With no Password entry, one is added at a
//!   free key as
//!   `credentials/<key>: {"@type": "Password", "secret": ...}`;
//!   that add path is UNVERIFIED live, tests use a fake server.
//! * Disk quota is `quotas.maxDiskQuota` in bytes; an absent key
//!   means no explicit cap. There is no account enable/disable field
//!   on the User variant in the reference, so IRIS disable stays an
//!   IRIS-side lockout (see the company module).
//!
//! Shared mailboxes (Slice 3) use the Group variant of the same
//! Account object (stalw.art/docs/ref/object/account and the
//! groups guide, checked 15 Dec 2026):
//! * Create is `{"@type": "Group", "name": <local part>,
//!   "domainId": <id>, "description": <display name>,
//!   "quotas": {"maxDiskQuota": <bytes>}}` with NO credentials: a
//!   group cannot log in. Members open it with their own login.
//! * Membership lives on the user: `memberGroupIds` is a
//!   `Set<Id<Account>>` on the User variant only. Sets encode as
//!   an object mapping member to `true`, never an array (an array
//!   is refused `invalidPatch`). Grant/revoke is one atomic patch
//!   path, `memberGroupIds/<group id>: true|null`, so other
//!   memberships cannot be clobbered and no read is needed. A
//!   memberships cannot be clobbered and no read is needed.
//! * Quota and destroy reuse the user paths: quota counts to the
//!   group account, never to a member. Live behavior is
//!   UNVERIFIED; tests use a fake server.
//!
//! Company domains (Slice 4) use the Domain object
//! (stalw.art/docs/ref/object/domain, checked 16 Dec 2026):
//! * Create is `x:Domain/set` with `{"name": <domain>}` only
//!   (`sysDomainCreate`). `name` is the one required field;
//!   defaults give automatic DKIM management (server generates
//!   and rotates keys) and manual DNS management (IRIS never
//!   writes the company DNS). The new id returns as
//!   `created.<key>.id`.
//! * The expected DNS records come from the domain's server-set
//!   `dnsZoneFile` Text field, read with `x:Domain/get`
//!   (`sysDomainGet`): BIND zone format holding MX, SPF, DKIM
//!   public keys, DMARC, MTA-STS, TLS-RPT, and CAA. IRIS parses
//!   it and never composes records itself, so DKIM selectors and
//!   public keys always match what Stalwart signs with. The
//!   private key never leaves Stalwart.
//! * Destroy is `destroy: [<id>]` (`sysDomainDestroy`), used
//!   only as compensation when the IRIS mirror insert fails.
//! * Live behavior is UNVERIFIED; tests use a fake server.

use crate::{MailError, USING_STALWART};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::OnceLock;

/// One `reqwest::Client` shared by every `AdminClient` (connection
/// reuse across alias/catch-all requests; `reqwest::Client` is cheap
/// to clone).
static SHARED_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_client() -> reqwest::Client {
    SHARED_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
                .expect("reqwest client")
        })
        .clone()
}

/// Response check for the admin client only. Unlike the crate-root
/// `check` (used by the user JMAP client), a 401/403 here must NOT
/// become `MailError::Auth`: the API turns `Auth` into 401
/// `unauthorized` and the web client signs the user out, but a bad
/// admin credential is a server-side misconfiguration, not a bad user
/// session. It becomes `Unavailable` instead, which the API maps to
/// 502 `mail_server_unavailable`.
async fn check_admin(resp: reqwest::Response) -> Result<Value, MailError> {
    match resp.status().as_u16() {
        401 => Err(MailError::Unavailable(
            "management API auth failed: HTTP 401".into(),
        )),
        403 => Err(MailError::Unavailable(
            "management API auth failed: HTTP 403".into(),
        )),
        s if s >= 400 => Err(MailError::Unavailable(format!("HTTP {s}"))),
        _ => resp
            .json()
            .await
            .map_err(|e| MailError::Protocol(e.to_string())),
    }
}

/// One entry of an account's server-side alias list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAlias {
    /// Local part of the alias address (before the `@`).
    pub name: String,
    /// Id of the alias address's domain.
    #[serde(rename = "domainId")]
    pub domain_id: String,
    /// Disabled aliases stay listed but receive no mail. Stalwart
    /// always reports the flag; a missing flag means enabled.
    /// Wire key is `enable`, not `enabled` (live Stalwart v1.0.1).
    #[serde(default = "default_enabled", rename = "enable")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

impl EmailAlias {
    /// The full address this alias delivers to (`name@domain`).
    pub fn address(&self, domain_name: &str) -> String {
        format!("{}@{domain_name}", self.name)
    }
}

/// A mail domain with its catch-all target, if one is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainInfo {
    pub id: String,
    pub name: String,
    /// Where otherwise-unmatched addresses in this domain go; `None`
    /// means unknown recipients are rejected.
    pub catch_all: Option<String>,
}

/// Parses one `EmailAlias` from a `get` answer. Accepts the list in
/// either shape: a JSON array, or an index-keyed object.
///
/// Strict: every entry must deserialize (object with `name` and
/// `domainId` strings; a missing `enable` still defaults to enabled)
/// and every object key must parse as `usize`. Any failure is
/// `MailError::Protocol` — silently dropping a malformed entry would
/// be dangerous, because `set_account_aliases` replaces the whole
/// server list and a truncated parse could delete real aliases.
/// EXCEPTION: a missing or null `aliases` field parses as empty (a
/// fresh account legitimately has no aliases field). A present-but-
/// wrong-typed value (string/number/bool) is an error.
fn parse_alias_list(v: &Value) -> Result<Vec<EmailAlias>, MailError> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .map(|i| {
                serde_json::from_value(i.clone())
                    .map_err(|e| MailError::Protocol(format!("malformed alias entry: {e}")))
            })
            .collect(),
        Value::Object(map) => {
            let mut indexed: Vec<(usize, EmailAlias)> = Vec::with_capacity(map.len());
            for (k, i) in map {
                let pos = k.parse::<usize>().map_err(|_| {
                    MailError::Protocol(format!("malformed alias index key: {k:?}"))
                })?;
                let alias = serde_json::from_value(i.clone())
                    .map_err(|e| MailError::Protocol(format!("malformed alias entry: {e}")))?;
                indexed.push((pos, alias));
            }
            indexed.sort_by_key(|(pos, _)| *pos);
            Ok(indexed.into_iter().map(|(_, a)| a).collect())
        }
        other => Err(MailError::Protocol(format!(
            "aliases is not a list: {other}"
        ))),
    }
}

/// Credential entries of an account as `(key, @type,
/// credentialId)` triples; the id is the one `x:AppPassword/set`
/// minted, when the entry carries it. Live Stalwart returns an
/// index-keyed dict; a list is also accepted, with the index as
/// key. Missing or null parses as empty. A malformed entry is
/// `Protocol`: silently skipping one could leave an app password
/// alive through a reset.
fn credential_entries(v: &Value) -> Result<Vec<(String, String, Option<String>)>, MailError> {
    let parse = |key: String, entry: &Value| {
        let kind = entry["@type"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| MailError::Protocol(format!("credential without @type: {entry}")))?;
        let id = entry["credentialId"].as_str().map(str::to_string);
        Ok((key, kind, id))
    };
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, entry)| parse(i.to_string(), entry))
            .collect(),
        Value::Object(map) => {
            let mut entries: Vec<(String, String, Option<String>)> = map
                .iter()
                .map(|(key, entry)| parse(key.clone(), entry))
                .collect::<Result<_, MailError>>()?;
            // Numeric keys first in numeric order, so the Password
            // entry kept is deterministic.
            entries.sort_by(|a, b| match (a.0.parse::<usize>(), b.0.parse::<usize>()) {
                (Ok(x), Ok(y)) => x.cmp(&y),
                (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                _ => a.0.cmp(&b.0),
            });
            Ok(entries)
        }
        other => Err(MailError::Protocol(format!(
            "credentials is not a list: {other}"
        ))),
    }
}

/// JSON Pointer segment escaping for patch keys.
fn escape_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

/// True when a `notUpdated` refusal says the address is already in
/// use: some entry's `description` (or `type`) mentions it being
/// taken, case-insensitively ("taken", "already", or the
/// `primaryKeyViolation` type of a duplicate create). Anything else
/// (permission, not found, invalid patch) is not a conflict.
fn alias_refusal_is_taken(not_updated: &Value) -> bool {
    let Some(entries) = not_updated.as_object() else {
        return false;
    };
    entries.values().any(|entry| {
        let texts: Vec<&str> = match entry {
            Value::Object(_) => ["description", "type"]
                .into_iter()
                .filter_map(|k| entry[k].as_str())
                .collect(),
            Value::String(s) => vec![s.as_str()],
            _ => Vec::new(),
        };
        texts.iter().any(|t| {
            let lower = t.to_lowercase();
            // primaryKeyViolation is how a duplicate create
            // that loses a race is refused, with no description.
            lower.contains("taken") || lower.contains("already") || lower == "primarykeyviolation"
        })
    })
}

fn domain_from_value(v: &Value) -> Option<DomainInfo> {
    Some(DomainInfo {
        id: v["id"].as_str()?.to_string(),
        name: v["name"].as_str()?.to_string(),
        catch_all: v["catchAllAddress"].as_str().map(str::to_string),
    })
}

/// JMAP management client, authenticated as a Stalwart admin.
#[derive(Clone)]
pub struct AdminClient {
    base_url: String,
    user: String,
    pass: String,
    http: reqwest::Client,
}

impl AdminClient {
    pub fn new(base_url: String, user: String, pass: String) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            user,
            pass,
            http: shared_client(),
        }
    }

    async fn call(&self, calls: Value) -> Result<Vec<Value>, MailError> {
        let resp = self
            .http
            .post(format!("{}/jmap/", self.base_url))
            .basic_auth(&self.user, Some(&self.pass))
            .json(&json!({ "using": USING_STALWART, "methodCalls": calls }))
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        let v = check_admin(resp).await?;
        let responses = v["methodResponses"]
            .as_array()
            .ok_or_else(|| MailError::Protocol("no methodResponses".into()))?;
        if responses.is_empty() {
            // An HTTP 200 with no method responses at all: callers
            // index `r[0]` (e.g. `list_domains`), which would panic
            // instead of returning a 502. Reject it here, at the one
            // place every management call funnels through.
            return Err(MailError::Protocol("empty methodResponses".into()));
        }
        let out: Vec<Value> = responses.iter().map(|r| r[1].clone()).collect();
        for (i, r) in responses.iter().enumerate() {
            if r[0] == "error" {
                return Err(MailError::Protocol(format!("call {i}: {}", r[1])));
            }
        }
        Ok(out)
    }

    /// Aliases of one mail-server account, in server order. `NotFound`
    /// when the account does not exist.
    pub async fn get_account_aliases(
        &self,
        account_id: &str,
    ) -> Result<Vec<EmailAlias>, MailError> {
        let r = self
            .call(json!([["x:Account/get", {"ids": [account_id], "properties": ["aliases"]}, "g"]]))
            .await?;
        let account = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        parse_alias_list(&account["aliases"])
    }

    /// Replaces an account's whole alias list (index-keyed map: lists
    /// are objects, never arrays, in `x:Account/set`). Callers hold the
    /// API's `organize_lock` across the read and this write, so two
    /// IRIS requests cannot interleave a read-modify-write; only an
    /// out-of-band admin change (WebUI/CLI) could still race it, and
    /// that change would be overwritten. A refused update is
    /// `MailError::Conflict` only when the address is already in use
    /// by another account; any other refusal (permission, not found,
    /// invalid patch) is `MailError::Protocol`.
    pub async fn set_account_aliases(
        &self,
        account_id: &str,
        aliases: &[EmailAlias],
    ) -> Result<(), MailError> {
        let mut map = serde_json::Map::new();
        for (i, a) in aliases.iter().enumerate() {
            map.insert(
                i.to_string(),
                json!({"name": a.name, "domainId": a.domain_id, "enable": a.enabled}),
            );
        }
        let r = self
            .call(json!([["x:Account/set", {"update": {account_id: {"aliases": map}}}, "s"]]))
            .await?;
        if r[0]["notUpdated"]
            .as_object()
            .is_some_and(|o| !o.is_empty())
        {
            let detail = format!("aliases not updated: {}", r[0]["notUpdated"]);
            // Stalwart's exact refusal shape is not fully documented,
            // so this is a best-effort distinction: only a refusal
            // whose description (or type) says the address is taken
            // counts as a conflict.
            if alias_refusal_is_taken(&r[0]["notUpdated"]) {
                return Err(MailError::Conflict(detail));
            }
            return Err(MailError::Protocol(detail));
        }
        Ok(())
    }

    /// Every domain the server knows, with its catch-all target.
    pub async fn list_domains(&self) -> Result<Vec<DomainInfo>, MailError> {
        let r = self
            .call(json!([["x:Domain/get", {"ids": null, "properties": ["name", "catchAllAddress"]}, "g"]]))
            .await?;
        // A malformed list is a protocol error, not an empty
        // server: resolve_domain returning None on garbage
        // would try to create a domain that already exists.
        let list = r[0]["list"]
            .as_array()
            .ok_or_else(|| MailError::Protocol("domain list is not an array".into()))?;
        Ok(list.iter().filter_map(domain_from_value).collect())
    }

    /// One domain by name (case-insensitive), or `None` when the server
    /// has no such domain.
    pub async fn resolve_domain(&self, name: &str) -> Result<Option<DomainInfo>, MailError> {
        Ok(self
            .list_domains()
            .await?
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(name)))
    }

    /// Creates a user account and returns its server id. The caller
    /// supplies the initial password (random, never shown or stored
    /// by IRIS for invites). A refusal saying the address is taken
    /// is `MailError::Conflict`; any other refusal is `Protocol`.
    pub async fn create_user_account(
        &self,
        name: &str,
        domain_id: &str,
        description: &str,
        quota_bytes: i64,
        password: &str,
    ) -> Result<String, MailError> {
        let r = self
            .call(json!([["x:Account/set", {"create": {"new": {
                "@type": "User",
                "name": name,
                "domainId": domain_id,
                "description": description,
                "credentials": {"0": {"@type": "Password", "secret": password}},
                "quotas": {"maxDiskQuota": quota_bytes},
            }}}, "c"]]))
            .await?;
        if let Some(id) = r[0]["created"]["new"]["id"].as_str() {
            return Ok(id.to_string());
        }
        let not_created = &r[0]["notCreated"];
        if alias_refusal_is_taken(not_created) {
            return Err(MailError::Conflict(format!(
                "account not created: {not_created}"
            )));
        }
        Err(MailError::Protocol(format!(
            "account not created: {not_created}"
        )))
    }

    /// Creates a group account (shared mailbox) and returns its
    /// server id. No credentials are sent: a group cannot log in,
    /// members open it with their own login. A refusal saying the
    /// address is taken is `MailError::Conflict`.
    pub async fn create_group_account(
        &self,
        name: &str,
        domain_id: &str,
        description: &str,
        quota_bytes: i64,
    ) -> Result<String, MailError> {
        let r = self
            .call(json!([["x:Account/set", {"create": {"new": {
                "@type": "Group",
                "name": name,
                "domainId": domain_id,
                "description": description,
                "quotas": {"maxDiskQuota": quota_bytes},
            }}}, "c"]]))
            .await?;
        if let Some(id) = r[0]["created"]["new"]["id"].as_str() {
            return Ok(id.to_string());
        }
        let not_created = &r[0]["notCreated"];
        if alias_refusal_is_taken(not_created) {
            return Err(MailError::Conflict(format!(
                "group not created: {not_created}"
            )));
        }
        Err(MailError::Protocol(format!(
            "group not created: {not_created}"
        )))
    }

    /// Adds a group to a user's membership with one atomic patch
    /// path. Idempotent server-side: re-adding a member is the
    /// same set. Other memberships are untouched by construction.
    pub async fn add_member_group(
        &self,
        account_id: &str,
        group_id: &str,
    ) -> Result<(), MailError> {
        self.update_account(
            account_id,
            json!({format!("memberGroupIds/{group_id}"): true}),
        )
        .await
    }

    /// Removes a group from a user's membership with one atomic
    /// patch path. Idempotent: removing a non-member is success.
    pub async fn remove_member_group(
        &self,
        account_id: &str,
        group_id: &str,
    ) -> Result<(), MailError> {
        self.update_account(
            account_id,
            json!({format!("memberGroupIds/{group_id}"): null}),
        )
        .await
    }

    /// Destroys an account. Compensation path for a failed mirror
    /// write after create; also the only server-side removal the
    /// management API offers.
    pub async fn destroy_account(&self, account_id: &str) -> Result<(), MailError> {
        let r = self
            .call(json!([["x:Account/set", {"destroy": [account_id]}, "d"]]))
            .await?;
        let destroyed = r[0]["destroyed"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(account_id)));
        if destroyed {
            return Ok(());
        }
        Err(MailError::Protocol(format!(
            "account not destroyed: {}",
            r[0]["notDestroyed"]
        )))
    }

    /// Reads the account's credential entries. `NotFound` when the
    /// account is gone, `Protocol` on a malformed entry.
    async fn credential_entries_of(
        &self,
        account_id: &str,
    ) -> Result<Vec<(String, String, Option<String>)>, MailError> {
        let r = self
            .call(json!([["x:Account/get", {"ids": [account_id], "properties": ["credentials"]}, "g"]]))
            .await?;
        let account = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        credential_entries(&account["credentials"])
    }

    /// Sets the account password and removes every other
    /// credential. See the module docs: live Stalwart refuses a
    /// whole-`credentials` replace in an update, so this reads the
    /// existing entries and patches by JSON Pointer. The kept
    /// entry's `expiresAt` is nulled and `allowedIps` emptied
    /// (`{}`; null is refused live, it is a set) in the same
    /// update so an old expiry or IP binding cannot carry onto the
    /// new password. After patching, credentials are re-read: read
    /// and patch are separate calls, so a credential another admin
    /// added in between is nulled in a follow-up update, bounded;
    /// extras still appearing after the bound fail `Protocol`
    /// rather than silently surviving the reset.
    pub async fn set_account_password(
        &self,
        account_id: &str,
        password: &str,
    ) -> Result<(), MailError> {
        let entries = self.credential_entries_of(account_id).await?;
        let mut patch = serde_json::Map::new();
        let password_key = entries
            .iter()
            .find(|(_, kind, _)| kind == "Password")
            .map(|(key, _, _)| key.clone());
        for (key, _, _) in &entries {
            if Some(key) != password_key.as_ref() {
                patch.insert(format!("credentials/{}", escape_pointer(key)), Value::Null);
            }
        }
        let kept_key = match &password_key {
            Some(key) => {
                let base = format!("credentials/{}", escape_pointer(key));
                patch.insert(format!("{base}/secret"), json!(password));
                // Fresh password, fresh entry: clear any expiry or
                // IP binding the old secret carried. Sent even
                // when absent. Live probe 18 Dec 2026: expiresAt
                // null accepted, allowedIps null refused
                // invalidPatch (set/map), allowedIps {} accepted.
                patch.insert(format!("{base}/expiresAt"), Value::Null);
                patch.insert(format!("{base}/allowedIps"), json!({}));
                key.clone()
            }
            None => {
                // No password credential to patch (for example an
                // account left with only a passkey). Add one at a
                // free numeric key; other entries are nulled above.
                // A new entry carries no expiry or IP binding.
                let mut n = 0;
                while entries.iter().any(|(key, _, _)| key == &n.to_string()) {
                    n += 1;
                }
                patch.insert(
                    format!("credentials/{n}"),
                    json!({"@type": "Password", "secret": password}),
                );
                n.to_string()
            }
        };
        self.update_account(account_id, Value::Object(patch))
            .await?;

        // Close the read/patch race: an entry added between the
        // first read and the patch was not in the patch and would
        // survive. Re-read and null extras, a bounded number of
        // cleanup rounds, each verified by the next re-read.
        for _ in 0..3 {
            let now = self.credential_entries_of(account_id).await?;
            let kept_ok = now
                .iter()
                .any(|(key, kind, _)| key == &kept_key && kind == "Password");
            if !kept_ok {
                return Err(MailError::Protocol(format!(
                    "password credential {kept_key} missing after update"
                )));
            }
            let extras: Vec<&String> = now
                .iter()
                .map(|(key, _, _)| key)
                .filter(|key| *key != &kept_key)
                .collect();
            if extras.is_empty() {
                return Ok(());
            }
            let mut cleanup = serde_json::Map::new();
            for key in extras {
                cleanup.insert(format!("credentials/{}", escape_pointer(key)), Value::Null);
            }
            self.update_account(account_id, Value::Object(cleanup))
                .await?;
        }
        // Final check after the last cleanup round.
        let now = self.credential_entries_of(account_id).await?;
        if now
            .iter()
            .all(|(key, kind, _)| key == &kept_key && kind == "Password")
            && now.len() == 1
        {
            return Ok(());
        }
        Err(MailError::Protocol(
            "extra credentials keep appearing during password reset".into(),
        ))
    }

    /// Removes one app password from an account by the id
    /// `x:AppPassword/set` minted, without the account's own
    /// credential: agent-key revoke, user disable, and password
    /// set must kill the key's dedicated credential even when no
    /// session for that mailbox exists. Returns `true` only when
    /// the entry was found, nulled, and verified gone on re-read.
    /// `false` means no entry carried that id (already gone, or
    /// the live shape does not expose it); the caller must not
    /// record the credential as destroyed on `false` alone.
    pub async fn remove_app_password(
        &self,
        account_id: &str,
        credential_id: &str,
    ) -> Result<bool, MailError> {
        let entries = self.credential_entries_of(account_id).await?;
        let Some((key, _, _)) = entries
            .iter()
            .find(|(_, kind, id)| kind == "AppPassword" && id.as_deref() == Some(credential_id))
        else {
            return Ok(false);
        };
        let patch = json!({ format!("credentials/{}", escape_pointer(key)): Value::Null });
        self.update_account(account_id, patch).await?;
        let now = self.credential_entries_of(account_id).await?;
        if now
            .iter()
            .any(|(_, _, id)| id.as_deref() == Some(credential_id))
        {
            return Err(MailError::Protocol(format!(
                "app password {credential_id} still present after removal"
            )));
        }
        Ok(true)
    }

    /// Sets the account `description` (the display name written at
    /// create). Same field on the Group variant, so a shared
    /// mailbox rename syncs to Stalwart instead of drifting.
    /// Live behavior is UNVERIFIED; tests use a fake server.
    pub async fn set_account_description(
        &self,
        account_id: &str,
        description: &str,
    ) -> Result<(), MailError> {
        self.update_account(account_id, json!({"description": description}))
            .await
    }

    /// Sets the disk quota (`quotas.maxDiskQuota`, bytes). The
    /// JSON Pointer patch key changes only that entry; patching
    /// the whole `quotas` map would drop every other per-account
    /// limit an operator set.
    pub async fn set_account_quota(
        &self,
        account_id: &str,
        quota_bytes: i64,
    ) -> Result<(), MailError> {
        self.update_account(account_id, json!({"quotas/maxDiskQuota": quota_bytes}))
            .await
    }

    /// Reads the disk quota back. `None` when the account carries no
    /// explicit `maxDiskQuota` cap. `NotFound` when the account does
    /// not exist.
    pub async fn get_account_quota(&self, account_id: &str) -> Result<Option<i64>, MailError> {
        let r = self
            .call(json!([["x:Account/get", {"ids": [account_id], "properties": ["quotas"]}, "g"]]))
            .await?;
        let account = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        Ok(account["quotas"]["maxDiskQuota"].as_i64())
    }

    /// One `x:Account/set` update with refusal mapping shared by the
    /// password and quota writes.
    async fn update_account(&self, account_id: &str, patch: Value) -> Result<(), MailError> {
        let r = self
            .call(json!([["x:Account/set", {"update": {account_id: patch}}, "u"]]))
            .await?;
        // Success needs positive confirmation: `updated` must be
        // an object holding this account id (live Stalwart sends
        // {"m": null}), and `notUpdated` must be absent, null, or
        // an empty object. Anything else is a refusal or a
        // malformed answer and must never pass silently: a
        // notUpdated keyed by another account, a non-object
        // notUpdated, or a missing updated entry all fail here.
        let not_updated = &r[0]["notUpdated"];
        let refusals = match not_updated {
            Value::Null => None,
            Value::Object(map) if map.is_empty() => None,
            Value::Object(map) => Some(map),
            _ => {
                return Err(MailError::Protocol(format!(
                    "account update malformed notUpdated: {not_updated}"
                )))
            }
        };
        if let Some(refusals) = refusals {
            let refusal = refusals.get(account_id).unwrap_or(&Value::Null);
            // Stalwart enforces password strength itself. Live
            // 18 Dec 2026: secret "pilotpilot" refused
            // invalidProperties, properties ["secret"], with a
            // description naming the repeat pattern. That is a
            // user-fixable weak password, not a server fault, so
            // it gets its own variant. Other refusals stay
            // Protocol.
            let weak_secret = refusal["type"] == "invalidProperties"
                && refusal["properties"].as_array().is_some_and(|props| {
                    props.iter().any(|prop| {
                        prop.as_str()
                            .is_some_and(|prop| prop == "secret" || prop.ends_with("/secret"))
                    })
                });
            if weak_secret {
                let description = refusal["description"]
                    .as_str()
                    .unwrap_or("Password is too weak.")
                    .to_string();
                return Err(MailError::WeakPassword(description));
            }
            return Err(MailError::Protocol(format!(
                "account not updated: {}",
                r[0]["notUpdated"]
            )));
        }
        match &r[0]["updated"] {
            Value::Object(map) if map.contains_key(account_id) => Ok(()),
            other => Err(MailError::Protocol(format!(
                "account update unconfirmed, updated: {other}"
            ))),
        }
    }

    /// Creates a domain with server defaults (automatic DKIM,
    /// manual DNS) and returns its server id. A refusal saying
    /// the name is taken is `MailError::Conflict`.
    pub async fn create_domain(&self, name: &str) -> Result<String, MailError> {
        let r = self
            .call(json!([["x:Domain/set", {"create": {"new": {"name": name}}}, "c"]]))
            .await?;
        if let Some(id) = r[0]["created"]["new"]["id"].as_str() {
            return Ok(id.to_string());
        }
        let not_created = &r[0]["notCreated"];
        if alias_refusal_is_taken(not_created) {
            return Err(MailError::Conflict(format!(
                "domain not created: {not_created}"
            )));
        }
        Err(MailError::Protocol(format!(
            "domain not created: {not_created}"
        )))
    }

    /// Destroys a domain. Compensation path only: Slice 4 has no
    /// delete-domain endpoint.
    pub async fn destroy_domain(&self, domain_id: &str) -> Result<(), MailError> {
        let r = self
            .call(json!([["x:Domain/set", {"destroy": [domain_id]}, "d"]]))
            .await?;
        // Require the destroyed list to name the domain, as
        // destroy_account does. An empty Set result confirms
        // nothing; the caller must audit the orphan instead.
        let destroyed = r[0]["destroyed"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(domain_id)));
        if destroyed {
            return Ok(());
        }
        Err(MailError::Protocol(format!(
            "domain not destroyed: {}",
            r[0]["notDestroyed"]
        )))
    }

    /// The domain's server-set `dnsZoneFile` (BIND zone format):
    /// the exact records Stalwart expects in public DNS, DKIM
    /// public keys included. `NotFound` when the domain is gone.
    pub async fn domain_zone_file(&self, domain_id: &str) -> Result<String, MailError> {
        let r = self
            .call(json!([["x:Domain/get", {"ids": [domain_id], "properties": ["name", "dnsZoneFile"]}, "g"]]))
            .await?;
        // Malformed list is a protocol error (502), not 404:
        // the mirror exists, the server answer is broken.
        let list = r[0]["list"]
            .as_array()
            .ok_or_else(|| MailError::Protocol("domain list is not an array".into()))?;
        let domain = list.first().ok_or(MailError::NotFound)?;
        domain["dnsZoneFile"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| MailError::Protocol("domain has no dnsZoneFile".into()))
    }

    /// Sets a domain's catch-all target (`None` disables it, so
    /// unknown recipients are rejected again).
    pub async fn set_catch_all(
        &self,
        domain_id: &str,
        target: Option<&str>,
    ) -> Result<(), MailError> {
        let r = self
            .call(json!([["x:Domain/set", {"update": {domain_id: {"catchAllAddress": target}}}, "s"]]))
            .await?;
        if r[0]["notUpdated"]
            .as_object()
            .is_some_and(|o| !o.is_empty())
        {
            return Err(MailError::Protocol(format!(
                "catch-all not updated: {}",
                r[0]["notUpdated"]
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    /// Minimal fake admin server: answers every request with the same
    /// fixed status and body, then closes the connection. The accept
    /// loop gives up after 5s idle, so the task ends on its own.
    async fn fake_admin_server(status: u16, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut expected: Option<usize> = None;
                let mut complete = false;
                while !complete {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        break;
                    };
                    if n == 0 {
                        break;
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
                            complete = true;
                        }
                    }
                }
                let reason = match status {
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    _ => "OK",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });
        base_url
    }

    fn set_response(not_updated: Value) -> String {
        serde_json::to_string(&json!({"methodResponses": [[
            "x:Account/set",
            {"accountId": "acct", "updated": {}, "notUpdated": not_updated},
            "s"
        ]]}))
        .unwrap()
    }

    #[tokio::test]
    async fn admin_401_and_403_are_unavailable_not_auth() {
        for (status, want) in [(401u16, "HTTP 401"), (403u16, "HTTP 403")] {
            let base = fake_admin_server(status, String::new()).await;
            let client = AdminClient::new(base, "admin".into(), "secret".into());
            let err = client.get_account_aliases("acct").await.unwrap_err();
            assert!(
                matches!(err, MailError::Unavailable(ref m) if m.contains("management API auth failed") && m.contains(want)),
                "status {status} gave {err:?}, want Unavailable mentioning {want}"
            );
        }
    }

    #[tokio::test]
    async fn empty_method_responses_is_protocol_not_panic() {
        // An HTTP 200 with no method responses at all: without the
        // guard in `call`, `list_domains` would index `r[0]` on an
        // empty vector and panic instead of returning a 502.
        let base = fake_admin_server(200, r#"{"methodResponses":[]}"#.to_string()).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.list_domains().await,
            Err(MailError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn set_aliases_taken_is_conflict_other_refusal_is_protocol() {
        let alias = EmailAlias {
            name: "sales".into(),
            domain_id: "d1".into(),
            enabled: true,
        };
        let taken = fake_admin_server(
            200,
            set_response(json!({"acct": {"type": "invalidPatch", "description": "address taken"}})),
        )
        .await;
        let client = AdminClient::new(taken, "admin".into(), "secret".into());
        assert!(matches!(
            client
                .set_account_aliases("acct", std::slice::from_ref(&alias))
                .await,
            Err(MailError::Conflict(_))
        ));
        let forbidden = fake_admin_server(
            200,
            set_response(json!({"acct": {"type": "forbidden", "description": "not permitted"}})),
        )
        .await;
        let client = AdminClient::new(forbidden, "admin".into(), "secret".into());
        assert!(matches!(
            client.set_account_aliases("acct", &[alias]).await,
            Err(MailError::Protocol(_))
        ));
    }

    fn account_set_response(result: Value) -> String {
        serde_json::to_string(&json!({"methodResponses": [[
            "x:Account/set", result, "c"
        ]]}))
        .unwrap()
    }

    #[tokio::test]
    async fn create_user_returns_id_and_taken_is_conflict() {
        let created = fake_admin_server(
            200,
            account_set_response(json!({"created": {"new": {"id": "acct-1"}}, "notCreated": {}})),
        )
        .await;
        let client = AdminClient::new(created, "admin".into(), "secret".into());
        assert_eq!(
            client
                .create_user_account("alice", "d1", "Alice", 1024, "random-pass")
                .await
                .unwrap(),
            "acct-1"
        );
        let taken = fake_admin_server(
            200,
            account_set_response(json!({"created": {}, "notCreated": {
                "new": {"type": "invalidProperties", "description": "address already exists"}
            }})),
        )
        .await;
        let client = AdminClient::new(taken, "admin".into(), "secret".into());
        assert!(matches!(
            client
                .create_user_account("alice", "d1", "Alice", 1024, "random-pass")
                .await,
            Err(MailError::Conflict(_))
        ));
        let refused = fake_admin_server(
            200,
            account_set_response(json!({"created": {}, "notCreated": {
                "new": {"type": "forbidden", "description": "not permitted"}
            }})),
        )
        .await;
        let client = AdminClient::new(refused, "admin".into(), "secret".into());
        assert!(matches!(
            client
                .create_user_account("alice", "d1", "Alice", 1024, "random-pass")
                .await,
            Err(MailError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn destroy_and_update_refusals_are_protocol() {
        let destroyed = fake_admin_server(
            200,
            account_set_response(json!({"destroyed": ["acct-1"], "notDestroyed": {}})),
        )
        .await;
        let client = AdminClient::new(destroyed, "admin".into(), "secret".into());
        client.destroy_account("acct-1").await.unwrap();

        let kept = fake_admin_server(
            200,
            account_set_response(json!({"destroyed": [], "notDestroyed": {
                "acct-1": {"type": "forbidden"}
            }})),
        )
        .await;
        let client = AdminClient::new(kept, "admin".into(), "secret".into());
        assert!(matches!(
            client.destroy_account("acct-1").await,
            Err(MailError::Protocol(_))
        ));

        let updated = fake_admin_server(
            200,
            account_set_response(json!({"updated": {"acct-1": {}}, "notUpdated": {}})),
        )
        .await;
        let client = AdminClient::new(updated, "admin".into(), "secret".into());
        // set_account_password reads credentials first; its shapes
        // are covered by set_password_patches_credential_secret.
        client.set_account_quota("acct-1", 2048).await.unwrap();
        client
            .set_account_description("acct-1", "Hello Team")
            .await
            .unwrap();

        let refused = fake_admin_server(
            200,
            account_set_response(json!({"updated": {}, "notUpdated": {
                "acct-1": {"type": "invalidPatch", "description": "bad key"}
            }})),
        )
        .await;
        let client = AdminClient::new(refused, "admin".into(), "secret".into());
        assert!(matches!(
            client.set_account_quota("acct-1", 2048).await,
            Err(MailError::Protocol(_))
        ));

        // Live 18 Dec 2026: Stalwart strength gate refuses a
        // repeated-word secret. That maps to WeakPassword with
        // the server description, not Protocol.
        let weak = fake_admin_server(
            200,
            account_set_response(json!({"updated": {}, "notUpdated": {
                "acct-1": {
                    "type": "invalidProperties",
                    "description": "Password is too weak. Repeats are only slightly harder to guess.",
                    "properties": ["secret"]
                }
            }})),
        )
        .await;
        let client = AdminClient::new(weak, "admin".into(), "secret".into());
        match client.set_account_quota("acct-1", 2048).await {
            Err(MailError::WeakPassword(message)) => {
                assert!(message.contains("too weak"), "{message}");
            }
            other => panic!("expected WeakPassword, got {other:?}"),
        }

        // No refusal shape may pass silently, and a valid update
        // confirmed live-style ({"acct-1": null}, notUpdated null
        // or absent) must not be rejected.
        for (shape, ok) in [
            (
                json!({"updated": {"acct-1": null}, "notUpdated": null}),
                true,
            ),
            (json!({"updated": {"acct-1": null}}), true),
            (json!({"updated": {"acct-1": null}, "notUpdated": {}}), true),
            // Refusal keyed by another account.
            (
                json!({"updated": {}, "notUpdated": {"other": {"type": "forbidden"}}}),
                false,
            ),
            // Malformed notUpdated.
            (
                json!({"updated": {"acct-1": null}, "notUpdated": "no"}),
                false,
            ),
            (
                json!({"updated": {"acct-1": null}, "notUpdated": []}),
                false,
            ),
            // Refusal entry without a type.
            (
                json!({"updated": {}, "notUpdated": {"acct-1": {"description": "x"}}}),
                false,
            ),
            // invalidProperties without secret stays Protocol.
            (
                json!({"updated": {}, "notUpdated": {"acct-1": {
                    "type": "invalidProperties", "properties": ["quotas"]}}}),
                false,
            ),
            // No confirmation at all.
            (json!({"updated": {}, "notUpdated": {}}), false),
            (json!({"notUpdated": {}}), false),
            (json!({"updated": null, "notUpdated": {}}), false),
            (json!({"updated": {"other": null}, "notUpdated": {}}), false),
        ] {
            let server = fake_admin_server(200, account_set_response(shape.clone())).await;
            let client = AdminClient::new(server, "admin".into(), "secret".into());
            let result = client.set_account_quota("acct-1", 2048).await;
            if ok {
                assert!(result.is_ok(), "{shape}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(MailError::Protocol(_))),
                    "{shape}: {result:?}"
                );
            }
        }
    }

    /// Fake admin server that records request bodies.
    async fn capturing_admin_server(body: String) -> (String, Arc<Mutex<Vec<Value>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_task = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected: Option<usize> = None;
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    if expected.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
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
                    if expected.is_some_and(|end| bytes.len() >= end) {
                        break;
                    }
                }
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    if let Ok(v) = serde_json::from_slice::<Value>(&bytes[end + 4..]) {
                        seen_task.lock().unwrap().push(v);
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });
        (base_url, seen)
    }

    #[tokio::test]
    async fn set_quota_patches_only_max_disk_quota() {
        let (base, seen) = capturing_admin_server(account_set_response(
            json!({"updated": {"acct-1": {}}, "notUpdated": {}}),
        ))
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client.set_account_quota("acct-1", 2048).await.unwrap();
        let seen = seen.lock().unwrap();
        let patch = &seen[0]["methodCalls"][0][1]["update"]["acct-1"];
        assert_eq!(
            patch,
            &json!({"quotas/maxDiskQuota": 2048}),
            "quota patch must not replace the whole quotas map"
        );
    }

    #[tokio::test]
    async fn get_quota_reads_max_disk_quota() {
        let body = serde_json::to_string(&json!({"methodResponses": [[
            "x:Account/get",
            {"list": [{"id": "acct-1", "quotas": {"maxDiskQuota": 4096}}], "notFound": []},
            "g"
        ]]}))
        .unwrap();
        let base = fake_admin_server(200, body).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert_eq!(
            client.get_account_quota("acct-1").await.unwrap(),
            Some(4096)
        );

        let body = serde_json::to_string(&json!({"methodResponses": [[
            "x:Account/get",
            {"list": [], "notFound": ["acct-x"]},
            "g"
        ]]}))
        .unwrap();
        let base = fake_admin_server(200, body).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.get_account_quota("acct-x").await,
            Err(MailError::NotFound)
        ));
    }

    #[test]
    fn alias_list_parses_array_and_indexed_map() {
        let from_array = parse_alias_list(&json!([
            {"name": "a", "domainId": "d1", "enable": true},
            {"name": "b", "domainId": "d1"},
        ]))
        .unwrap();
        assert_eq!(from_array.len(), 2);
        assert_eq!(from_array[0].name, "a");
        // A missing `enable` flag means enabled.
        assert!(from_array[1].enabled);
        let from_map = parse_alias_list(&json!({
            "1": {"name": "b", "domainId": "d1", "enable": false},
            "0": {"name": "a", "domainId": "d1", "enable": true},
        }))
        .unwrap();
        assert_eq!(
            from_map,
            vec![
                EmailAlias {
                    name: "a".into(),
                    domain_id: "d1".into(),
                    enabled: true
                },
                EmailAlias {
                    name: "b".into(),
                    domain_id: "d1".into(),
                    enabled: false
                },
            ]
        );
        // A missing or null `aliases` field parses as empty (a fresh
        // account legitimately has no aliases field).
        assert!(parse_alias_list(&json!(null)).unwrap().is_empty());
        // A present-but-wrong-typed value is an error, never empty.
        assert!(matches!(
            parse_alias_list(&json!("x")),
            Err(MailError::Protocol(_))
        ));
        assert!(matches!(
            parse_alias_list(&json!(42)),
            Err(MailError::Protocol(_))
        ));
        assert!(matches!(
            parse_alias_list(&json!(true)),
            Err(MailError::Protocol(_))
        ));
        // One malformed entry among good ones errors instead of
        // silently dropping it (a truncated parse could delete real
        // aliases on the next whole-list write).
        assert!(matches!(
            parse_alias_list(&json!([
                {"name": "a", "domainId": "d1"},
                {"name": "b"},
            ])),
            Err(MailError::Protocol(_))
        ));
        assert!(matches!(
            parse_alias_list(&json!({
                "0": {"name": "a", "domainId": "d1"},
                "x": {"name": "b", "domainId": "d1"},
            })),
            Err(MailError::Protocol(_))
        ));
    }

    #[test]
    fn alias_refusal_taken_only_on_taken_or_already() {
        // The shape the API fake returns for a taken address.
        assert!(alias_refusal_is_taken(&json!({
            "acct-me": {"type": "invalidPatch", "description": "address taken"}
        })));
        assert!(alias_refusal_is_taken(&json!({
            "acct-me": {"type": "invalidPatch", "description": "Address Already In Use"}
        })));
        // Other refusals are not conflicts.
        assert!(!alias_refusal_is_taken(&json!({
            "acct-me": {"type": "forbidden", "description": "not permitted"}
        })));
        assert!(!alias_refusal_is_taken(&json!({
            "acct-me": {"type": "notFound", "description": "no such account"}
        })));
        assert!(!alias_refusal_is_taken(&json!({})));
        // Duplicate create losing a race: primaryKeyViolation
        // with no description is still a conflict, so the
        // caller re-resolves and adopts.
        assert!(alias_refusal_is_taken(&json!({
            "new": {"type": "primaryKeyViolation"}
        })));
    }

    #[tokio::test]
    async fn domain_destroy_needs_confirmation_and_malformed_list_is_protocol() {
        let body = |result: Value| {
            serde_json::to_string(&json!({"methodResponses": [["x:Domain/set", result, "d"]]}))
                .unwrap()
        };
        // Empty Set result confirms nothing.
        let base = fake_admin_server(200, body(json!({}))).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.destroy_domain("d1").await,
            Err(MailError::Protocol(_))
        ));
        let base = fake_admin_server(200, body(json!({"destroyed": ["d1"]}))).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(client.destroy_domain("d1").await.is_ok());
        // Malformed domain list: protocol, not NotFound/empty.
        let base = fake_admin_server(200, body(json!({}))).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.domain_zone_file("d1").await,
            Err(MailError::Protocol(_))
        ));
        let base = fake_admin_server(200, body(json!({"list": []}))).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.domain_zone_file("d1").await,
            Err(MailError::NotFound)
        ));
        let base = fake_admin_server(200, body(json!({}))).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.list_domains().await,
            Err(MailError::Protocol(_))
        ));
        // Duplicate domain create refused as primaryKeyViolation
        // is Conflict, so the handler adopts instead of 502.
        let base = fake_admin_server(
            200,
            body(json!({"notCreated": {"new": {"type": "primaryKeyViolation"}}})),
        )
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.create_domain("company.id").await,
            Err(MailError::Conflict(_))
        ));
    }

    #[test]
    fn domain_parses_catch_all_and_missing_target() {
        let with = domain_from_value(
            &json!({"id": "d1", "name": "x.id", "catchAllAddress": "postmaster@x.id"}),
        )
        .unwrap();
        assert_eq!(with.catch_all.as_deref(), Some("postmaster@x.id"));
        let without =
            domain_from_value(&json!({"id": "d1", "name": "x.id", "catchAllAddress": null}))
                .unwrap();
        assert_eq!(without.catch_all, None);
        assert!(domain_from_value(&json!({"name": "x.id"})).is_none());
    }

    #[test]
    fn alias_address_is_local_at_domain() {
        let a = EmailAlias {
            name: "sales".into(),
            domain_id: "d1".into(),
            enabled: true,
        };
        assert_eq!(a.address("x.id"), "sales@x.id");
    }

    /// Fake admin server that records request bodies and answers
    /// from a queue of canned bodies, one per request.
    async fn capturing_admin_server_multi(
        answers: Vec<String>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            let mut answers = answers.into_iter();
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected: Option<usize> = None;
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..n]);
                    if expected.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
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
                let text = String::from_utf8_lossy(&bytes).to_string();
                let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                seen2.lock().unwrap().push(body);
                let answer = answers.next().unwrap_or_else(|| "{}".to_string());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    answer.len(),
                    answer
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });
        (base_url, seen)
    }

    #[tokio::test]
    async fn create_group_sends_no_credentials() {
        let (base, seen) = capturing_admin_server_multi(vec![account_set_response(
            json!({"created": {"new": {"id": "grp-1"}}, "notCreated": {}}),
        )])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert_eq!(
            client
                .create_group_account("hello", "d1", "Hello", 2048)
                .await
                .unwrap(),
            "grp-1"
        );
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        let sent: Value = serde_json::from_str(&bodies[0]).unwrap();
        let create = &sent["methodCalls"][0][1]["create"]["new"];
        assert_eq!(create["@type"], "Group");
        assert_eq!(create["name"], "hello");
        assert_eq!(create["quotas"]["maxDiskQuota"], 2048);
        assert!(
            create.get("credentials").is_none(),
            "a group must never carry a credential: {create}"
        );
    }

    #[tokio::test]
    async fn add_and_remove_member_group_are_single_patch_paths() {
        // Add: one request, patch path true, no read-modify-write
        // that could clobber other memberships.
        let (base, seen) = capturing_admin_server_multi(vec![account_set_response(
            json!({"updated": {"acct-1": {}}, "notUpdated": {}}),
        )])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client.add_member_group("acct-1", "g-new").await.unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        let sent: Value = serde_json::from_str(&bodies[0]).unwrap();
        assert_eq!(
            sent["methodCalls"][0][1]["update"]["acct-1"],
            json!({"memberGroupIds/g-new": true})
        );

        // Remove: same shape, null.
        let (base, seen) = capturing_admin_server_multi(vec![account_set_response(
            json!({"updated": {"acct-1": {}}, "notUpdated": {}}),
        )])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client.remove_member_group("acct-1", "g-new").await.unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        let sent: Value = serde_json::from_str(&bodies[0]).unwrap();
        assert_eq!(
            sent["methodCalls"][0][1]["update"]["acct-1"],
            json!({"memberGroupIds/g-new": null})
        );
    }

    fn account_get_response(account: Value) -> String {
        serde_json::to_string(&json!({"methodResponses": [[
            "x:Account/get", {"list": [account], "notFound": []}, "g"
        ]]}))
        .unwrap()
    }

    #[tokio::test]
    async fn remove_app_password_nulls_only_the_named_credential() {
        let with_agent = || {
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "Password", "credentialId": "c0"},
                "1": {"@type": "AppPassword", "credentialId": "cred-agent"},
                "2": {"@type": "AppPassword", "credentialId": "cred-other"},
            }}))
        };
        let without_agent = || {
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "Password", "credentialId": "c0"},
                "2": {"@type": "AppPassword", "credentialId": "cred-other"},
            }}))
        };
        let updated = || account_set_response(json!({"updated": {"acct-1": {}}, "notUpdated": {}}));
        let (base, seen) =
            capturing_admin_server_multi(vec![with_agent(), updated(), without_agent()]).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(client
            .remove_app_password("acct-1", "cred-agent")
            .await
            .unwrap());
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3, "get, patch, re-read");
        let set: Value = serde_json::from_str(&bodies[1]).unwrap();
        assert_eq!(
            set["methodCalls"][0][1]["update"]["acct-1"],
            json!({"credentials/1": null}),
            "only the named credential is nulled"
        );

        // No entry carries the id: false, and no patch is sent.
        // The caller must not record a destroy on this alone.
        let (base, seen) = capturing_admin_server_multi(vec![without_agent()]).await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(!client
            .remove_app_password("acct-1", "cred-agent")
            .await
            .unwrap());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn set_password_patches_credential_secret() {
        // Live shape (pilot 17 Dec 2026): credentials is a dict,
        // the Password entry carries allowedIps/credentialId/
        // expiresAt. A whole-map replace was refused invalidPatch;
        // the update must be pointer patches only.
        let (base, seen) = capturing_admin_server_multi(vec![
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "Password",
                      "allowedIps": {"203.0.113.7": true},
                      "credentialId": "c0",
                      "expiresAt": "2026-01-01T00:00:00Z"},
                "1": {"@type": "AppPassword", "credentialId": "c1"},
                "2": {"@type": "Password", "credentialId": "c2"},
            }})),
            account_set_response(json!({"updated": {"acct-1": {}}, "notUpdated": {}})),
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "Password", "allowedIps": {},
                      "credentialId": "c0", "expiresAt": null},
            }})),
        ])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client
            .set_account_password("acct-1", "new-pass")
            .await
            .unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3, "get credentials, patch, re-read");
        let get: Value = serde_json::from_str(&bodies[0]).unwrap();
        assert_eq!(get["methodCalls"][0][0], "x:Account/get");
        assert_eq!(
            get["methodCalls"][0][1]["properties"],
            json!(["credentials"])
        );
        let set: Value = serde_json::from_str(&bodies[1]).unwrap();
        let patch = &set["methodCalls"][0][1]["update"]["acct-1"];
        assert_eq!(
            patch,
            &json!({
                "credentials/0/secret": "new-pass",
                "credentials/0/expiresAt": null,
                "credentials/0/allowedIps": {},
                "credentials/1": null,
                "credentials/2": null,
            }),
            "pointer patch only, expiry and IP binding cleared, \
             never a whole credentials map"
        );
    }

    #[tokio::test]
    async fn set_password_accepts_list_and_adds_when_missing() {
        // List shape: index is the key.
        let (base, seen) = capturing_admin_server_multi(vec![
            account_get_response(json!({"id": "acct-1", "credentials": [
                {"@type": "AppPassword"},
                {"@type": "Password"},
            ]})),
            account_set_response(json!({"updated": {"acct-1": {}}, "notUpdated": {}})),
            account_get_response(json!({"id": "acct-1", "credentials": {
                "1": {"@type": "Password"},
            }})),
        ])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client
            .set_account_password("acct-1", "new-pass")
            .await
            .unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3, "get, patch, re-read");
        let set: Value = serde_json::from_str(&bodies[1]).unwrap();
        assert_eq!(
            set["methodCalls"][0][1]["update"]["acct-1"],
            json!({
                "credentials/0": null,
                "credentials/1/secret": "new-pass",
                "credentials/1/expiresAt": null,
                "credentials/1/allowedIps": {},
            }),
            "clears sent even when the fields were absent"
        );

        // No Password entry: add one at a free key, null the rest.
        let (base, seen) = capturing_admin_server_multi(vec![
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "AppPassword"},
            }})),
            account_set_response(json!({"updated": {"acct-1": {}}, "notUpdated": {}})),
            account_get_response(json!({"id": "acct-1", "credentials": {
                "1": {"@type": "Password"},
            }})),
        ])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client
            .set_account_password("acct-1", "new-pass")
            .await
            .unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 3, "get, patch, re-read");
        let set: Value = serde_json::from_str(&bodies[1]).unwrap();
        assert_eq!(
            set["methodCalls"][0][1]["update"]["acct-1"],
            json!({
                "credentials/0": null,
                "credentials/1": {"@type": "Password", "secret": "new-pass"},
            })
        );

        // Account gone: NotFound, no update sent.
        let (base, seen) = capturing_admin_server_multi(vec![serde_json::to_string(
            &json!({"methodResponses": [[
                "x:Account/get", {"list": [], "notFound": ["acct-x"]}, "g"
            ]]}),
        )
        .unwrap()])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.set_account_password("acct-x", "new-pass").await,
            Err(MailError::NotFound)
        ));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn set_password_nulls_credential_added_during_reset() {
        // Read/patch race: another admin adds an app password
        // between the first read and the patch. The re-read must
        // see it, null it, and verify it is gone.
        let kept = || {
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "Password", "credentialId": "c0"},
            }}))
        };
        let with_extra = || {
            account_get_response(json!({"id": "acct-1", "credentials": {
                "0": {"@type": "Password", "credentialId": "c0"},
                "1": {"@type": "AppPassword", "credentialId": "c1"},
            }}))
        };
        let updated = || account_set_response(json!({"updated": {"acct-1": {}}, "notUpdated": {}}));
        let (base, seen) =
            capturing_admin_server_multi(vec![kept(), updated(), with_extra(), updated(), kept()])
                .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        client
            .set_account_password("acct-1", "new-pass")
            .await
            .unwrap();
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 5, "get, patch, re-read, cleanup, re-read");
        let cleanup: Value = serde_json::from_str(&bodies[3]).unwrap();
        assert_eq!(
            cleanup["methodCalls"][0][1]["update"]["acct-1"],
            json!({"credentials/1": null}),
            "the raced-in credential is nulled"
        );

        // Extras that keep appearing past the bound fail Protocol
        // instead of looping forever or silently surviving.
        let (base, seen) = capturing_admin_server_multi(vec![
            kept(),
            updated(),
            with_extra(),
            updated(),
            with_extra(),
            updated(),
            with_extra(),
            updated(),
            with_extra(),
        ])
        .await;
        let client = AdminClient::new(base, "admin".into(), "secret".into());
        assert!(matches!(
            client.set_account_password("acct-1", "new-pass").await,
            Err(MailError::Protocol(_))
        ));
        assert_eq!(seen.lock().unwrap().len(), 9, "bounded cleanup rounds");
    }
}
