//! Minimal JMAP client. Every call uses the end user's own credentials
//! (never an admin credential), per TRD §5.
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use iris_config::limits::{
    MAX_CLEAR_KEYWORD_BATCHES, MAX_DESTROY_PER_CALL, MAX_PREVIEW_TEXT, MAX_THREAD_BODY_BYTES,
    MAX_THREAD_FETCH_BATCH, MAX_THREAD_MESSAGES,
};
use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;

pub mod admin;
pub mod calendar;
pub mod dmarc;
pub mod html;
pub mod imap;

pub use calendar::{CalendarEvent, CalendarEventInput, CalendarInfo, Recurrence};

#[derive(Debug, Error)]
pub enum MailError {
    #[error("mail server unavailable: {0}")]
    Unavailable(String),
    /// The relay answered with an HTTP error (auth failure, rate
    /// limit, server error): a definitive refusal, so another relay
    /// may succeed. Transport errors (no HTTP response at all) stay
    /// `Unavailable`: the outcome is unknown there, and retrying
    /// elsewhere could double-send.
    #[error("relay failed: {0}")]
    RelayFailed(String),
    #[error("authentication failed")]
    Auth,
    #[error("not found")]
    NotFound,
    #[error("unexpected response: {0}")]
    Protocol(String),
    /// The mail server refused to send (e.g. recipient rejected).
    #[error("rejected: {0}")]
    Rejected(String),
    /// The mail server refused a change because the address is already
    /// in use by another account (alias creation).
    #[error("conflict: {0}")]
    Conflict(String),
    /// A folder still holds messages, so it cannot be deleted.
    #[error("folder is not empty")]
    NotEmpty,
    /// The id a save/send wanted to replace is a real message, not a
    /// draft. Destroying it would delete mail the user never meant to
    /// discard; the caller must refuse instead.
    #[error("not a draft")]
    NotDraft,
    /// The account is over its storage quota, so an import cannot
    /// land. Distinct from a per-message refusal: retrying the
    /// next message will fail the same way until space is freed.
    #[error("mailbox over quota")]
    OverQuota,
    /// Stalwart refused a new password as too weak (its own
    /// zxcvbn-style strength gate, live 18 Dec 2026). Carries the
    /// server description, which names the pattern, never the
    /// secret, so the API may show it to the user.
    #[error("password too weak: {0}")]
    WeakPassword(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageSummary {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub preview: String,
    pub received_at: String,
    pub is_read: bool,
    pub is_draft: bool,
    pub has_attachment: bool,
    pub size_bytes: u64,
    /// `$flagged` keyword.
    pub is_starred: bool,
    /// IRIS labels: the message's keywords that are valid label names
    /// (no `$` system keywords), sorted.
    pub labels: Vec<String>,
    /// JMAP thread this message belongs to (`Email.threadId`). `None`
    /// when the server did not report one; the web then treats the
    /// message as a thread of its own.
    pub thread_id: Option<String>,
}

/// One JMAP thread: every message in the conversation, oldest first.
/// The subject is the newest message's subject (first non-empty one
/// scanning newest-first), so a re-titled reply still shows the
/// subject the conversation ended with.
#[derive(Debug, Clone, Serialize)]
pub struct ThreadDetail {
    pub thread_id: String,
    pub subject: String,
    pub messages: Vec<MessageDetail>,
}

/// What one inbox poll sees: the inbox size and its newest message.
/// Only what the new-mail rule needs — no bodies, no list.
///
/// Change rule (`new_mail_count`): a new arrival grows `total`, or
/// replaces `newest_id` while `total` stays flat (an arrival plus a
/// deletion inside one poll interval). Deliberately NOT the JMAP
/// `queryState`: verified against Stalwart v1.0.1 that `queryState`
/// also changes when a message is merely marked read, so it cannot
/// tell an arrival from a read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InboxSnapshot {
    pub total: u64,
    pub newest_id: Option<String>,
}

/// How many messages arrived between two inbox snapshots. A bigger
/// `total` is that many arrivals; a changed newest message with a
/// flat total is one arrival (something else left in the same
/// interval). Anything else — a read, a move out, a delete — is zero.
pub fn new_mail_count(prev: &InboxSnapshot, next: &InboxSnapshot) -> u64 {
    let delta = next.total.saturating_sub(prev.total);
    if delta == 0 && next.newest_id.is_some() && next.newest_id != prev.newest_id {
        1
    } else {
        delta
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageDetail {
    #[serde(flatten)]
    pub summary: MessageSummary,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub cc: Vec<String>,
    /// Message-ID header (without angle brackets), for threading replies.
    pub message_id: Option<String>,
    pub references: Vec<String>,
    /// Every attachment JMAP reports, plus any `disposition: attachment` leaf
    /// found by walking `bodyStructure`. Download uses `part_id`, never a
    /// caller-supplied blob id, so a blob can only be fetched for a message
    /// the caller already opened.
    pub attachments: Vec<Attachment>,
    /// Flat walk of `bodyStructure` (multipart containers omitted), in MIME
    /// order. This is what lets the UI say *why* a message looks empty
    /// instead of rendering a blank pane.
    pub mime_parts: Vec<MimePart>,
    /// Where the displayed body came from: `jmap` (textBody/htmlBody),
    /// `structure` (a text part JMAP did not classify as a body part), or
    /// `none` (no displayable text part at all, e.g. attachment-only mail).
    pub body_source: String,
    /// JMAP blob id of the whole message, for View Original / Raw Source.
    pub raw_blob_id: Option<String>,
}

/// One attachment (or inline file part) of a message.
#[derive(Debug, Clone, Serialize)]
pub struct Attachment {
    pub part_id: String,
    pub blob_id: String,
    pub name: String,
    pub content_type: String,
    pub size: u64,
    pub disposition: Option<String>,
    /// Content-ID for inline parts, without angle brackets. The web
    /// rewrites `cid:` image references to this part's attachment URL.
    pub cid: Option<String>,
}

/// One leaf of the MIME tree, in order.
#[derive(Debug, Clone, Serialize)]
pub struct MimePart {
    pub part_id: String,
    pub content_type: String,
    pub name: Option<String>,
    pub disposition: Option<String>,
    pub size: u64,
    pub cid: Option<String>,
    pub blob_id: Option<String>,
}

/// A decompressed / extracted text preview of one attachment.
#[derive(Debug, Clone)]
pub struct ExtractedText {
    pub inner_name: String,
    pub text: String,
    pub truncated: bool,
}

/// A folder (JMAP mailbox): one of the standard roles, or `custom` for a
/// user-made folder (a mailbox with no role).
#[derive(Debug, Clone, Serialize)]
pub struct Folder {
    pub id: String,
    pub role: String,
    pub name: String,
    pub total: u64,
    pub unread: u64,
}

/// Standard folders IRIS shows, in display order, with the name used when one is missing.
pub const FOLDER_ROLES: [(&str, &str); 5] = [
    ("inbox", "Inbox"),
    ("sent", "Sent"),
    ("drafts", "Drafts"),
    ("archive", "Archive"),
    ("trash", "Trash"),
];

/// `Folder::role` of a user-made folder.
pub const CUSTOM_ROLE: &str = "custom";

/// Name of the Sieve script IRIS owns for a mailbox's filters.
pub const FILTER_SCRIPT_NAME: &str = "iris-filters";

/// What a message list shows.
#[derive(Debug, Clone, Copy)]
pub enum View<'a> {
    /// A standard folder by role (inbox, sent, drafts, archive, trash).
    Role(&'a str),
    /// A custom folder by JMAP mailbox id.
    Folder(&'a str),
    /// Starred messages in every folder except Trash.
    Starred,
    /// Messages with this label in every folder except Trash.
    Label(&'a str),
}

/// True for a valid IRIS label name: 1-32 of `a-z 0-9 _ -`, starting with a
/// letter or digit. This is also what makes it safe as a JMAP keyword, a
/// JSON-pointer segment (`keywords/<name>`) and a Sieve flag.
pub fn valid_label(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// An outgoing message or draft. `from` is always the signed-in user.
#[derive(Debug, Clone, Default)]
pub struct Compose {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub text: String,
    /// Sanitized HTML body, if the user composed in rich-text mode.
    /// `None` means plain text only. When present, the message is sent
    /// as multipart/alternative (text + HTML) and the text part is
    /// always present too.
    pub html: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    /// Files to attach. Bytes are already validated and bounded by the API
    /// (see `iris_config::limits`); the mail crate never re-checks sizes,
    /// it only uploads what it is given.
    pub attachments: Vec<ComposeAttachment>,
}

/// One file attached to an outgoing message: validated by the API, in memory.
#[derive(Debug, Clone)]
pub struct ComposeAttachment {
    pub name: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// A composed attachment after upload: the blob id JMAP references.
#[derive(Debug, Clone)]
pub struct UploadedAttachment {
    pub blob_id: String,
    pub name: String,
    pub content_type: String,
}

#[derive(Clone)]
pub struct JmapClient {
    base_url: String,
    http: reqwest::Client,
}

const USING: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];
pub(crate) const USING_STALWART: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"];
const USING_SIEVE: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve"];
const USING_SUBMIT: [&str; 3] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:submission",
];
const SUMMARY_PROPS: [&str; 9] = [
    "from",
    "to",
    "subject",
    "preview",
    "receivedAt",
    "keywords",
    "size",
    "hasAttachment",
    "threadId",
];

/// JMAP `Email/query` filter for one folder, optionally narrowed by a
/// full-text `text` condition.
///
/// Stalwart answers the `text` condition from its full-text search index
/// (default indexed email fields: attachment, bcc, body, cc, from, subject,
/// to). Indexing runs in the background, so a message received seconds ago
/// may not match yet; the web UI keeps its local `matches()` filter as a
/// fallback for the list it already loaded.
fn folder_filter(mailbox_id: &str, query: Option<&str>) -> Value {
    with_text(json!({ "inMailbox": mailbox_id }), query)
}

/// Starred / label views: a keyword anywhere except Trash.
fn keyword_filter(keyword: &str, trash_id: Option<&str>, query: Option<&str>) -> Value {
    let mut conditions = vec![json!({ "hasKeyword": keyword })];
    if let Some(t) = trash_id {
        conditions.push(json!({ "inMailboxOtherThan": [t] }));
    }
    let base = json!({ "operator": "AND", "conditions": conditions });
    with_text(base, query)
}

fn with_text(base: Value, query: Option<&str>) -> Value {
    match query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => json!({
            "operator": "AND",
            "conditions": [base, { "text": q }],
        }),
        None => base,
    }
}

/// Paging and search options for listing one folder.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListPage<'a> {
    pub limit: u32,
    pub position: u32,
    /// Full-text search terms; `None` lists the whole folder.
    pub query: Option<&'a str>,
}

/// Agent list/search query: the union (OR) of the allowed folder
/// ids and label keywords, narrowed by text, unread and age.
/// `exclude_folder_id` is the Trash id when Trash is not itself
/// allowed, so a label match inside Trash never leaks through.
/// With no folders and no labels the base is "everything except
/// the excluded folder" (agent search without an allowlist).
#[derive(Debug, Clone, Default)]
pub struct AgentQuery<'a> {
    pub folder_ids: Vec<String>,
    pub labels: Vec<String>,
    pub exclude_folder_id: Option<String>,
    pub text: Option<&'a str>,
    pub unread_only: bool,
    /// RFC3339 lower bound on receivedAt (max-age limit).
    pub after: Option<String>,
    pub limit: u32,
    pub position: u32,
}

/// Pure JMAP filter for `AgentQuery`, so the allowlist shape is
/// testable without a mail server.
fn agent_filter(q: &AgentQuery<'_>) -> Value {
    let mut any: Vec<Value> = q
        .folder_ids
        .iter()
        .map(|id| json!({ "inMailbox": id }))
        .chain(q.labels.iter().map(|l| json!({ "hasKeyword": l })))
        .collect();
    let base = match any.len() {
        0 => match &q.exclude_folder_id {
            Some(id) => json!({ "inMailboxOtherThan": [id] }),
            None => json!({}),
        },
        1 => any.pop().unwrap_or_else(|| json!({})),
        _ => json!({ "operator": "OR", "conditions": any }),
    };
    let mut conditions = vec![base];
    // A label match must not surface Trash copies unless Trash is
    // an allowed folder itself (then exclude_folder_id is None).
    if !q.labels.is_empty() {
        if let Some(id) = &q.exclude_folder_id {
            conditions.push(json!({ "inMailboxOtherThan": [id] }));
        }
    }
    if let Some(text) = q.text.map(str::trim).filter(|t| !t.is_empty()) {
        conditions.push(json!({ "text": text }));
    }
    if q.unread_only {
        conditions.push(json!({ "notKeyword": "$seen" }));
    }
    if let Some(after) = &q.after {
        conditions.push(json!({ "after": after }));
    }
    if conditions.len() == 1 {
        conditions.pop().unwrap_or_else(|| json!({}))
    } else {
        json!({ "operator": "AND", "conditions": conditions })
    }
}

/// Where one message sits, without its body: the folders it is
/// in, its labels, and when it arrived. The agent API checks
/// folder allowlist and max age against this before any body
/// fetch, so an out-of-scope message answers 404 with its body
/// never read. `folders` is the account folder list the ids and
/// roles were resolved against.
#[derive(Debug, Clone)]
pub struct MessagePlacement {
    pub folder_ids: Vec<String>,
    pub folder_roles: Vec<String>,
    pub labels: Vec<String>,
    pub received_at: String,
    pub folders: Vec<Folder>,
}

impl JmapClient {
    pub fn new(base_url: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        }
    }

    /// Validates credentials; returns the primary mail account id.
    pub async fn login(&self, user: &str, pass: &str) -> Result<String, MailError> {
        let resp = self
            .http
            .get(format!("{}/jmap/session", self.base_url))
            .basic_auth(user, Some(pass))
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        let v = check(resp).await?;
        v["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| MailError::Protocol("no mail account".into()))
    }

    async fn call(&self, user: &str, pass: &str, calls: Value) -> Result<Vec<Value>, MailError> {
        self.call_using(user, pass, &USING, calls).await
    }

    pub(crate) async fn call_using(
        &self,
        user: &str,
        pass: &str,
        using: &[&str],
        calls: Value,
    ) -> Result<Vec<Value>, MailError> {
        // shortcut: posts to {base}/jmap/ instead of session.apiUrl (Stalwart advertises
        // the public hostname); switch to apiUrl if API and mail server get split.
        let resp = self
            .http
            .post(format!("{}/jmap/", self.base_url))
            .basic_auth(user, Some(pass))
            .json(&json!({ "using": using, "methodCalls": calls }))
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        let v = check(resp).await?;
        let responses = v["methodResponses"]
            .as_array()
            .ok_or_else(|| MailError::Protocol("no methodResponses".into()))?;
        let out: Vec<Value> = responses.iter().map(|r| r[1].clone()).collect();
        for (i, r) in responses.iter().enumerate() {
            if r[0] == "error" {
                return Err(MailError::Protocol(format!("call {i}: {}", r[1])));
            }
        }
        Ok(out)
    }

    /// Creates a Stalwart app password for the authenticated user; returns (id, secret).
    /// The secret is only ever returned by this call. This variant
    /// inherits the account's full permissions: session and booking
    /// credentials only, never an agent credential.
    pub async fn create_app_password(
        &self,
        user: &str,
        pass: &str,
        description: &str,
        expires_at: &str,
    ) -> Result<(String, String), MailError> {
        self.create_app_password_with_permissions(
            user,
            pass,
            description,
            expires_at,
            &json!({"@type": "Inherit"}),
        )
        .await
    }

    /// Creates a Stalwart app password carrying only the given
    /// `permissions` value (Stalwart `Replace` mode keeps only the
    /// listed permissions the account also holds; it can narrow,
    /// never extend). Returns (id, secret).
    pub async fn create_app_password_with_permissions(
        &self,
        user: &str,
        pass: &str,
        description: &str,
        expires_at: &str,
        permissions: &Value,
    ) -> Result<(String, String), MailError> {
        let r = self
            .call_using(user, pass, &USING_STALWART, json!([["x:AppPassword/set", {"create": {"n": {
                "description": description, "permissions": permissions, "expiresAt": expires_at}}}, "c"]]))
            .await?;
        let c = &r[0]["created"]["n"];
        match (c["id"].as_str(), c["secret"].as_str()) {
            (Some(id), Some(secret)) => Ok((id.to_string(), secret.to_string())),
            _ => Err(MailError::Protocol(format!(
                "app password not created: {}",
                r[0]["notCreated"]
            ))),
        }
    }

    /// Revokes an app password (an app password may revoke itself).
    /// An explicit `notDestroyed` refusal is an error, never a
    /// silent success: callers record the credential as dead on
    /// `Ok`, so a refused destroy must not read as one.
    pub async fn destroy_app_password(
        &self,
        user: &str,
        pass: &str,
        id: &str,
    ) -> Result<(), MailError> {
        let r = self
            .call_using(
                user,
                pass,
                &USING_STALWART,
                json!([["x:AppPassword/set", {"destroy": [id]}, "c"]]),
            )
            .await?;
        let refused = r[0]["notDestroyed"]
            .as_object()
            .is_some_and(|map| map.contains_key(id));
        if refused {
            return Err(MailError::Protocol(format!(
                "app password not destroyed: {}",
                r[0]["notDestroyed"]
            )));
        }
        Ok(())
    }

    /// Destroys messages whose To: contains exactly `to` (temp inbox purge). Returns count destroyed.
    pub async fn destroy_to(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        to: &str,
    ) -> Result<usize, MailError> {
        let r = self
            .call(user, pass, json!([
                ["Email/query", {"accountId": account, "filter": {"to": to}, "limit": MAX_DESTROY_PER_CALL}, "q"],
                ["Email/get", {"accountId": account,
                    "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["to"]}, "g"]
            ]))
            .await?;
        // Full-text `to` filter can over-match; only destroy exact recipient hits.
        let ids: Vec<&str> = r[1]["list"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| has_rcpt(e, to))
            .filter_map(|e| e["id"].as_str())
            .collect();
        self.destroy(user, pass, account, &ids).await
    }

    /// Destroys messages received before `before` (UTC RFC3339), up to 500 per call.
    pub async fn destroy_before(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        before: &str,
    ) -> Result<usize, MailError> {
        let r = self
            .call(user, pass, json!([["Email/query", {"accountId": account, "filter": {"before": before}, "limit": MAX_DESTROY_PER_CALL}, "q"]]))
            .await?;
        let ids: Vec<&str> = r[0]["ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        self.destroy(user, pass, account, &ids).await
    }

    async fn destroy(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        ids: &[&str],
    ) -> Result<usize, MailError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let r = self
            .call(
                user,
                pass,
                json!([["Email/set", {"accountId": account, "destroy": ids}, "d"]]),
            )
            .await?;
        Ok(r[0]["destroyed"].as_array().map_or(0, Vec::len))
    }

    pub async fn list_inbox(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        limit: u32,
        position: u32,
    ) -> Result<(Vec<MessageSummary>, u64), MailError> {
        self.list_folder(
            user,
            pass,
            account,
            "inbox",
            ListPage {
                limit,
                position,
                query: None,
            },
        )
        .await
    }

    /// Lists a standard folder by role (inbox, sent, drafts, archive, trash), newest first.
    /// With `page.query`, only messages matching the full-text search
    /// (subject, sender, recipients, body, attachments) are returned;
    /// `total` is then the number of matches, so pagination works over the
    /// search results.
    pub async fn list_folder(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        role: &str,
        page: ListPage<'_>,
    ) -> Result<(Vec<MessageSummary>, u64), MailError> {
        self.list_view(user, pass, account, View::Role(role), page)
            .await
    }

    /// Lists one view (standard folder, custom folder, starred, label),
    /// newest first. A custom folder id that is not a custom folder of this
    /// account is `NotFound`.
    pub async fn list_view(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        view: View<'_>,
        page: ListPage<'_>,
    ) -> Result<(Vec<MessageSummary>, u64), MailError> {
        let folders = self.folders(user, pass, account).await?;
        let trash = folders
            .iter()
            .find(|f| f.role == "trash")
            .map(|f| f.id.as_str());
        let filter = match view {
            View::Role(role) => {
                let f = folders
                    .iter()
                    .find(|f| f.role == role)
                    .ok_or(MailError::NotFound)?;
                folder_filter(&f.id, page.query)
            }
            View::Folder(id) => {
                let f = folders
                    .iter()
                    .find(|f| f.role == CUSTOM_ROLE && f.id == id)
                    .ok_or(MailError::NotFound)?;
                folder_filter(&f.id, page.query)
            }
            View::Starred => keyword_filter("$flagged", trash, page.query),
            View::Label(name) => keyword_filter(name, trash, page.query),
        };
        let r = self
            .call(
                user,
                pass,
                json!([
                    ["Email/query", {"accountId": account, "filter": filter,
                        "sort": [{"property": "receivedAt", "isAscending": false}],
                        "position": page.position, "limit": page.limit, "calculateTotal": true}, "q"],
                    ["Email/get", {"accountId": account,
                        "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                        "properties": SUMMARY_PROPS}, "g"]
                ]),
            )
            .await?;
        let total = r[0]["total"].as_u64().unwrap_or(0);
        let list = r[1]["list"].as_array().cloned().unwrap_or_default();
        Ok((list.iter().map(summary).collect(), total))
    }

    /// Agent list/search: summaries matching `q`, newest first,
    /// with the total match count for cursor paging.
    pub async fn list_agent(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        q: &AgentQuery<'_>,
    ) -> Result<(Vec<MessageSummary>, u64), MailError> {
        let filter = agent_filter(q);
        let r = self
            .call(
                user,
                pass,
                json!([
                    ["Email/query", {"accountId": account, "filter": filter,
                        "sort": [{"property": "receivedAt", "isAscending": false}],
                        "position": q.position, "limit": q.limit, "calculateTotal": true}, "q"],
                    ["Email/get", {"accountId": account,
                        "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                        "properties": SUMMARY_PROPS}, "g"]
                ]),
            )
            .await?;
        let total = r[0]["total"].as_u64().unwrap_or(0);
        let list = r[1]["list"].as_array().cloned().unwrap_or_default();
        Ok((list.iter().map(summary).collect(), total))
    }

    /// Placement of one message (folders, labels, receivedAt)
    /// without fetching its body. `NotFound` when the id is not
    /// in this account.
    pub async fn message_placement(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
    ) -> Result<MessagePlacement, MailError> {
        let folders = self.folders_existing(user, pass, account).await?;
        let r = self.call(user, pass, json!([["Email/get", {"accountId": account, "ids": [id], "properties": ["mailboxIds", "keywords", "receivedAt"]}, "g"]])).await?;
        let e = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        let ids = e["mailboxIds"].as_object().cloned().unwrap_or_default();
        let (mut folder_ids, mut folder_roles) = (Vec::new(), Vec::new());
        for f in &folders {
            if ids.contains_key(&f.id) {
                folder_ids.push(f.id.clone());
                folder_roles.push(f.role.clone());
            }
        }
        Ok(MessagePlacement {
            folder_ids,
            folder_roles,
            labels: labels_of(e),
            received_at: e["receivedAt"].as_str().unwrap_or_default().to_string(),
            folders,
        })
    }

    /// One cheap inbox poll for the mail watcher: the inbox size and its
    /// newest message id, in a single `Email/query` (limit 1, newest
    /// first). No bodies, no list, no folder lookup: the caller resolved
    /// `inbox_id` once when the watcher started.
    pub async fn inbox_snapshot(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        inbox_id: &str,
    ) -> Result<InboxSnapshot, MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Email/query", {"accountId": account,
                    "filter": {"inMailbox": inbox_id},
                    "sort": [{"property": "receivedAt", "isAscending": false}],
                    "position": 0, "limit": 1, "calculateTotal": true}, "q"]]),
            )
            .await?;
        Ok(snapshot_from_query(&r[0]))
    }

    /// Inbox messages that carry attachments, newest first. The DMARC scan
    /// starts here: aggregate reports always arrive as attachments
    /// (`.xml`, `.xml.gz`, `.zip`), so a plain inbox listing would waste
    /// a detail fetch on every attachment-less message.
    pub async fn list_attachment_messages(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        limit: u32,
    ) -> Result<Vec<MessageSummary>, MailError> {
        let folders = self.folders(user, pass, account).await?;
        let inbox = folders
            .iter()
            .find(|f| f.role == "inbox")
            .ok_or(MailError::NotFound)?;
        let r = self
            .call(
                user,
                pass,
                json!([
                    ["Email/query", {"accountId": account,
                        "filter": {"operator": "AND", "conditions": [
                            {"inMailbox": inbox.id}, {"hasAttachment": true}]},
                        "sort": [{"property": "receivedAt", "isAscending": false}],
                        "position": 0, "limit": limit, "calculateTotal": false}, "q"],
                    ["Email/get", {"accountId": account,
                        "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                        "properties": SUMMARY_PROPS}, "g"]
                ]),
            )
            .await?;
        let list = r[1]["list"].as_array().cloned().unwrap_or_default();
        Ok(list.iter().map(summary).collect())
    }

    /// Messages in `account` whose To: header contains exactly `to`, received after `after` (UTC RFC3339).
    // shortcut: matches the To: header only, so Bcc'd mail is invisible; switch to the
    // envelope recipient (Delivered-To / sieve tagging) if that matters.
    pub async fn list_to(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        to: &str,
        after: &str,
        limit: u32,
    ) -> Result<Vec<MessageSummary>, MailError> {
        let r = self
            .call(user, pass, json!([
                ["Email/query", {"accountId": account,
                    "filter": {"operator": "AND", "conditions": [{"to": to}, {"after": after}]},
                    "sort": [{"property": "receivedAt", "isAscending": false}], "limit": limit}, "q"],
                ["Email/get", {"accountId": account,
                    "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                    "properties": SUMMARY_PROPS}, "g"]
            ]))
            .await?;
        let list = r[1]["list"].as_array().cloned().unwrap_or_default();
        // Full-text `to` filter can over-match; keep only exact address hits.
        Ok(list
            .iter()
            .filter(|e| has_rcpt(e, to))
            .map(summary)
            .collect())
    }

    /// Standard folders with counts. Missing ones (e.g. Archive) are created on first use.
    pub async fn folders(
        &self,
        user: &str,
        pass: &str,
        account: &str,
    ) -> Result<Vec<Folder>, MailError> {
        self.folders_inner(user, pass, account, true).await
    }

    /// Folders as they already exist, with no creation and no
    /// role assignment. The agent API reads through this: a
    /// read-scoped key must not mutate the mailbox by listing it.
    pub async fn folders_existing(
        &self,
        user: &str,
        pass: &str,
        account: &str,
    ) -> Result<Vec<Folder>, MailError> {
        self.folders_inner(user, pass, account, false).await
    }

    async fn folders_inner(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        create_missing: bool,
    ) -> Result<Vec<Folder>, MailError> {
        let get = json!([["Mailbox/get", {"accountId": account, "ids": null,
            "properties": ["name", "role", "totalEmails", "unreadEmails"]}, "m"]]);
        let mut list = self.call(user, pass, get.clone()).await?[0]["list"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let has = |list: &[Value], role: &str| list.iter().any(|m| m["role"] == role);
        let mut create = serde_json::Map::new();
        let mut update = serde_json::Map::new();
        for (role, name) in FOLDER_ROLES {
            if !create_missing {
                break;
            }
            if has(&list, role) {
                continue;
            }
            // Reuse a same-named folder without a role instead of creating a duplicate.
            match list.iter().find(|m| {
                m["role"].is_null()
                    && m["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(name))
            }) {
                Some(m) => {
                    update.insert(
                        m["id"].as_str().unwrap_or_default().to_string(),
                        json!({"role": role}),
                    );
                }
                None => {
                    create.insert(role.to_string(), json!({"name": name, "role": role}));
                }
            }
        }
        if !create.is_empty() || !update.is_empty() {
            let r = self.call(user, pass, json!([["Mailbox/set", {"accountId": account, "create": create, "update": update}, "s"]])).await?;
            if let Some(err) = r[0]["notCreated"].as_object().filter(|o| !o.is_empty()) {
                return Err(MailError::Protocol(format!(
                    "folders not created: {}",
                    Value::Object(err.clone())
                )));
            }
            list = self.call(user, pass, get).await?[0]["list"]
                .as_array()
                .cloned()
                .unwrap_or_default();
        }
        let folder = |m: &Value, role: &str| {
            Some(Folder {
                id: m["id"].as_str()?.to_string(),
                role: role.to_string(),
                name: m["name"].as_str().unwrap_or(role).to_string(),
                total: m["totalEmails"].as_u64().unwrap_or(0),
                unread: m["unreadEmails"].as_u64().unwrap_or(0),
            })
        };
        let mut out: Vec<Folder> = FOLDER_ROLES
            .iter()
            .filter_map(|(role, _)| folder(list.iter().find(|m| m["role"] == *role)?, role))
            .collect();
        // Custom folders: every mailbox without a role, by name.
        let mut custom: Vec<Folder> = list
            .iter()
            .filter(|m| m["role"].is_null())
            .filter_map(|m| folder(m, CUSTOM_ROLE))
            .collect();
        custom.sort_by_key(|f| f.name.to_lowercase());
        out.extend(custom);
        Ok(out)
    }

    /// Creates a top-level custom folder; returns its id.
    pub async fn create_folder(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        name: &str,
    ) -> Result<String, MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Mailbox/set", {"accountId": account,
                "create": {"n": {"name": name, "parentId": null}}}, "s"]]),
            )
            .await?;
        r[0]["created"]["n"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                MailError::Protocol(format!("folder not created: {}", r[0]["notCreated"]))
            })
    }

    /// Import one raw RFC822 message into a folder (RFC 8621
    /// section 4.8 `Email/import`): upload the bytes as a blob,
    /// then import the blob with the folder, keywords and the
    /// original received date. Returns the new Email id.
    ///
    /// A `notCreated` answer is mapped by its error type:
    /// `overQuota` is `OverQuota` (every later message would fail
    /// the same way), anything else is `Rejected` (this message
    /// cannot land, the next one still can). The blob upload is
    /// the same endpoint attachments use; an orphaned blob after
    /// a refused import is unaddressable without its id.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_email(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        mailbox_id: &str,
        keywords: &[&str],
        received_at: Option<&str>,
        raw: Vec<u8>,
    ) -> Result<String, MailError> {
        let blob = self
            .upload(user, pass, account, "message/rfc822", raw)
            .await?;
        let mut keyword_map = serde_json::Map::new();
        for keyword in keywords {
            keyword_map.insert(keyword.to_string(), json!(true));
        }
        let mut import = json!({
            "blobId": blob,
            "mailboxIds": { mailbox_id: true },
            "keywords": keyword_map,
        });
        if let Some(received_at) = received_at {
            import["receivedAt"] = json!(received_at);
        }
        let r = self
            .call(
                user,
                pass,
                json!([["Email/import", {"accountId": account,
                    "emails": {"n": import}}, "i"]]),
            )
            .await?;
        if let Some(id) = r[0]["created"]["n"]["id"].as_str() {
            return Ok(id.to_string());
        }
        match r[0]["notCreated"]["n"]["type"].as_str() {
            Some("overQuota") => Err(MailError::OverQuota),
            Some(kind) => Err(MailError::Rejected(format!("import refused: {kind}"))),
            None => Err(MailError::Protocol(format!(
                "import not created: {}",
                r[0]["notCreated"]
            ))),
        }
    }

    /// Whether this account already holds a message with this
    /// Message-ID (without angle brackets). The query filter is
    /// the RFC 8621 `header` condition, a substring match, so
    /// every hit is verified against the exact `messageId`
    /// property before answering true. Import uses this to catch
    /// mail that reached the mailbox without going through IRIS
    /// import; the dedupe ledger covers the rest.
    pub async fn has_message_id(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        message_id: &str,
    ) -> Result<bool, MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([
                    ["Email/query", {"accountId": account,
                        "filter": {"header": ["Message-ID", message_id]},
                        "limit": 20}, "q"],
                    ["Email/get", {"accountId": account,
                        "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
                        "properties": ["messageId"]}, "g"]
                ]),
            )
            .await?;
        let found = r[1]["list"].as_array().is_some_and(|list| {
            list.iter().any(|email| {
                email["messageId"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(message_id)))
            })
        });
        Ok(found)
    }

    /// Renames a folder. The caller checks it is a custom folder.
    pub async fn rename_folder(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
        name: &str,
    ) -> Result<(), MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Mailbox/set", {"accountId": account,
                "update": {id: {"name": name}}}, "s"]]),
            )
            .await?;
        updated(&r[0], id)
    }

    /// Deletes an empty folder. A folder that still holds messages is
    /// `NotEmpty`: its mail is never deleted along with it.
    pub async fn delete_folder(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
    ) -> Result<(), MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Mailbox/set", {"accountId": account,
                "destroy": [id], "onDestroyRemoveEmails": false}, "s"]]),
            )
            .await?;
        if r[0]["destroyed"]
            .as_array()
            .is_some_and(|d| d.iter().any(|x| x == id))
        {
            return Ok(());
        }
        match r[0]["notDestroyed"][id]["type"].as_str() {
            Some("mailboxHasEmail") | Some("mailboxHasChild") => Err(MailError::NotEmpty),
            Some("notFound") => Err(MailError::NotFound),
            _ => Err(MailError::Protocol(format!(
                "folder not deleted: {}",
                r[0]["notDestroyed"]
            ))),
        }
    }

    async fn folder_id(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        role: &str,
    ) -> Result<String, MailError> {
        Ok(self
            .folders(user, pass, account)
            .await?
            .into_iter()
            .find(|f| f.role == role)
            .ok_or(MailError::NotFound)?
            .id)
    }

    /// Roles of the folders a message is currently in.
    pub async fn message_roles(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
    ) -> Result<Vec<String>, MailError> {
        let folders = self.folders(user, pass, account).await?;
        let r = self.call(user, pass, json!([["Email/get", {"accountId": account, "ids": [id], "properties": ["mailboxIds"]}, "g"]])).await?;
        let e = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        let ids = e["mailboxIds"].as_object().cloned().unwrap_or_default();
        Ok(folders
            .into_iter()
            .filter(|f| ids.contains_key(&f.id))
            .map(|f| f.role)
            .collect())
    }

    /// Moves a message into exactly one standard folder.
    pub async fn move_to(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
        role: &str,
    ) -> Result<(), MailError> {
        let target = self.folder_id(user, pass, account, role).await?;
        self.move_to_id(user, pass, account, id, &target).await
    }

    /// Moves a message into exactly one folder, by mailbox id. The caller
    /// checks the id is one of this account's folders.
    pub async fn move_to_id(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
        target: &str,
    ) -> Result<(), MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Email/set", {"accountId": account,
            "update": {id: {"mailboxIds": {target: true}}}}, "u"]]),
            )
            .await?;
        updated(&r[0], id)
    }

    pub async fn set_seen(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
        seen: bool,
    ) -> Result<(), MailError> {
        self.set_keyword(user, pass, account, id, "$seen", seen)
            .await
    }

    /// Adds or removes one keyword (`$seen`, `$flagged`, or a label). The
    /// keyword is used as a JSON-pointer segment, so the caller passes only
    /// `$seen`/`$flagged` or a `valid_label` name (no `/` or `~`).
    pub async fn set_keyword(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
        keyword: &str,
        on: bool,
    ) -> Result<(), MailError> {
        let patch = if on { json!(true) } else { Value::Null };
        let mut update = serde_json::Map::new();
        update.insert(format!("keywords/{keyword}"), patch);
        let r = self
            .call(
                user,
                pass,
                json!([["Email/set", {"accountId": account,
            "update": {id: update}}, "u"]]),
            )
            .await?;
        updated(&r[0], id)
    }

    /// Removes a label keyword from every message that carries it.
    /// `Email/query` returns at most `MAX_DESTROY_PER_CALL` ids, so a label
    /// on more messages is cleared in passes: each pass removes the keyword
    /// from the messages it found, so the next query finds the rest.
    /// Returns how many were updated. Fails past `MAX_CLEAR_KEYWORD_BATCHES`
    /// passes instead of looping forever; the caller then keeps the label,
    /// so no message is left carrying a keyword whose label row is gone.
    pub async fn clear_keyword(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        keyword: &str,
    ) -> Result<usize, MailError> {
        let mut total = 0;
        for _ in 0..MAX_CLEAR_KEYWORD_BATCHES {
            let r = self
                .call(
                    user,
                    pass,
                    json!([["Email/query", {"accountId": account,
                    "filter": {"hasKeyword": keyword}, "limit": MAX_DESTROY_PER_CALL}, "q"]]),
                )
                .await?;
            let ids: Vec<&str> = r[0]["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if ids.is_empty() {
                return Ok(total);
            }
            let mut update = serde_json::Map::new();
            for id in &ids {
                update.insert(
                    id.to_string(),
                    json!({ format!("keywords/{keyword}"): null }),
                );
            }
            let r = self
                .call(
                    user,
                    pass,
                    json!([["Email/set", {"accountId": account, "update": update}, "u"]]),
                )
                .await?;
            total += r[0]["updated"].as_object().map_or(0, |o| o.len());
        }
        Err(MailError::Protocol(format!(
            "clear_keyword: {keyword} still on messages after {MAX_CLEAR_KEYWORD_BATCHES} passes"
        )))
    }

    /// Installs (or with `None`, removes) the IRIS filter Sieve script and
    /// makes it the active script. Activating it deactivates any other
    /// script on the account: Sieve allows one active script.
    pub async fn put_filter_script(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        script: Option<&str>,
    ) -> Result<(), MailError> {
        let r = self
            .call_using(
                user,
                pass,
                &USING_SIEVE,
                json!([["SieveScript/get", {"accountId": account,
                "ids": null, "properties": ["name", "isActive"]}, "g"]]),
            )
            .await?;
        let existing = r[0]["list"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["name"] == FILTER_SCRIPT_NAME)
            .cloned();
        let existing_id = existing
            .as_ref()
            .and_then(|s| s["id"].as_str())
            .map(str::to_string);
        let Some(script) = script else {
            let Some(id) = existing_id else { return Ok(()) };
            let was_active = existing.as_ref().is_some_and(|s| s["isActive"] == true);
            let mut calls = vec![];
            if was_active {
                calls.push(json!(["SieveScript/set", {"accountId": account, "onSuccessDeactivateScript": true}, "a"]));
            }
            calls.push(json!(["SieveScript/set", {"accountId": account, "destroy": [id]}, "d"]));
            let r = self
                .call_using(user, pass, &USING_SIEVE, Value::Array(calls))
                .await?;
            let last = r.last().cloned().unwrap_or_default();
            if last["destroyed"].as_array().is_some_and(|d| !d.is_empty()) {
                return Ok(());
            }
            // The deactivate in this same request already ran, so the script
            // is now inactive while the caller (filter delete) restores the
            // database rule on this error. Reactivate it, so the running
            // script still matches the stored rules instead of silently
            // stopping every filter.
            if was_active {
                let reactivated = match self
                    .call_using(
                        user,
                        pass,
                        &USING_SIEVE,
                        json!([["SieveScript/set", {"accountId": account, "onSuccessActivateScript": id}, "r"]]),
                    )
                    .await
                {
                    Ok(r) => {
                        let first = r.first().cloned().unwrap_or_default();
                        !["notCreated", "notUpdated", "notDestroyed"].iter().any(|k| {
                            first[k].as_object().is_some_and(|o| !o.is_empty())
                        })
                    }
                    Err(_) => false,
                };
                if !reactivated {
                    return Err(MailError::Protocol(format!(
                        "filter script not removed and could not be reactivated; filters are inactive: {}",
                        last["notDestroyed"]
                    )));
                }
            }
            return Err(MailError::Protocol(format!(
                "filter script not removed: {}",
                last["notDestroyed"]
            )));
        };
        let blob = self
            .upload(
                user,
                pass,
                account,
                "application/sieve",
                script.as_bytes().to_vec(),
            )
            .await?;
        let call = match &existing_id {
            Some(id) => json!(["SieveScript/set", {"accountId": account,
                "update": {id: {"blobId": blob}}, "onSuccessActivateScript": id}, "s"]),
            None => json!(["SieveScript/set", {"accountId": account,
                "create": {"n": {"name": FILTER_SCRIPT_NAME, "blobId": blob}},
                "onSuccessActivateScript": "#n"}, "s"]),
        };
        let r = self
            .call_using(user, pass, &USING_SIEVE, json!([call]))
            .await?;
        let ok = match &existing_id {
            Some(id) => r[0]["updated"]
                .as_object()
                .is_some_and(|o| o.contains_key(id)),
            None => r[0]["created"]["n"]["id"].is_string(),
        };
        if ok {
            Ok(())
        } else {
            Err(MailError::Protocol(format!(
                "filter script not saved: {} {}",
                r[0]["notCreated"], r[0]["notUpdated"]
            )))
        }
    }

    /// Uploads a blob; returns its id.
    async fn upload(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<String, MailError> {
        let resp = self
            .http
            .post(format!("{}/jmap/upload/{account}/", self.base_url))
            .basic_auth(user, Some(pass))
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes)
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        let v = check(resp).await?;
        v["blobId"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| MailError::Protocol("upload: no blobId".into()))
    }

    /// Uploads every composed attachment, in order, and returns their blob
    /// ids. Fails fast on the first failed upload: callers run this BEFORE
    /// any Email/set, so a failed upload never leaves a half-attached
    /// message behind. Blobs uploaded before the failure are orphaned on
    /// the server (never referenced by any message); JMAP blobs are
    /// unaddressable without their id, so nothing leaks.
    async fn upload_attachments(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        attachments: &[ComposeAttachment],
    ) -> Result<Vec<UploadedAttachment>, MailError> {
        let mut out = Vec::with_capacity(attachments.len());
        for a in attachments {
            let blob_id = self
                .upload(user, pass, account, &a.content_type, a.bytes.clone())
                .await?;
            out.push(UploadedAttachment {
                blob_id,
                name: a.name.clone(),
                content_type: a.content_type.clone(),
            });
        }
        Ok(out)
    }

    /// Permanently deletes one message.
    pub async fn destroy_one(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
    ) -> Result<(), MailError> {
        match self.destroy(user, pass, account, &[id]).await? {
            0 => Err(MailError::NotFound),
            _ => Ok(()),
        }
    }

    /// Whether the message `id` is a draft this account may replace.
    /// Returns `Ok(true)` when the id may be destroyed, `Ok(false)`
    /// when it does not exist (the draft was deleted elsewhere; the
    /// caller saves fresh instead), and `Err(MailError::NotDraft)`
    /// when it exists but is not a draft.
    ///
    /// The web opens a non-draft message in the draft composer when it
    /// surfaces through an expanded Drafts conversation (the thread
    /// fetch is account-wide), so an autosave would otherwise destroy
    /// the original in the same `Email/set` that creates its
    /// replacement. The check sits here, at the shared choke point,
    /// so the save, send, and Sent-copy paths are all guarded.
    pub async fn is_replaceable_draft(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        drafts: &str,
        id: &str,
    ) -> Result<bool, MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Email/get", {"accountId": account, "ids": [id],
                "properties": ["mailboxIds", "keywords"]}, "g"]]),
            )
            .await?;
        match r[0]["list"].get(0) {
            None => Ok(false),
            Some(e) if is_draft_email(e, drafts) => Ok(true),
            Some(_) => Err(MailError::NotDraft),
        }
    }

    /// Saves a draft (replacing `replace` if given) and returns the new draft id.
    pub async fn save_draft(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        c: &Compose,
        replace: Option<&str>,
    ) -> Result<String, MailError> {
        let drafts = self.folder_id(user, pass, account, "drafts").await?;
        // The id being replaced must really be a draft; a real message
        // is refused (see `is_replaceable_draft`). A missing id just
        // means the draft was deleted elsewhere, so save fresh.
        let mut destroy: Option<&str> = None;
        if let Some(old) = replace {
            if self
                .is_replaceable_draft(user, pass, account, &drafts, old)
                .await?
            {
                destroy = Some(old);
            }
        }
        let uploaded = self
            .upload_attachments(user, pass, account, &c.attachments)
            .await?;
        let mut set =
            json!({"accountId": account, "create": {"n": email_json(c, &drafts, &uploaded)}});
        if let Some(old) = destroy {
            set["destroy"] = json!([old]);
        }
        let r = self
            .call(user, pass, json!([["Email/set", set, "s"]]))
            .await?;
        r[0]["created"]["n"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| MailError::Protocol(format!("draft not saved: {}", r[0]["notCreated"])))
    }

    /// Sends a message as the signed-in user; it lands in Sent. Deletes `draft` if given.
    pub async fn send(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        c: &Compose,
        draft: Option<&str>,
    ) -> Result<(), MailError> {
        let folders = self.folders(user, pass, account).await?;
        let id_of = |role: &str| {
            folders
                .iter()
                .find(|f| f.role == role)
                .map(|f| f.id.clone())
                .ok_or(MailError::NotFound)
        };
        let (drafts, sent) = (id_of("drafts")?, id_of("sent")?);
        let identity = self.identity(user, pass, account, &c.from).await?;
        // The draft being replaced must really be a draft; see save_draft.
        let mut destroy: Option<&str> = None;
        if let Some(old) = draft {
            if self
                .is_replaceable_draft(user, pass, account, &drafts, old)
                .await?
            {
                destroy = Some(old);
            }
        }
        // Uploads first: if one fails, no Email/set runs and nothing is sent.
        let uploaded = self
            .upload_attachments(user, pass, account, &c.attachments)
            .await?;
        let mut email_set =
            json!({"accountId": account, "create": {"n": email_json(c, &drafts, &uploaded)}});
        if let Some(old) = destroy {
            email_set["destroy"] = json!([old]);
        }
        let r = self.call_using(user, pass, &USING_SUBMIT, json!([
            ["Email/set", email_set, "e"],
            ["EmailSubmission/set", {"accountId": account,
                "create": {"s": {"identityId": identity, "emailId": "#n"}},
                "onSuccessUpdateEmail": {"#s": {
                    format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{sent}"): true,
                    "keywords/$draft": null, "keywords/$seen": true}}}, "x"]
        ])).await?;
        if r[0]["created"]["n"].is_null() {
            return Err(MailError::Protocol(format!(
                "message not created: {}",
                r[0]["notCreated"]
            )));
        }
        if r[1]["created"]["s"].is_null() {
            return Err(MailError::Rejected(
                r[1]["notCreated"]["s"]["description"]
                    .as_str()
                    .or(r[1]["notCreated"]["s"]["type"].as_str())
                    .unwrap_or("submission refused")
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Files a copy of a message sent elsewhere (e.g. via the HTTP relay) into Sent, removing `draft`.
    pub async fn store_sent(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        c: &Compose,
        draft: Option<&str>,
    ) -> Result<(), MailError> {
        let sent = self.folder_id(user, pass, account, "sent").await?;
        // The draft being replaced must really be a draft; see save_draft.
        let mut destroy: Option<&str> = None;
        if let Some(old) = draft {
            let drafts = self.folder_id(user, pass, account, "drafts").await?;
            if self
                .is_replaceable_draft(user, pass, account, &drafts, old)
                .await?
            {
                destroy = Some(old);
            }
        }
        let uploaded = self
            .upload_attachments(user, pass, account, &c.attachments)
            .await?;
        let mut e = email_json(c, &sent, &uploaded);
        e["keywords"] = json!({"$seen": true});
        let mut set = json!({"accountId": account, "create": {"n": e}});
        if let Some(old) = destroy {
            set["destroy"] = json!([old]);
        }
        let r = self
            .call(user, pass, json!([["Email/set", set, "s"]]))
            .await?;
        if r[0]["created"]["n"].is_null() {
            return Err(MailError::Protocol(format!(
                "sent copy not stored: {}",
                r[0]["notCreated"]
            )));
        }
        Ok(())
    }

    /// The sending identity for `email`, created if the account has none.
    async fn identity(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        email: &str,
    ) -> Result<String, MailError> {
        let r = self
            .call_using(
                user,
                pass,
                &USING_SUBMIT,
                json!([["Identity/get", {"accountId": account, "ids": null}, "i"]]),
            )
            .await?;
        if let Some(id) = r[0]["list"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|i| {
                i["email"]
                    .as_str()
                    .is_some_and(|e| e.eq_ignore_ascii_case(email))
            })
            .and_then(|i| i["id"].as_str())
        {
            return Ok(id.to_string());
        }
        let r = self
            .call_using(
                user,
                pass,
                &USING_SUBMIT,
                json!([["Identity/set", {"accountId": account,
            "create": {"i": {"email": email, "name": ""}}}, "s"]]),
            )
            .await?;
        r[0]["created"]["i"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                MailError::Protocol(format!("identity not created: {}", r[0]["notCreated"]))
            })
    }

    /// Like `get_message`, but NotFound unless the To: header contains `to` exactly.
    pub async fn get_message_to(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
        to: &str,
    ) -> Result<MessageDetail, MailError> {
        let r = self
            .call(user, pass, json!([["Email/get", {"accountId": account, "ids": [id], "properties": ["to"]}, "g"]]))
            .await?;
        let e = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        if !has_rcpt(e, to) {
            return Err(MailError::NotFound);
        }
        self.get_message(user, pass, account, id).await
    }

    pub async fn get_message(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        id: &str,
    ) -> Result<MessageDetail, MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Email/get", {"accountId": account, "ids": [id],
                "properties": detail_props(), "fetchTextBodyValues": true, "fetchHTMLBodyValues": true,
                // Classified body parts alone are not enough: a text part nested
                // under multipart/mixed or multipart/report (the usual DMARC
                // shape) may not appear in textBody/htmlBody at all, so also
                // fetch values for every part and walk bodyStructure below.
                "fetchAllBodyValues": true,
                "maxBodyValueBytes": 1_000_000}, "g"]]),
            )
            .await?;
        let e = r[0]["list"].get(0).ok_or(MailError::NotFound)?;
        Ok(detail_from_email(e))
    }

    /// One thread, oldest first, with bodies. `Thread/get` first resolves
    /// the thread to its message ids, then `Email/get` fetches them with
    /// the same properties as `get_message`, so a thread view never needs
    /// a second fetch per message.
    ///
    /// Two round trips on purpose: the ids are capped to
    /// `MAX_THREAD_MESSAGES` before the fetch, and the cap needs the
    /// `Thread/get` answer first. Stalwart returns `emailIds` oldest
    /// first (verified against the local server), so the tail of an
    /// over-long thread is its newest slice; the fetched details are
    /// still sorted by `receivedAt` below rather than trusting that.
    ///
    /// Bodies arrive in batches of `MAX_THREAD_FETCH_BATCH`, newest
    /// first, and stop once the materialized body bytes reach
    /// `MAX_THREAD_BODY_BYTES`. One `Email/get` still materializes its
    /// whole JSON answer, so a single call over all ids could hand the
    /// API a 200-message by 1 MB response (over 200 MB on a ~12 MB
    /// process). An over-budget thread returns its newest slice up to
    /// the budget — the same truncation as the message cap, by bytes.
    pub async fn get_thread(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        thread_id: &str,
    ) -> Result<ThreadDetail, MailError> {
        let r = self
            .call(
                user,
                pass,
                json!([["Thread/get", {"accountId": account, "ids": [thread_id]}, "t"]]),
            )
            .await?;
        let ids: Vec<&str> = r[0]["list"]
            .get(0)
            .and_then(|t| t["emailIds"].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if ids.is_empty() {
            return Err(MailError::NotFound);
        }
        let ids: &[&str] = if ids.len() > MAX_THREAD_MESSAGES {
            &ids[ids.len() - MAX_THREAD_MESSAGES..]
        } else {
            &ids
        };
        let mut details: Vec<MessageDetail> = Vec::new();
        let mut body_bytes = 0usize;
        // Newest first: `rchunks` yields the tail first, so the budget
        // is spent on the newest messages. A batch that crosses the
        // budget is still kept whole; the loop only stops before the
        // next (older) batch.
        for batch in ids.rchunks(MAX_THREAD_FETCH_BATCH) {
            let r = self
                .call(
                    user,
                    pass,
                    json!([["Email/get", {"accountId": account, "ids": batch,
                    "properties": detail_props(), "fetchTextBodyValues": true, "fetchHTMLBodyValues": true,
                    "fetchAllBodyValues": true,
                    "maxBodyValueBytes": 1_000_000}, "g"]]),
                )
                .await?;
            let batch_details: Vec<MessageDetail> = r[0]["list"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(detail_from_email)
                .collect();
            body_bytes += batch_details.iter().map(body_bytes_of).sum::<usize>();
            details.extend(batch_details);
            if body_bytes >= MAX_THREAD_BODY_BYTES {
                break;
            }
        }
        thread_from_details(thread_id, details)
    }

    /// Streams one JMAP blob (a whole message, or one attachment part) with
    /// the caller's own credentials. Callers must have resolved `blob_id`
    /// from a message they already opened; the id is never taken from an
    /// untrusted request body on its own (see the API layer, which looks
    /// the attachment up in `MessageDetail` first).
    pub async fn download_blob(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        blob_id: &str,
        name: &str,
    ) -> Result<reqwest::Response, MailError> {
        // JMAP download URL, mirroring the {base}/jmap/ API prefix used by
        // `call_using` (Stalwart advertises a public hostname in its session
        // downloadUrl, so the loopback prefix is used here instead).
        let url = format!(
            "{}/jmap/download/{}/{}/{}",
            self.base_url, account, blob_id, name
        );
        let resp = self
            .http
            .get(url)
            .basic_auth(user, Some(pass))
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        match resp.status().as_u16() {
            401 | 403 => Err(MailError::Auth),
            404 => Err(MailError::NotFound),
            s if s >= 400 => Err(MailError::Unavailable(format!("HTTP {s}"))),
            _ => Ok(resp),
        }
    }

    /// Whole blob as bytes, capped by the caller (the API layer checks the
    /// known message/attachment size before calling this).
    pub async fn download_blob_bytes(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        blob_id: &str,
        name: &str,
    ) -> Result<Vec<u8>, MailError> {
        let resp = self
            .download_blob(user, pass, account, blob_id, name)
            .await?;
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| MailError::Unavailable(e.to_string()))
    }
}

/// Properties for a full message fetch: the summary set plus bodies.
/// Classified body parts alone are not enough: a text part nested
/// under multipart/mixed or multipart/report (the usual DMARC shape)
/// may not appear in textBody/htmlBody at all, so `fetchAllBodyValues`
/// is set by the callers and `detail_from_email` walks bodyStructure.
fn detail_props() -> Vec<&'static str> {
    let mut props: Vec<&str> = SUMMARY_PROPS.to_vec();
    props.extend([
        "textBody",
        "htmlBody",
        "bodyValues",
        "bodyStructure",
        "attachments",
        "blobId",
        "cc",
        "messageId",
        "references",
    ]);
    props
}

/// Reads an `Email/query` answer as an `InboxSnapshot`. Pure, so the
/// parsing can be tested from fixtures without a mail server. A
/// missing `total` reads as 0 and a missing/empty `ids` as no newest
/// message; both are what a fresh empty inbox answers.
fn snapshot_from_query(q: &Value) -> InboxSnapshot {
    InboxSnapshot {
        total: q["total"].as_u64().unwrap_or(0),
        newest_id: q["ids"]
            .as_array()
            .and_then(|ids| ids.first())
            .and_then(Value::as_str)
            .map(str::to_string),
    }
}

/// Materialized body bytes of one fetched message: the text and HTML
/// bodies the thread fetch keeps in memory. The budget in `get_thread`
/// counts these, since bodies dominate a thread response.
fn body_bytes_of(d: &MessageDetail) -> usize {
    d.text_body.as_ref().map(String::len).unwrap_or(0)
        + d.html_body.as_ref().map(String::len).unwrap_or(0)
}

/// Whether one `Email/get` object is a draft: it lives in the Drafts
/// mailbox or carries the `$draft` keyword. Pure, so the rule can be
/// tested from fixtures without a mail server.
fn is_draft_email(e: &Value, drafts: &str) -> bool {
    e["keywords"]["$draft"] == true
        || e["mailboxIds"]
            .as_object()
            .is_some_and(|m| m.contains_key(drafts))
}

/// Builds a `ThreadDetail` from fetched messages. Pure, so the sort and
/// subject rules can be tested from fixtures without a mail server.
/// `receivedAt` is RFC3339 UTC, so string order is chronological order.
fn thread_from_details(
    thread_id: &str,
    mut details: Vec<MessageDetail>,
) -> Result<ThreadDetail, MailError> {
    if details.is_empty() {
        return Err(MailError::NotFound);
    }
    details.sort_by(|a, b| a.summary.received_at.cmp(&b.summary.received_at));
    let subject = details
        .iter()
        .rev()
        .find_map(|d| {
            let s = d.summary.subject.trim();
            (!s.is_empty()).then_some(s.to_string())
        })
        .unwrap_or_default();
    Ok(ThreadDetail {
        thread_id: thread_id.to_string(),
        subject,
        messages: details,
    })
}

/// Builds a `MessageDetail` from one JMAP Email object. Pure, so the DMARC
/// shape can be tested from a fixture without a mail server.
fn detail_from_email(e: &Value) -> MessageDetail {
    let body_value = |part_id: &str| -> Option<String> {
        let v = e["bodyValues"][part_id]["value"].as_str()?;
        (!v.is_empty()).then_some(v.to_string())
    };
    let classified = |kind: &str| -> Option<String> {
        let parts = e[kind].as_array()?;
        let s: String = parts
            .iter()
            .filter_map(|p| body_value(p["partId"].as_str()?))
            .collect::<Vec<_>>()
            .join("\n");
        (!s.is_empty()).then_some(s)
    };
    let mut text_body = classified("textBody");
    let mut html_body = {
        let has_html = e["htmlBody"]
            .as_array()
            .is_some_and(|p| p.iter().any(|p| p["type"] == "text/html"));
        if has_html {
            classified("htmlBody")
        } else {
            None
        }
    };
    let mime_parts = walk_structure(&e["bodyStructure"]);
    let mut body_source = if html_body.is_some() || text_body.is_some() {
        "jmap".to_string()
    } else {
        "none".to_string()
    };
    // Fallback: walk the MIME tree in order for a displayable text part
    // that JMAP did not classify as a body part. Attachment parts are
    // skipped on purpose: a .xml.gz attachment must not become the body.
    if text_body.is_none() && html_body.is_none() {
        for part in &mime_parts {
            if part.disposition.as_deref() == Some("attachment") {
                continue;
            }
            if part.content_type == "text/html" {
                if let Some(v) = body_value(&part.part_id) {
                    html_body = Some(v);
                    body_source = "structure".to_string();
                    break;
                }
            }
        }
    }
    if text_body.is_none() {
        for part in &mime_parts {
            if part.disposition.as_deref() == Some("attachment") {
                continue;
            }
            if part.content_type == "text/plain" {
                if let Some(v) = body_value(&part.part_id) {
                    text_body = Some(v);
                    body_source = "structure".to_string();
                    break;
                }
            }
        }
    }
    if text_body.is_none() && html_body.is_none() {
        for part in &mime_parts {
            if part.disposition.as_deref() == Some("attachment") {
                continue;
            }
            if part.content_type.starts_with("text/") {
                if let Some(v) = body_value(&part.part_id) {
                    text_body = Some(v);
                    body_source = "structure".to_string();
                    break;
                }
            }
        }
    }
    let strings = |k: &str| {
        e[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    MessageDetail {
        summary: summary(e),
        text_body,
        html_body,
        cc: e["cc"]
            .as_array()
            .map(|a| a.iter().map(addr).collect())
            .unwrap_or_default(),
        message_id: strings("messageId").into_iter().next(),
        references: strings("references"),
        attachments: attachments_from(e, &mime_parts),
        mime_parts,
        body_source,
        raw_blob_id: e["blobId"].as_str().map(str::to_string),
    }
}

/// Flattens a JMAP `bodyStructure` tree into leaves, in MIME order.
/// Multipart containers have `subParts` and no usable body of their own.
fn walk_structure(v: &Value) -> Vec<MimePart> {
    let mut out = Vec::new();
    walk_structure_into(v, &mut out);
    out
}

fn walk_structure_into(v: &Value, out: &mut Vec<MimePart>) {
    if let Some(subs) = v["subParts"].as_array() {
        for s in subs {
            walk_structure_into(s, out);
        }
        return;
    }
    if v["partId"].as_str().is_none() && v["type"].as_str().is_none() {
        return;
    }
    out.push(MimePart {
        part_id: v["partId"].as_str().unwrap_or_default().to_string(),
        content_type: v["type"]
            .as_str()
            .unwrap_or("application/octet-stream")
            .to_string(),
        name: v["name"].as_str().map(str::to_string),
        disposition: v["disposition"].as_str().map(str::to_string),
        size: v["size"].as_u64().unwrap_or(0),
        cid: v["cid"]
            .as_str()
            .map(|c| c.trim_matches(|ch| ch == '<' || ch == '>').to_string()),
        blob_id: v["blobId"].as_str().map(str::to_string),
    });
}

/// Attachment list: JMAP's `attachments` first, then any leaf with
/// `disposition: attachment` that JMAP did not list (defensive, same shape).
fn attachments_from(e: &Value, parts: &[MimePart]) -> Vec<Attachment> {
    let mut out: Vec<Attachment> = Vec::new();
    if let Some(list) = e["attachments"].as_array() {
        for a in list {
            out.push(Attachment {
                part_id: a["partId"].as_str().unwrap_or_default().to_string(),
                blob_id: a["blobId"].as_str().unwrap_or_default().to_string(),
                name: a["name"].as_str().unwrap_or("attachment").to_string(),
                content_type: a["type"]
                    .as_str()
                    .unwrap_or("application/octet-stream")
                    .to_string(),
                size: a["size"].as_u64().unwrap_or(0),
                disposition: a["disposition"].as_str().map(str::to_string),
                cid: a["cid"]
                    .as_str()
                    .map(|c| c.trim_matches(|ch| ch == '<' || ch == '>').to_string()),
            });
        }
    }
    for p in parts {
        // Inline cid parts are attachments for rendering: the web
        // fetches them through the attachment endpoint by part_id.
        let is_cid_part = p.cid.is_some() && p.blob_id.is_some();
        if p.disposition.as_deref() != Some("attachment") && !is_cid_part {
            continue;
        }
        if out.iter().any(|a| a.part_id == p.part_id) {
            continue;
        }
        out.push(Attachment {
            part_id: p.part_id.clone(),
            blob_id: p.blob_id.clone().unwrap_or_default(),
            name: p.name.clone().unwrap_or_else(|| "attachment".to_string()),
            content_type: p.content_type.clone(),
            size: p.size,
            disposition: p.disposition.clone(),
            cid: p.cid.clone(),
        });
    }
    out.retain(|a| !a.part_id.is_empty() && !a.blob_id.is_empty());
    out
}

fn read_limited<R: std::io::Read>(r: R) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut limited = r.take((MAX_PREVIEW_TEXT + 1) as u64);
    std::io::Read::read_to_end(&mut limited, &mut buf)?;
    let truncated = buf.len() > MAX_PREVIEW_TEXT;
    if truncated {
        buf.truncate(MAX_PREVIEW_TEXT);
    }
    Ok((buf, truncated))
}

/// Extracts previewable text from an attachment: plain XML, a gzip stream
/// (`.xml.gz`, the usual DMARC shape), or a zip archive (Google also ships
/// `.zip`; the first `.xml` entry wins). Anything else is an error, so the
/// UI can fall back to "download" instead of showing binary garbage.
/// ZIP preview rule: only a `.xml` entry is ever rendered as text. A zip
/// with no `.xml` entry — including an empty archive — is `not_previewable`
/// (HTTP 415, UI offers a download), never the first entry whatever it is:
/// rendering an arbitrary entry through `from_utf8_lossy` would show binary
/// garbage as if it were a DMARC report.
/// Decompression is capped at `MAX_PREVIEW_TEXT`; oversized output is
/// truncated, never buffered without bound.
pub fn extract_text_attachment(
    name: &str,
    content_type: &str,
    bytes: &[u8],
) -> Result<ExtractedText, MailError> {
    let lower_name = name.to_lowercase();
    let lower_type = content_type.to_lowercase();
    let is_gzip =
        lower_name.ends_with(".gz") || lower_type.contains("gzip") || lower_type.contains("x-gzip");
    let is_zip = lower_name.ends_with(".zip") || lower_type.contains("zip");
    let is_xml = lower_name.ends_with(".xml") || lower_type.contains("xml");
    if is_gzip {
        use flate2::read::GzDecoder;
        let (raw, truncated) = read_limited(GzDecoder::new(bytes))
            .map_err(|e| MailError::Protocol(format!("gzip decode failed: {e}")))?;
        let inner = lower_name
            .strip_suffix(".gz")
            .unwrap_or(&lower_name)
            .to_string();
        return Ok(ExtractedText {
            inner_name: inner,
            text: String::from_utf8_lossy(&raw).into_owned(),
            truncated,
        });
    }
    if is_zip {
        use std::io::Cursor;
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| MailError::Protocol(format!("zip open failed: {e}")))?;
        // ZIP preview rule: the first `.xml` entry wins; every other entry
        // is ignored. A zip with no `.xml` entry (including an empty
        // archive) is `not_previewable`, so the API answers 415 and the UI
        // offers a download instead of rendering an arbitrary entry — e.g.
        // a binary blob — as lossy text.
        let mut pick: Option<usize> = None;
        for i in 0..archive.len() {
            let file = archive
                .by_index(i)
                .map_err(|e| MailError::Protocol(e.to_string()))?;
            if file.is_dir() {
                continue;
            }
            // zip 9: `name()` returns `Result<Cow<str>, ZipError>` — an entry
            // whose name cannot be decoded is never the `.xml` preview pick.
            let is_xml_entry = file
                .name()
                .map(|n| n.to_lowercase().ends_with(".xml"))
                .unwrap_or(false);
            if is_xml_entry {
                pick = Some(i);
                break;
            }
        }
        let i = pick.ok_or_else(|| MailError::Protocol("not_previewable".into()))?;
        let mut file = archive
            .by_index(i)
            .map_err(|e| MailError::Protocol(e.to_string()))?;
        let inner_name = file
            .name()
            .map_err(|e| MailError::Protocol(e.to_string()))?
            .into_owned();
        let (raw, truncated) = read_limited(&mut file)
            .map_err(|e| MailError::Protocol(format!("zip entry read failed: {e}")))?;
        return Ok(ExtractedText {
            inner_name,
            text: String::from_utf8_lossy(&raw).into_owned(),
            truncated,
        });
    }
    if is_xml {
        let (raw, truncated) = if bytes.len() > MAX_PREVIEW_TEXT {
            (bytes[..MAX_PREVIEW_TEXT].to_vec(), true)
        } else {
            (bytes.to_vec(), false)
        };
        return Ok(ExtractedText {
            inner_name: name.to_string(),
            text: String::from_utf8_lossy(&raw).into_owned(),
            truncated,
        });
    }
    Err(MailError::Protocol("not_previewable".into()))
}

pub(crate) async fn check(resp: reqwest::Response) -> Result<Value, MailError> {
    match resp.status().as_u16() {
        401 | 403 => Err(MailError::Auth),
        s if s >= 400 => Err(MailError::Unavailable(format!("HTTP {s}"))),
        _ => resp
            .json()
            .await
            .map_err(|e| MailError::Protocol(e.to_string())),
    }
}

fn has_rcpt(e: &Value, to: &str) -> bool {
    e["to"].as_array().is_some_and(|a| {
        a.iter().any(|t| {
            t["email"]
                .as_str()
                .is_some_and(|x| x.eq_ignore_ascii_case(to))
        })
    })
}

fn addr(v: &Value) -> String {
    match (v["name"].as_str(), v["email"].as_str()) {
        (Some(n), Some(e)) if !n.is_empty() => format!("{n} <{e}>"),
        (_, Some(e)) => e.to_string(),
        _ => String::new(),
    }
}

fn summary(e: &Value) -> MessageSummary {
    let addrs = |k: &str| {
        e[k].as_array()
            .map(|a| a.iter().map(addr).collect::<Vec<String>>())
            .unwrap_or_default()
    };
    MessageSummary {
        id: e["id"].as_str().unwrap_or_default().to_string(),
        from: addrs("from").into_iter().next().unwrap_or_default(),
        to: addrs("to"),
        subject: e["subject"].as_str().unwrap_or_default().to_string(),
        preview: e["preview"].as_str().unwrap_or_default().to_string(),
        received_at: e["receivedAt"].as_str().unwrap_or_default().to_string(),
        is_read: e["keywords"]["$seen"] == true,
        is_draft: e["keywords"]["$draft"] == true,
        has_attachment: e["hasAttachment"] == true,
        size_bytes: e["size"].as_u64().unwrap_or(0),
        is_starred: e["keywords"]["$flagged"] == true,
        labels: labels_of(e),
        thread_id: e["threadId"].as_str().map(str::to_string),
    }
}

fn labels_of(e: &Value) -> Vec<String> {
    let mut out: Vec<String> = e["keywords"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| **v == true && valid_label(k))
        .map(|(k, _)| k.clone())
        .collect();
    out.sort();
    out
}

fn updated(r: &Value, id: &str) -> Result<(), MailError> {
    if r["updated"].as_object().is_some_and(|o| o.contains_key(id)) {
        return Ok(());
    }
    match r["notUpdated"][id]["type"].as_str() {
        Some("notFound") => Err(MailError::NotFound),
        _ => Err(MailError::Protocol(format!(
            "not updated: {}",
            r["notUpdated"]
        ))),
    }
}

/// JMAP Email/create object for a plain-text message in `mailbox`, flagged as a draft.
/// `uploaded` holds the blob ids of already-uploaded attachments (JMAP
/// EmailBodyPart: `blobId` + `type` + `name`; `disposition` marks them as
/// attachments rather than inline parts). Empty when there are none, in
/// which case the `attachments` property is omitted entirely.
fn email_json(c: &Compose, mailbox: &str, uploaded: &[UploadedAttachment]) -> Value {
    let addrs = |v: &[String]| v.iter().map(|e| json!({"email": e})).collect::<Vec<_>>();
    let mut e = json!({
        "mailboxIds": {mailbox: true},
        "keywords": {"$draft": true, "$seen": true},
        "from": [{"email": c.from}],
        "to": addrs(&c.to),
        "subject": c.subject,
        "bodyValues": {"b": {"value": c.text}},
        "textBody": [{"partId": "b", "type": "text/plain"}],
    });
    if !c.cc.is_empty() {
        e["cc"] = json!(addrs(&c.cc));
    }
    if !c.bcc.is_empty() {
        e["bcc"] = json!(addrs(&c.bcc));
    }
    if let Some(html) = &c.html {
        // JMAP builds multipart/alternative from textBody + htmlBody.
        e["bodyValues"]["h"] = json!({"value": html});
        e["htmlBody"] = json!([{"partId": "h", "type": "text/html"}]);
    }
    if let Some(r) = &c.in_reply_to {
        e["inReplyTo"] = json!([r]);
    }
    if !c.references.is_empty() {
        e["references"] = json!(c.references);
    }
    if !uploaded.is_empty() {
        e["attachments"] = json!(uploaded
            .iter()
            .map(|a| json!({
                "blobId": a.blob_id,
                "type": a.content_type,
                "name": a.name,
                "disposition": "attachment",
            }))
            .collect::<Vec<_>>());
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration},
    };

    #[test]
    fn agent_filter_unions_allowlist_and_narrows() {
        let q = AgentQuery {
            folder_ids: vec!["f-inbox".into()],
            labels: vec!["kerja".into()],
            exclude_folder_id: Some("f-trash".into()),
            text: Some("invoice"),
            unread_only: true,
            after: Some("2026-01-01T00:00:00Z".into()),
            limit: 20,
            position: 0,
        };
        let f = agent_filter(&q);
        assert_eq!(f["operator"], "AND");
        let conds = f["conditions"].as_array().unwrap();
        assert_eq!(conds[0]["operator"], "OR");
        assert_eq!(conds[0]["conditions"][0]["inMailbox"], "f-inbox");
        assert_eq!(conds[0]["conditions"][1]["hasKeyword"], "kerja");
        assert_eq!(conds[1]["inMailboxOtherThan"][0], "f-trash");
        assert_eq!(conds[2]["text"], "invoice");
        assert_eq!(conds[3]["notKeyword"], "$seen");
        assert_eq!(conds[4]["after"], "2026-01-01T00:00:00Z");
        // No allowlist search: everything except Trash.
        let open = AgentQuery {
            exclude_folder_id: Some("f-trash".into()),
            text: Some("x"),
            ..Default::default()
        };
        let f = agent_filter(&open);
        assert_eq!(f["conditions"][0]["inMailboxOtherThan"][0], "f-trash");
        // Single folder, no narrowing: the bare condition.
        let one = AgentQuery {
            folder_ids: vec!["f-inbox".into()],
            ..Default::default()
        };
        assert_eq!(agent_filter(&one)["inMailbox"], "f-inbox");
    }

    #[test]
    fn email_json_shapes_a_plain_text_draft() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            in_reply_to: Some("m1@x".into()),
            references: vec!["m0@x".into(), "m1@x".into()],
            ..Default::default()
        };
        let e = email_json(&c, "D", &[]);
        assert_eq!(e["mailboxIds"]["D"], true);
        assert_eq!(e["keywords"]["$draft"], true);
        assert_eq!(e["to"][0]["email"], "b@x.id");
        assert!(e.get("cc").is_none() && e.get("bcc").is_none());
        assert!(e.get("attachments").is_none());
        assert_eq!(e["bodyValues"]["b"]["value"], "Body");
        assert_eq!(e["inReplyTo"][0], "m1@x");
        assert_eq!(e["references"][1], "m1@x");
    }

    #[test]
    fn email_json_emits_attachments() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            ..Default::default()
        };
        let uploaded = vec![
            UploadedAttachment {
                blob_id: "blob-1".into(),
                name: "notes.txt".into(),
                content_type: "text/plain".into(),
            },
            UploadedAttachment {
                blob_id: "blob-2".into(),
                name: "photo.png".into(),
                content_type: "image/png".into(),
            },
        ];
        let e = email_json(&c, "D", &uploaded);
        let atts = e["attachments"].as_array().expect("attachments array");
        assert_eq!(atts.len(), 2);
        assert_eq!(atts[0]["blobId"], "blob-1");
        assert_eq!(atts[0]["type"], "text/plain");
        assert_eq!(atts[0]["name"], "notes.txt");
        assert_eq!(atts[0]["disposition"], "attachment");
        assert_eq!(atts[1]["blobId"], "blob-2");
        assert_eq!(atts[1]["name"], "photo.png");
    }

    #[test]
    fn email_json_emits_html_body_when_present() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            html: Some("<p><b>Body</b></p>".into()),
            ..Default::default()
        };
        let e = email_json(&c, "D", &[]);
        assert_eq!(e["bodyValues"]["b"]["value"], "Body");
        assert_eq!(e["bodyValues"]["h"]["value"], "<p><b>Body</b></p>");
        assert_eq!(e["htmlBody"][0]["partId"], "h");
        assert_eq!(e["htmlBody"][0]["type"], "text/html");
        assert_eq!(e["textBody"][0]["partId"], "b");
    }

    #[test]
    fn email_json_has_no_html_body_without_html() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            ..Default::default()
        };
        let e = email_json(&c, "D", &[]);
        assert!(e.get("htmlBody").is_none());
        assert!(e["bodyValues"].get("h").is_none());
    }

    #[test]
    fn relay_payloads_carry_html_when_present() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            html: Some("<p>Body</p>".into()),
            ..Default::default()
        };
        let r = resend_json(&c);
        assert_eq!(r["text"], "Body");
        assert_eq!(r["html"], "<p>Body</p>");
        let b = brevo_json(&c);
        assert_eq!(b["textContent"], "Body");
        assert_eq!(b["htmlContent"], "<p>Body</p>");
    }

    #[test]
    fn relay_payloads_have_no_html_without_it() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            ..Default::default()
        };
        assert!(resend_json(&c).get("html").is_none());
        assert!(brevo_json(&c).get("htmlContent").is_none());
    }

    #[test]
    fn updated_maps_results() {
        assert!(updated(&json!({"updated": {"x": null}}), "x").is_ok());
        assert!(matches!(
            updated(&json!({"notUpdated": {"x": {"type": "notFound"}}}), "x"),
            Err(MailError::NotFound)
        ));
    }

    /// Google DMARC shape: multipart/mixed, no classified body, one
    /// .xml.gz attachment. The old code rendered this as an empty pane;
    /// the detail must now surface the attachment and say body_source=none.
    fn dmarc_email() -> Value {
        json!({
            "id": "dmarc1",
            "from": [{"email": "noreply-dmarc-support@google.com"}],
            "to": [{"email": "admin@example.com"}],
            "subject": "Report domain: example.com Submitter: google.com Report-ID: 1",
            "preview": "", "receivedAt": "2026-11-04T00:00:00Z",
            "keywords": {"$seen": true}, "size": 12345, "hasAttachment": true,
            "blobId": "msg-blob-1",
            "textBody": [], "htmlBody": [], "bodyValues": {},
            "bodyStructure": {"type": "multipart/mixed", "subParts": [
                {"type": "text/plain", "partId": "1", "blobId": "b1", "size": 0},
                {"type": "application/gzip", "partId": "2", "blobId": "b2", "size": 1234,
                 "name": "google.com!example.com!1700000000!1700086400.xml.gz", "disposition": "attachment"}
            ]},
            "attachments": [{"type": "application/gzip", "partId": "2", "blobId": "b2", "size": 1234,
                "name": "google.com!example.com!1700000000!1700086400.xml.gz", "disposition": "attachment"}]
        })
    }

    #[test]
    fn dmarc_attachment_only_is_not_an_empty_message() {
        let d = detail_from_email(&dmarc_email());
        assert!(d.text_body.is_none() && d.html_body.is_none());
        assert_eq!(d.body_source, "none");
        assert_eq!(d.attachments.len(), 1);
        assert_eq!(d.attachments[0].part_id, "2");
        assert_eq!(d.attachments[0].content_type, "application/gzip");
        assert_eq!(d.mime_parts.len(), 2);
        assert_eq!(d.raw_blob_id.as_deref(), Some("msg-blob-1"));
    }

    #[test]
    fn inline_cid_part_becomes_a_fetchable_attachment() {
        let mut e = dmarc_email();
        e["bodyStructure"] = json!({"type": "multipart/related", "subParts": [
            {"type": "text/html", "partId": "h1", "blobId": "bh", "size": 40},
            {"type": "image/png", "partId": "i1", "blobId": "bi", "size": 99,
             "name": "logo.png", "disposition": "inline", "cid": "<logo@x>"}
        ]});
        e["htmlBody"] = json!([{"type": "text/html", "partId": "h1"}]);
        e["bodyValues"] = json!({"h1": {"value": "<img src=\"cid:logo@x\">"}});
        e["attachments"] = json!([]);
        let d = detail_from_email(&e);
        assert_eq!(d.attachments.len(), 1);
        assert_eq!(d.attachments[0].part_id, "i1");
        assert_eq!(d.attachments[0].blob_id, "bi");
        assert_eq!(d.attachments[0].cid.as_deref(), Some("logo@x"));
    }

    #[test]
    fn nested_text_part_is_found_by_structure_walk() {
        let mut e = dmarc_email();
        e["bodyStructure"] = json!({"type": "multipart/mixed", "subParts": [
            {"type": "text/plain", "partId": "t1", "blobId": "bt", "size": 12}
        ]});
        e["bodyValues"] = json!({"t1": {"value": "Nested hello"}});
        e["attachments"] = json!([]);
        e["hasAttachment"] = json!(false);
        let d = detail_from_email(&e);
        assert_eq!(d.text_body.as_deref(), Some("Nested hello"));
        assert_eq!(d.body_source, "structure");
    }

    #[test]
    fn extract_gzip_and_zip_dmarc_reports() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let xml = "<feedback><report_metadata><org_name>google.com</org_name></report_metadata></feedback>";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(xml.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();
        let out =
            extract_text_attachment("google.com!example.com!1!2.xml.gz", "application/gzip", &gz)
                .unwrap();
        assert_eq!(out.inner_name, "google.com!example.com!1!2.xml");
        assert!(out.text.contains("google.com"));
        assert!(!out.truncated);

        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            zip.start_file(
                "google.com!example.com!1!2.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(xml.as_bytes()).unwrap();
            zip.finish().unwrap();
        }
        let out = extract_text_attachment(
            "google.com!example.com!1!2.zip",
            "application/zip",
            buf.get_ref(),
        )
        .unwrap();
        assert!(out.inner_name.ends_with(".xml"));
        assert!(out.text.contains("<feedback>"));

        assert!(extract_text_attachment("photo.png", "image/png", b"not-text").is_err());
    }

    #[test]
    fn zip_without_xml_entry_is_not_previewable() {
        use std::io::Write;
        // Regression: the first entry used to be picked whatever it was and
        // rendered through `from_utf8_lossy`, so a zip of a text file or a
        // binary blob showed up as a bogus "DMARC preview". Now only a
        // `.xml` entry is previewable; anything else is `not_previewable`
        // (API 415, UI offers a download).
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            zip.start_file("notes.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"not a dmarc report").unwrap();
            zip.start_file("blob.bin", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(&[0xff, 0xfe, 0x00, 0x01]).unwrap();
            zip.finish().unwrap();
        }
        assert!(matches!(
            extract_text_attachment("report.zip", "application/zip", buf.get_ref()),
            Err(MailError::Protocol(msg)) if msg == "not_previewable"
        ));

        // An archive with no entries at all is not previewable either.
        let mut empty = std::io::Cursor::new(Vec::new());
        zip::ZipWriter::new(&mut empty).finish().unwrap();
        assert!(matches!(
            extract_text_attachment("empty.zip", "application/zip", empty.get_ref()),
            Err(MailError::Protocol(msg)) if msg == "not_previewable"
        ));

        // ...but a `.xml` entry still previews even when it is not the
        // first entry in the archive.
        let xml = "<feedback><report_metadata><org_name>google.com</org_name></report_metadata></feedback>";
        let mut mixed = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut mixed);
            zip.start_file("readme.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"ignore me").unwrap();
            zip.start_file(
                "google.com!example.com!1!2.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(xml.as_bytes()).unwrap();
            zip.finish().unwrap();
        }
        let out = extract_text_attachment(
            "google.com!example.com!1!2.zip",
            "application/zip",
            mixed.get_ref(),
        )
        .unwrap();
        assert!(out.inner_name.ends_with(".xml"));
        assert!(out.text.contains("<feedback>"));
    }

    #[test]
    fn malicious_zip_symlink_huge_entry_does_not_panic() {
        use std::io::Write;
        // Regression (zip 2.6.1 RUSTSEC-2026-0367/-0368/-0369/-0429, "Zip
        // Cloaking"): a crafted archive whose symlink entry declares a huge
        // uncompressed size must never abort or panic the preview path, never
        // follow the link, and never buffer unbounded output. IRIS only ever
        // reads a single entry bytes through read_limited and never calls
        // extract, so there is no path on disk to escape to.
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            zip.start_file(
                "link.xml",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored)
                    .unix_permissions(0o120777),
            )
            .unwrap();
            zip.write_all(b"/etc/passwd").unwrap();
            zip.finish().unwrap();
        }
        let mut bytes = buf.into_inner();
        // Lie in both headers: the symlink entry claims 4 GiB - 1 of
        // uncompressed data while only 11 bytes are actually present.
        let huge = u32::MAX.to_le_bytes();
        // Local file header: uncompressed size at offset 22.
        bytes[22..26].copy_from_slice(&huge);
        // Central directory header: uncompressed size at offset 24.
        let cd = bytes
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory header present");
        bytes[cd + 24..cd + 28].copy_from_slice(&huge);
        if let Ok(out) = extract_text_attachment("evil.zip", "application/zip", &bytes) {
            assert_eq!(out.inner_name, "link.xml");
            assert!(out.text.len() <= MAX_PREVIEW_TEXT);
            assert!(!out.text.contains("root:"));
        }
    }

    #[test]
    fn folder_filter_combines_mailbox_and_text() {
        let plain = folder_filter("m1", None);
        assert_eq!(plain["inMailbox"], "m1");
        assert!(plain.get("operator").is_none());
        let searched = folder_filter("m1", Some("  invoice  "));
        assert_eq!(searched["operator"], "AND");
        assert_eq!(searched["conditions"][0]["inMailbox"], "m1");
        assert_eq!(searched["conditions"][1]["text"], "invoice");
        // A blank search term is the same as no search.
        assert_eq!(folder_filter("m1", Some("   "))["inMailbox"], "m1");
    }

    /// Minimal Email object for thread tests: only what `summary` and
    /// `detail_from_email` read.
    fn thread_email(id: &str, thread: &str, subject: &str, received_at: &str) -> Value {
        json!({
            "id": id, "threadId": thread,
            "from": [{"email": "a@example.com"}],
            "to": [{"email": "b@example.com"}],
            "subject": subject, "preview": "", "receivedAt": received_at,
            "keywords": {"$seen": true}, "size": 100, "hasAttachment": false,
            "textBody": [], "htmlBody": [], "bodyValues": {}, "bodyStructure": {},
        })
    }

    #[test]
    fn summary_carries_thread_id() {
        let s = summary(&thread_email("m1", "t9", "Hi", "2026-11-08T00:00:00Z"));
        assert_eq!(s.thread_id.as_deref(), Some("t9"));
        let mut e = thread_email("m2", "t9", "Hi", "2026-11-08T00:00:00Z");
        e.as_object_mut().unwrap().remove("threadId");
        assert_eq!(summary(&e).thread_id, None);
    }

    #[test]
    fn thread_from_details_sorts_oldest_first() {
        let newest = detail_from_email(&thread_email(
            "m3",
            "t1",
            "Re: Launch",
            "2026-11-08T03:00:00Z",
        ));
        let oldest = detail_from_email(&thread_email("m1", "t1", "Launch", "2026-11-08T01:00:00Z"));
        let middle = detail_from_email(&thread_email(
            "m2",
            "t1",
            "Re: Launch",
            "2026-11-08T02:00:00Z",
        ));
        let t = thread_from_details("t1", vec![newest, oldest, middle]).unwrap();
        assert_eq!(t.thread_id, "t1");
        assert_eq!(t.subject, "Re: Launch");
        let ids: Vec<&str> = t.messages.iter().map(|d| d.summary.id.as_str()).collect();
        assert_eq!(ids, ["m1", "m2", "m3"]);
    }

    #[test]
    fn thread_subject_falls_back_to_older_subject() {
        let newest = detail_from_email(&thread_email("m2", "t1", "", "2026-11-08T02:00:00Z"));
        let oldest = detail_from_email(&thread_email("m1", "t1", "Launch", "2026-11-08T01:00:00Z"));
        let t = thread_from_details("t1", vec![newest, oldest]).unwrap();
        assert_eq!(t.subject, "Launch");
    }

    #[test]
    fn thread_from_details_empty_is_not_found() {
        assert!(matches!(
            thread_from_details("t1", vec![]),
            Err(MailError::NotFound)
        ));
    }

    #[test]
    fn is_draft_email_accepts_keyword_or_drafts_folder() {
        // $draft keyword, in another folder.
        let e = json!({"mailboxIds": {"f-inbox": true}, "keywords": {"$draft": true}});
        assert!(is_draft_email(&e, "f-drafts"));
        // In the Drafts mailbox, no keyword (e.g. moved there by hand).
        let e = json!({"mailboxIds": {"f-drafts": true}, "keywords": {}});
        assert!(is_draft_email(&e, "f-drafts"));
        // A real message: neither in Drafts nor keyworded.
        let e = json!({"mailboxIds": {"f-inbox": true}, "keywords": {"$seen": true}});
        assert!(!is_draft_email(&e, "f-drafts"));
        // Missing mailboxIds/keywords entirely: not a draft.
        let e = json!({});
        assert!(!is_draft_email(&e, "f-drafts"));
    }

    fn snap(total: u64, newest: Option<&str>) -> InboxSnapshot {
        InboxSnapshot {
            total,
            newest_id: newest.map(str::to_string),
        }
    }

    #[test]
    fn snapshot_from_query_reads_total_and_newest() {
        let q = json!({"total": 14, "ids": ["b2aaaaap"], "queryState": "sde"});
        assert_eq!(snapshot_from_query(&q), snap(14, Some("b2aaaaap")));
        assert_eq!(
            snapshot_from_query(&json!({"total": 0, "ids": []})),
            snap(0, None)
        );
        // A missing total or ids list reads as an empty inbox, never a panic.
        assert_eq!(snapshot_from_query(&json!({})), snap(0, None));
    }

    #[test]
    fn new_mail_count_counts_arrivals() {
        // One arrival: total up, newest replaced.
        assert_eq!(
            new_mail_count(&snap(13, Some("a")), &snap(14, Some("b"))),
            1
        );
        // Three arrivals at once.
        assert_eq!(
            new_mail_count(&snap(13, Some("a")), &snap(16, Some("d"))),
            3
        );
        // Nothing changed.
        assert_eq!(
            new_mail_count(&snap(13, Some("a")), &snap(13, Some("a"))),
            0
        );
        // Arrival plus a deletion in one interval: flat total, new newest.
        assert_eq!(
            new_mail_count(&snap(13, Some("a")), &snap(13, Some("b"))),
            1
        );
        // A read or a move out is not an arrival: flat total, same newest.
        assert_eq!(
            new_mail_count(&snap(13, Some("a")), &snap(12, Some("a"))),
            0
        );
        // Inbox emptied: no arrival, even though the newest id vanished.
        assert_eq!(new_mail_count(&snap(1, Some("a")), &snap(0, None)), 0);
        // First message in an empty inbox.
        assert_eq!(new_mail_count(&snap(0, None), &snap(1, Some("a"))), 1);
    }

    /// What a fake JMAP server answers. One fake serves one test, so the
    /// behaviour is fixed up front instead of switched mid-test.
    enum FakeMode {
        /// Thread fetch: `Thread/get` reports these ids (oldest first);
        /// `Email/get` answers every requested id with a `body_len`-byte
        /// text body.
        Thread { ids: Vec<String>, body_len: usize },
        /// Draft check / save: `Mailbox/get` reports the five standard
        /// folders; a one-id `Email/get` answers whether that id is a
        /// draft (`None` = it does not exist); `Email/set` reports a
        /// fresh draft id.
        Draft { probe_draft: Option<bool> },
        /// Folder listing: only Inbox exists, plus a role-less
        /// folder named Archive. `folders` would assign it the
        /// archive role and create the rest; `folders_existing`
        /// must mutate nothing.
        SparseFolders,
    }

    /// Minimal fake JMAP server, mirroring the `FakeJmap` in `apps/api`:
    /// reads one request per connection (until Content-Length), records
    /// every method call, and answers from its fixed `FakeMode`. The
    /// accept loop gives up after 5s idle, so the task ends on its own.
    struct FakeJmap {
        base_url: String,
        requests: Arc<Mutex<Vec<Value>>>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn fake_jmap(mode: FakeMode) -> FakeJmap {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let task_requests = requests.clone();
        let mode = Arc::new(mode);
        let task = tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(Duration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                // Read one request: headers, then exactly Content-Length bytes.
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
                let Some(end) = header_end else { continue };
                let Some(total) = expected else { continue };
                if bytes.len() < total {
                    continue;
                }
                let body: Value =
                    serde_json::from_slice(&bytes[end + 4..total]).unwrap_or(Value::Null);
                task_requests.lock().unwrap().push(body.clone());
                let payload = fake_response(&mode, &body);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                if stream.write_all(response.as_bytes()).await.is_err() {
                    continue;
                }
                let _ = stream.flush().await;
            }
        });
        FakeJmap {
            base_url,
            requests,
            _task: task,
        }
    }

    /// One JMAP answer for one recorded request body.
    fn fake_response(mode: &FakeMode, body: &Value) -> String {
        let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
        let mut responses = Vec::new();
        for call in &calls {
            let name = call[0].as_str().unwrap_or_default();
            let args = &call[1];
            let result = match name {
                "Thread/get" => match mode {
                    FakeMode::Thread { ids, .. } => json!({
                        "accountId": "acct",
                        "list": [{"id": "t1", "emailIds": ids}],
                        "state": "s",
                    }),
                    FakeMode::Draft { .. } | FakeMode::SparseFolders => {
                        json!({"accountId": "acct", "list": [], "state": "s"})
                    }
                },
                "Email/get" => {
                    let wanted: Vec<&str> = args["ids"]
                        .as_array()
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let list: Vec<Value> = match mode {
                        FakeMode::Thread { body_len, .. } => wanted
                            .iter()
                            .map(|id| thread_message(id, *body_len))
                            .collect(),
                        FakeMode::SparseFolders => vec![],
                        FakeMode::Draft { probe_draft } => match probe_draft {
                            None => vec![],
                            Some(true) => vec![json!({
                                "id": "old-draft",
                                "mailboxIds": {"f-drafts": true},
                                "keywords": {"$draft": true},
                            })],
                            Some(false) => vec![json!({
                                "id": "old-draft",
                                "mailboxIds": {"f-inbox": true},
                                "keywords": {"$seen": true},
                            })],
                        },
                    };
                    json!({"accountId": "acct", "list": list, "state": "s"})
                }
                "Mailbox/get" => match mode {
                    FakeMode::SparseFolders => json!({
                        "accountId": "acct",
                        "list": [
                            {"id": "f-inbox", "name": "Inbox", "role": "inbox", "totalEmails": 0, "unreadEmails": 0},
                            {"id": "f-archive-named", "name": "Archive", "role": null, "totalEmails": 0, "unreadEmails": 0},
                        ],
                        "state": "s",
                    }),
                    _ => json!({
                    "accountId": "acct",
                    "list": [
                        {"id": "f-inbox", "name": "Inbox", "role": "inbox", "totalEmails": 0, "unreadEmails": 0},
                        {"id": "f-sent", "name": "Sent", "role": "sent", "totalEmails": 0, "unreadEmails": 0},
                        {"id": "f-drafts", "name": "Drafts", "role": "drafts", "totalEmails": 0, "unreadEmails": 0},
                        {"id": "f-archive", "name": "Archive", "role": "archive", "totalEmails": 0, "unreadEmails": 0},
                        {"id": "f-trash", "name": "Trash", "role": "trash", "totalEmails": 0, "unreadEmails": 0},
                    ],
                    "state": "s",
                    }),
                },
                "x:AppPassword/set" => json!({
                    "accountId": "acct",
                    "created": {"n": {"id": "cred-new", "secret": "app-secret"}},
                    "destroyed": [],
                    "notDestroyed": {"cred-1": {"type": "forbidden"}},
                    "state": "s",
                }),
                "Email/set" => json!({
                    "accountId": "acct",
                    "created": {"n": {"id": "new-draft"}},
                    "destroyed": ["old-draft"],
                    "state": "s",
                }),
                "Identity/get" => json!({
                    "accountId": "acct",
                    "list": [{"id": "id-hello", "email": "hello@x.id", "name": "Hello"}],
                    "state": "s",
                }),
                "EmailSubmission/set" => json!({
                    "accountId": "acct",
                    "created": {"s": {"id": "sub-1"}},
                    "state": "s",
                }),
                _ => json!({"accountId": "acct", "list": [], "state": "s"}),
            };
            responses.push(json!([name, result, "c"]));
        }
        serde_json::to_string(&json!({"methodResponses": responses})).unwrap()
    }

    /// One thread message as the fake server returns it: a `body_len`-byte
    /// text body, `receivedAt` ordered by the numeric suffix of its id
    /// (so `m0` is the oldest, `m249` the newest).
    fn thread_message(id: &str, body_len: usize) -> Value {
        let n: usize = id
            .strip_prefix('m')
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        json!({
            "id": id,
            "threadId": "t1",
            "subject": format!("Re: {id}"),
            "preview": "hi",
            "receivedAt": format!("2026-11-14T00:{:02}:{:02}Z", n / 60, n % 60),
            "from": [{"email": "a@x.id"}],
            "to": [{"email": "b@x.id"}],
            "keywords": {},
            "size": body_len,
            "hasAttachment": false,
            "textBody": [{"partId": "p", "type": "text/plain"}],
            "bodyValues": {"p": {"value": "x".repeat(body_len)}},
        })
    }

    /// The `args` of every recorded call with this JMAP method name, in order.
    fn recorded_calls(fake: &FakeJmap, name: &str) -> Vec<Value> {
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|b| b["methodCalls"].as_array().cloned().unwrap_or_default())
            .filter(|c| c[0].as_str() == Some(name))
            .map(|c| c[1].clone())
            .collect()
    }

    #[tokio::test]
    async fn folders_existing_never_mutates_the_mailbox() {
        let fake = fake_jmap(FakeMode::SparseFolders).await;
        let client = JmapClient::new(fake.base_url.clone());
        let folders = client
            .folders_existing("u", "p", "acct")
            .await
            .expect("folders list");
        // Only what exists: Inbox by role, the role-less Archive
        // as a custom folder. No sent/drafts/trash invented.
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].role, "inbox");
        assert_eq!(folders[1].role, CUSTOM_ROLE);
        assert_eq!(folders[1].name, "Archive");
        assert!(
            recorded_calls(&fake, "Mailbox/set").is_empty(),
            "read-only listing must not create folders or assign roles"
        );
    }

    #[tokio::test]
    async fn create_app_password_sends_the_given_permissions() {
        let fake = fake_jmap(FakeMode::SparseFolders).await;
        let client = JmapClient::new(fake.base_url.clone());
        let replace = json!({"@type": "Replace", "permissions": {"authenticate": true}});
        let (id, _secret) = client
            .create_app_password_with_permissions(
                "u",
                "p",
                "agent",
                "2027-01-01T00:00:00Z",
                &replace,
            )
            .await
            .expect("created");
        assert_eq!(id, "cred-new");
        let calls = recorded_calls(&fake, "x:AppPassword/set");
        assert_eq!(calls[0]["create"]["n"]["permissions"], replace);
        // The plain variant still inherits (session credentials).
        client
            .create_app_password("u", "p", "session", "2027-01-01T00:00:00Z")
            .await
            .expect("created");
        let calls = recorded_calls(&fake, "x:AppPassword/set");
        assert_eq!(
            calls[1]["create"]["n"]["permissions"],
            json!({"@type": "Inherit"})
        );
    }

    #[tokio::test]
    async fn destroy_app_password_refusal_is_an_error() {
        let fake = fake_jmap(FakeMode::SparseFolders).await;
        let client = JmapClient::new(fake.base_url.clone());
        let err = client
            .destroy_app_password("u", "p", "cred-1")
            .await
            .unwrap_err();
        assert!(matches!(err, MailError::Protocol(_)), "{err:?}");
    }

    fn test_compose() -> Compose {
        Compose {
            from: "a@x.id".into(),
            to: vec!["b@x.id".into()],
            subject: "Hi".into(),
            text: "Body".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn get_thread_fetches_a_huge_thread_in_small_batches() {
        let ids: Vec<String> = (0..250).map(|i| format!("m{i}")).collect();
        let fake = fake_jmap(FakeMode::Thread { ids, body_len: 2 }).await;
        let client = JmapClient::new(fake.base_url.clone());
        let thread = client
            .get_thread("u", "p", "acct", "t1")
            .await
            .expect("thread loads");
        // A 250-message thread is capped to its newest 200, oldest first.
        assert_eq!(thread.messages.len(), MAX_THREAD_MESSAGES);
        assert_eq!(thread.messages[0].summary.id, "m50");
        assert_eq!(thread.messages[199].summary.id, "m249");
        // And it never arrived as one giant fetch: ten calls of 20,
        // newest slice first.
        let gets = recorded_calls(&fake, "Email/get");
        assert_eq!(gets.len(), MAX_THREAD_MESSAGES / MAX_THREAD_FETCH_BATCH);
        assert!(gets.iter().all(|a| a["ids"]
            .as_array()
            .is_some_and(|ids| ids.len() == MAX_THREAD_FETCH_BATCH)));
        assert_eq!(gets[0]["ids"][0].as_str(), Some("m230"));
        assert_eq!(gets[0]["ids"][19].as_str(), Some("m249"));
    }

    #[tokio::test]
    async fn get_thread_stops_once_the_body_budget_is_reached() {
        let ids: Vec<String> = (0..250).map(|i| format!("m{i}")).collect();
        // Twenty 600 KB bodies already pass the 10 MB budget, so the
        // newest batch is all the thread returns; the older messages
        // are never fetched.
        let fake = fake_jmap(FakeMode::Thread {
            ids,
            body_len: 600_000,
        })
        .await;
        let client = JmapClient::new(fake.base_url.clone());
        let thread = client
            .get_thread("u", "p", "acct", "t1")
            .await
            .expect("thread loads");
        assert_eq!(thread.messages.len(), MAX_THREAD_FETCH_BATCH);
        assert_eq!(thread.messages[0].summary.id, "m230");
        assert_eq!(recorded_calls(&fake, "Email/get").len(), 1);
        let kept: usize = thread
            .messages
            .iter()
            .map(|d| d.text_body.as_ref().map_or(0, |s| s.len()))
            .sum();
        assert!(kept >= MAX_THREAD_BODY_BYTES);
    }

    #[tokio::test]
    async fn is_replaceable_draft_refuses_a_real_message() {
        let fake = fake_jmap(FakeMode::Draft {
            probe_draft: Some(false),
        })
        .await;
        let client = JmapClient::new(fake.base_url.clone());
        let err = client
            .is_replaceable_draft("u", "p", "acct", "f-drafts", "old-draft")
            .await;
        assert!(matches!(err, Err(MailError::NotDraft)));
    }

    #[tokio::test]
    async fn is_replaceable_draft_accepts_a_draft_and_tolerates_a_missing_one() {
        let fake = fake_jmap(FakeMode::Draft {
            probe_draft: Some(true),
        })
        .await;
        let client = JmapClient::new(fake.base_url.clone());
        assert!(client
            .is_replaceable_draft("u", "p", "acct", "f-drafts", "old-draft")
            .await
            .unwrap());
        let gone = fake_jmap(FakeMode::Draft { probe_draft: None }).await;
        let client = JmapClient::new(gone.base_url.clone());
        assert!(!client
            .is_replaceable_draft("u", "p", "acct", "f-drafts", "old-draft")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn save_draft_never_destroys_a_real_message() {
        let fake = fake_jmap(FakeMode::Draft {
            probe_draft: Some(false),
        })
        .await;
        let client = JmapClient::new(fake.base_url.clone());
        let err = client
            .save_draft("u", "p", "acct", &test_compose(), Some("old-draft"))
            .await;
        assert!(matches!(err, Err(MailError::NotDraft)));
        // The guard ran (one probe) and no Email/set ever happened, so
        // the original is still there: an autosave can no longer destroy it.
        assert_eq!(recorded_calls(&fake, "Email/get").len(), 1);
        assert_eq!(recorded_calls(&fake, "Email/set").len(), 0);
    }

    #[tokio::test]
    async fn send_as_shared_files_copy_in_group_sent() {
        // Slice 3: a member sends as the shared address with their
        // own credential and the GROUP account id. Filing follows
        // accountId, so Drafts and the Sent copy land in the group
        // account every member sees, never the member's own Sent.
        let fake = fake_jmap(FakeMode::Draft { probe_draft: None }).await;
        let client = JmapClient::new(fake.base_url.clone());
        let mut c = test_compose();
        c.from = "hello@x.id".into();
        client
            .send("member@x.id", "member-pass", "acct-group", &c, None)
            .await
            .expect("send as shared works");
        // Every call scoped to the group account.
        for name in [
            "Mailbox/get",
            "Identity/get",
            "Email/set",
            "EmailSubmission/set",
        ] {
            let calls = recorded_calls(&fake, name);
            assert_eq!(calls.len(), 1, "{name}");
            assert_eq!(calls[0]["accountId"], "acct-group", "{name}");
        }
        let set = &recorded_calls(&fake, "Email/set")[0];
        assert_eq!(set["create"]["n"]["from"][0]["email"], "hello@x.id");
        assert_eq!(set["create"]["n"]["mailboxIds"], json!({"f-drafts": true}));
        let sub = &recorded_calls(&fake, "EmailSubmission/set")[0];
        assert_eq!(sub["create"]["s"]["identityId"], "id-hello");
        assert_eq!(
            sub["onSuccessUpdateEmail"]["#s"]["mailboxIds/f-sent"],
            json!(true)
        );
        assert_eq!(
            sub["onSuccessUpdateEmail"]["#s"]["mailboxIds/f-drafts"],
            json!(null)
        );
    }

    #[tokio::test]
    async fn save_draft_replaces_a_real_draft() {
        let fake = fake_jmap(FakeMode::Draft {
            probe_draft: Some(true),
        })
        .await;
        let client = JmapClient::new(fake.base_url.clone());
        let id = client
            .save_draft("u", "p", "acct", &test_compose(), Some("old-draft"))
            .await
            .expect("draft saves");
        assert_eq!(id, "new-draft");
        let sets = recorded_calls(&fake, "Email/set");
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0]["destroy"], json!(["old-draft"]));
    }
}

/// Outbound relay over Resend's HTTP API, used for recipients outside our own domains
/// (the host can't send on port 25).
#[derive(Clone)]
pub struct ResendClient {
    api_key: String,
    endpoint: String,
    http: reqwest::Client,
}

impl ResendClient {
    pub fn new(api_key: String) -> Self {
        Self::with_endpoint(api_key, "https://api.resend.com/emails".to_string())
    }

    /// Creates a client for a configured non-production relay endpoint.
    pub fn with_endpoint(api_key: String, endpoint: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .expect("reqwest client");
        Self {
            api_key,
            endpoint,
            http,
        }
    }

    pub async fn send(&self, c: &Compose) -> Result<String, MailError> {
        let resp = self
            .http
            .post(&self.endpoint)
            .bearer_auth(&self.api_key)
            .json(&resend_json(c))
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        let status = resp.status().as_u16();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        match status {
            200..=299 => Ok(v["id"].as_str().unwrap_or_default().to_string()),
            // A definitive HTTP refusal: another relay may succeed, so
            // this maps to `RelayFailed`, not `Unavailable`.
            401 | 403 | 429 | 500.. => Err(MailError::RelayFailed(format!(
                "relay HTTP {status}: {}",
                v["message"]
            ))),
            _ => Err(MailError::Rejected(
                v["message"]
                    .as_str()
                    .unwrap_or("relay refused the message")
                    .to_string(),
            )),
        }
    }
}

fn resend_json(c: &Compose) -> Value {
    let mut v = json!({"from": c.from, "to": c.to, "subject": c.subject, "text": c.text});
    if let Some(html) = &c.html {
        v["html"] = json!(html);
    }
    if !c.cc.is_empty() {
        v["cc"] = json!(c.cc);
    }
    if !c.bcc.is_empty() {
        v["bcc"] = json!(c.bcc);
    }
    if !c.attachments.is_empty() {
        // Resend's format: base64 content + filename per attachment.
        v["attachments"] = json!(c
            .attachments
            .iter()
            .map(|a| json!({
                "content": BASE64.encode(&a.bytes),
                "filename": a.name,
            }))
            .collect::<Vec<_>>());
    }
    let mut headers = serde_json::Map::new();
    if let Some(r) = &c.in_reply_to {
        headers.insert("In-Reply-To".into(), json!(format!("<{r}>")));
    }
    if !c.references.is_empty() {
        headers.insert(
            "References".into(),
            json!(c
                .references
                .iter()
                .map(|r| format!("<{r}>"))
                .collect::<Vec<_>>()
                .join(" ")),
        );
    }
    if !headers.is_empty() {
        v["headers"] = Value::Object(headers);
    }
    v
}

/// Outbound relay over Brevo's HTTP API (`POST /v3/smtp/email`), the
/// second provider in the failover chain. Same `send` shape as
/// `ResendClient`. Brevo's API differs in three places, all verified
/// against the Brevo API reference
/// (developers.brevo.com/reference/send-transac-email): auth is an
/// `api-key` header (not Bearer), a single send answers 201 with
/// `{"messageId": "..."}`, and the body takes `sender`/`to`/
/// `subject`/`textContent` plus optional `cc`, `bcc`, `attachment`
/// (`{content, name}` base64) and `headers`.
#[derive(Clone)]
pub struct BrevoClient {
    api_key: String,
    endpoint: String,
    http: reqwest::Client,
}

impl BrevoClient {
    pub fn new(api_key: String) -> Self {
        Self::with_endpoint(api_key, "https://api.brevo.com/v3/smtp/email".to_string())
    }

    /// Creates a client for a configured non-production relay endpoint.
    pub fn with_endpoint(api_key: String, endpoint: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .expect("reqwest client");
        Self {
            api_key,
            endpoint,
            http,
        }
    }

    pub async fn send(&self, c: &Compose) -> Result<String, MailError> {
        let resp = self
            .http
            .post(&self.endpoint)
            .header("api-key", &self.api_key)
            .json(&brevo_json(c))
            .send()
            .await
            .map_err(|e| MailError::Unavailable(e.to_string()))?;
        let status = resp.status().as_u16();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        match status {
            200..=299 => Ok(v["messageId"].as_str().unwrap_or_default().to_string()),
            // 402 is Brevo's "credits exhausted": a definitive refusal,
            // so it fails over like 401/403/429/5xx.
            401 | 402 | 403 | 429 | 500.. => Err(MailError::RelayFailed(format!(
                "relay HTTP {status}: {}",
                v["message"]
            ))),
            _ => Err(MailError::Rejected(
                v["message"]
                    .as_str()
                    .unwrap_or("relay refused the message")
                    .to_string(),
            )),
        }
    }
}

fn brevo_json(c: &Compose) -> Value {
    // Brevo takes recipient objects, not bare strings, and `sender`
    // as an object; the body is plain text (`textContent`) plus HTML
    // (`htmlContent`) when the message was composed in rich-text mode.
    // Standard headers (In-Reply-To, References) are left out: Brevo's
    // API accepts custom headers only, so threading headers would not
    // survive the relay.
    let mut v = json!({
        "sender": {"email": c.from},
        "to": c.to.iter().map(|t| json!({"email": t})).collect::<Vec<_>>(),
        "subject": c.subject,
        "textContent": c.text,
    });
    if let Some(html) = &c.html {
        v["htmlContent"] = json!(html);
    }
    if !c.cc.is_empty() {
        v["cc"] = json!(c.cc.iter().map(|t| json!({"email": t})).collect::<Vec<_>>());
    }
    if !c.bcc.is_empty() {
        v["bcc"] = json!(c
            .bcc
            .iter()
            .map(|t| json!({"email": t}))
            .collect::<Vec<_>>());
    }
    if !c.attachments.is_empty() {
        // Brevo's format: base64 content + name per attachment.
        v["attachment"] = json!(c
            .attachments
            .iter()
            .map(|a| json!({
                "content": BASE64.encode(&a.bytes),
                "name": a.name,
            }))
            .collect::<Vec<_>>());
    }
    v
}

/// One outbound relay provider. The name is the value stored in the
/// `provider` column of `integration_email_requests`.
#[derive(Clone)]
pub enum Relay {
    Resend(ResendClient),
    Brevo(BrevoClient),
}

impl Relay {
    pub fn name(&self) -> &'static str {
        match self {
            Relay::Resend(_) => "resend",
            Relay::Brevo(_) => "brevo",
        }
    }

    pub async fn send(&self, c: &Compose) -> Result<String, MailError> {
        match self {
            Relay::Resend(client) => client.send(c).await,
            Relay::Brevo(client) => client.send(c).await,
        }
    }
}

/// Receipt for a delivered message: which relay sent it, and the id
/// that relay assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayReceipt {
    pub provider: &'static str,
    pub message_id: String,
}

/// Ordered outbound relays with failover: tries each provider in
/// order and returns the first success. Fails over ONLY on a
/// definitive HTTP refusal (`MailError::RelayFailed`): a transport
/// error (`Unavailable`) leaves the outcome unknown, so retrying
/// elsewhere could double-send, and a permanent refusal
/// (`Rejected`) would fail on every provider.
#[derive(Clone)]
pub struct RelayChain {
    providers: Vec<Relay>,
}

impl RelayChain {
    pub fn new(providers: Vec<Relay>) -> Self {
        Self { providers }
    }

    /// Provider names in try order, for the admin summary.
    pub fn provider_names(&self) -> Vec<&'static str> {
        self.providers.iter().map(|p| p.name()).collect()
    }

    /// The provider that produced a chain error, read from the
    /// "{provider}: " prefix the chain folds into every error it
    /// returns. `None` when the error did not come from this chain.
    pub fn provider_of_error(&self, err: &MailError) -> Option<&'static str> {
        let inner = match err {
            MailError::Rejected(s) | MailError::Unavailable(s) | MailError::RelayFailed(s) => s,
            _ => return None,
        };
        self.providers.iter().find_map(|p| {
            inner
                .strip_prefix(&format!("{}: ", p.name()))
                .map(|_| p.name())
        })
    }

    pub async fn send(&self, c: &Compose) -> Result<RelayReceipt, MailError> {
        let mut last_err: Option<MailError> = None;
        for provider in &self.providers {
            match provider.send(c).await {
                Ok(message_id) => {
                    return Ok(RelayReceipt {
                        provider: provider.name(),
                        message_id,
                    });
                }
                Err(err @ MailError::RelayFailed(_)) => {
                    last_err = Some(wrap_with_provider(provider, err));
                }
                Err(err) => {
                    // Transport error or permanent refusal: the outcome
                    // is unknown or would fail everywhere, so stop here.
                    return Err(wrap_with_provider(provider, err));
                }
            }
        }
        Err(last_err.expect("a relay chain always tries at least one provider"))
    }
}

/// Fold the provider name into an error's message, so the reason
/// stored for a failed send names the relay that produced it and
/// `provider_of_error` can read it back.
fn wrap_with_provider(provider: &Relay, err: MailError) -> MailError {
    let name = provider.name();
    match err {
        MailError::Rejected(detail) => MailError::Rejected(format!("{name}: {detail}")),
        MailError::Unavailable(detail) => MailError::Unavailable(format!("{name}: {detail}")),
        MailError::RelayFailed(detail) => MailError::RelayFailed(format!("{name}: {detail}")),
        other => other,
    }
}

#[cfg(test)]
mod resend_tests {
    use super::*;

    #[test]
    fn resend_payload() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@gmail.com".into()],
            bcc: vec!["c@y.id".into()],
            subject: "Re: hi".into(),
            text: "t".into(),
            in_reply_to: Some("m1@x".into()),
            references: vec!["m0@x".into(), "m1@x".into()],
            ..Default::default()
        };
        let v = resend_json(&c);
        assert_eq!(v["from"], "a@x.id");
        assert_eq!(v["to"][0], "b@gmail.com");
        assert!(v.get("cc").is_none());
        assert!(v.get("attachments").is_none());
        assert_eq!(v["bcc"][0], "c@y.id");
        assert_eq!(v["headers"]["In-Reply-To"], "<m1@x>");
        assert_eq!(v["headers"]["References"], "<m0@x> <m1@x>");
    }

    #[test]
    fn resend_payload_with_attachments() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@gmail.com".into()],
            subject: "files".into(),
            text: "t".into(),
            attachments: vec![ComposeAttachment {
                name: "hello.txt".into(),
                content_type: "text/plain".into(),
                bytes: b"hello".to_vec(),
            }],
            ..Default::default()
        };
        let v = resend_json(&c);
        let atts = v["attachments"].as_array().expect("attachments array");
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0]["filename"], "hello.txt");
        // Resend wants base64 content; it must decode back to the raw bytes.
        let decoded = BASE64
            .decode(atts[0]["content"].as_str().expect("base64 string"))
            .expect("valid base64");
        assert_eq!(decoded, b"hello");
    }
}

#[cfg(test)]
mod brevo_tests {
    use super::*;

    #[test]
    fn brevo_payload() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@gmail.com".into()],
            cc: vec!["d@y.id".into()],
            bcc: vec!["c@y.id".into()],
            subject: "Re: hi".into(),
            text: "t".into(),
            in_reply_to: Some("m1@x".into()),
            references: vec!["m0@x".into(), "m1@x".into()],
            ..Default::default()
        };
        let v = brevo_json(&c);
        // Brevo takes recipient objects, not bare strings.
        assert_eq!(v["sender"]["email"], "a@x.id");
        assert_eq!(v["to"][0]["email"], "b@gmail.com");
        assert_eq!(v["cc"][0]["email"], "d@y.id");
        assert_eq!(v["bcc"][0]["email"], "c@y.id");
        assert_eq!(v["subject"], "Re: hi");
        assert_eq!(v["textContent"], "t");
        // Standard threading headers are not sent: Brevo's API
        // accepts custom headers only.
        assert!(v.get("headers").is_none());
        assert!(v.get("attachment").is_none());
    }

    #[test]
    fn brevo_payload_with_attachments() {
        let c = Compose {
            from: "a@x.id".into(),
            to: vec!["b@gmail.com".into()],
            subject: "files".into(),
            text: "t".into(),
            attachments: vec![ComposeAttachment {
                name: "hello.txt".into(),
                content_type: "text/plain".into(),
                bytes: b"hello".to_vec(),
            }],
            ..Default::default()
        };
        let v = brevo_json(&c);
        let atts = v["attachment"].as_array().expect("attachment array");
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0]["name"], "hello.txt");
        // Brevo wants base64 content; it must decode back to the raw bytes.
        let decoded = BASE64
            .decode(atts[0]["content"].as_str().expect("base64 string"))
            .expect("valid base64");
        assert_eq!(decoded, b"hello");
    }
}
