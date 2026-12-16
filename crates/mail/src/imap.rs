//! Minimal IMAP client for mail import (Slice B).
//!
//! Only what import needs: greeting, LOGIN, STARTTLS, LIST,
//! EXAMINE, FETCH (headers, then `BODY.PEEK[]`), LOGOUT. No new
//! IMAP crate: the protocol slice is small, and writing it here
//! keeps the two hard rules in one place.
//!
//! Rule one, SSRF: the host is user-supplied, so the server must
//! never be tricked into connecting to itself or the LAN. The host
//! is resolved first, every resolved address must be a public
//! unicast address, and the TCP connection goes to a validated
//! address directly. DNS is never consulted twice, so a rebinding
//! answer cannot swap a public address for a private one between
//! check and connect. TLS still verifies against the original host
//! name (SNI and certificate), so pinning the address does not
//! weaken authentication of the server. Only ports 993 (implicit
//! TLS) and 143 (STARTTLS) are allowed, and LOGIN only ever runs
//! inside TLS: there is no plaintext mode to fall back to.
//!
//! Rule two, the password: it is used for LOGIN and nothing else.
//! It is never logged, never put in an error, and server response
//! text is never copied into errors either (a server can echo the
//! username, and error text ends up in job rows and logs).
//!
//! EXAMINE plus `BODY.PEEK[]` means import never changes flags on
//! the source mailbox: nothing gets marked read by being copied.

use iris_config::limits::{
    IMPORT_CONNECT_TIMEOUT_SECS, IMPORT_READ_TIMEOUT_SECS, MAX_IMPORT_FOLDER_EXISTS,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Longest single response line accepted. FETCH literals are read
/// separately with their own cap; a line longer than this is a
/// broken or hostile server, not mail.
const MAX_LINE_BYTES: usize = 64 * 1024;
/// Slack over the literal cap for the rest of a FETCH response
/// (tags, flags, dates) when bounding a whole response in memory.
const RESPONSE_OVERHEAD_BYTES: usize = 1024 * 1024;
/// Most addresses one host may resolve to before the answer is
/// treated as hostile. Real IMAP hosts return a handful.
const MAX_RESOLVED_ADDRS: usize = 64;
/// Most lines one command response may contain. The byte cap on
/// the whole response already bounds this; the line cap bounds
/// the loop itself if a future caller raises the byte cap, and
/// stops a server dripping tiny untagged lines forever. A header
/// batch is 100 messages and a folder list is thousands of lines
/// at most, so this is far above any real response.
const MAX_RESPONSE_LINES: usize = 100_000;
/// Most FETCH entries one response may parse into, most items
/// one entry may carry, most flags one list may carry, and most
/// folders one LIST may return. Real values are 100, about 5,
/// about 5 and thousands; the caps turn a hostile response into
/// a clean protocol error instead of unbounded allocation in a
/// synchronous parser the job cannot cancel.
const MAX_FETCH_ENTRIES: usize = 10_000;
const MAX_FETCH_ITEMS_PER_ENTRY: usize = 64;
const MAX_FLAGS_PER_LIST: usize = 64;
const MAX_LIST_FOLDERS: usize = 10_000;
/// Wall-clock budget for one synchronous parse. Parsing a capped
/// response takes milliseconds; past this the response is
/// hostile or the parser is stuck, and either way the job must
/// get its thread back.
const PARSE_DEADLINE: Duration = Duration::from_secs(5);
/// Literal reads are chunked so cancel and the download cap are
/// re-checked while a large body is still arriving, not only
/// after it has fully landed in memory.
const READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum ImapError {
    /// Refused before connecting: bad host, bad port/TLS pairing,
    /// or a resolved address that is not public. This is the SSRF
    /// guard firing; the message names the rule, never the address
    /// list, so it cannot be used to probe internal DNS answers.
    #[error("import host refused: {0}")]
    Blocked(&'static str),
    /// The server refused LOGIN. Wrong username or app password,
    /// or the account needs OAuth instead of an app password.
    #[error("import sign-in refused")]
    Auth,
    /// No usable connection: DNS failure, connect or TLS failure,
    /// timeout, or the server dropped mid-command. Partial import
    /// progress is kept by the caller; a rerun resumes by dedupe.
    #[error("import server unreachable: {0}")]
    Unavailable(&'static str),
    /// The server answered something this client cannot parse, or
    /// refused a command it should accept. The connection is
    /// unusable after this; callers must not reuse the client.
    #[error("import protocol error: {0}")]
    Protocol(&'static str),
    /// One message is over the caller's size cap. The literal was
    /// not read, so the connection is desynced and unusable.
    #[error("import message too large")]
    TooLarge,
    /// The job's total download cap is spent: every byte read
    /// from the socket counts, not only bytes that landed in the
    /// mailbox. The connection may be desynced (a literal was
    /// refused unread), so callers must not reuse the client.
    #[error("import download limit reached")]
    DownloadLimit,
    /// The user cancelled the job. Raised at the next line or
    /// literal chunk boundary, so a hostile or slow server
    /// cannot hold the job slot past a cancel.
    #[error("import cancelled")]
    Cancelled,
}

/// How TLS starts. There is deliberately no plaintext variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// TLS from the first byte (port 993).
    Implicit,
    /// Plain greeting, STARTTLS upgrade, then LOGIN (port 143).
    StartTls,
}

impl TlsMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TlsMode::Implicit => "implicit",
            TlsMode::StartTls => "starttls",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "implicit" => Some(TlsMode::Implicit),
            "starttls" => Some(TlsMode::StartTls),
            _ => None,
        }
    }
}

/// One folder from LIST. `raw_name` is the exact name the server
/// sent (modified UTF-7 on the wire) and is what EXAMINE must
/// send back; `name` is decoded for display and mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFolder {
    pub raw_name: String,
    pub name: String,
    pub delimiter: Option<String>,
    pub flags: Vec<String>,
}

impl RemoteFolder {
    fn has_flag(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
    }
}

/// Where a source folder lands in IRIS: a standard role, or a
/// custom folder by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderTarget {
    Role(&'static str),
    Custom(String),
}

impl FolderTarget {
    /// Display name stored on the job's folder progress row.
    pub fn display_name(&self) -> String {
        match self {
            FolderTarget::Role(role) => match *role {
                "inbox" => "Inbox".to_string(),
                "sent" => "Sent".to_string(),
                "drafts" => "Drafts".to_string(),
                "archive" => "Archive".to_string(),
                "trash" => "Trash".to_string(),
                other => other.to_string(),
            },
            FolderTarget::Custom(name) => name.clone(),
        }
    }

    /// Walk order: canonical folders first, so a message that sits
    /// in several source folders (Gmail labels) lands in its
    /// canonical IRIS folder and dedupe skips the later copies.
    pub fn walk_order(&self) -> u8 {
        match self {
            FolderTarget::Role("inbox") => 0,
            FolderTarget::Role("sent") => 1,
            FolderTarget::Role("drafts") => 2,
            FolderTarget::Role("archive") => 3,
            FolderTarget::Role("trash") => 4,
            FolderTarget::Custom(name) if name == "Spam" => 6,
            _ => 5,
        }
    }
}

/// Map one source folder to its IRIS target, or `None` to skip it.
///
/// Skipped: `\Noselect` containers, and the duplicate-everything
/// views (`\All`, `\Flagged`, Gmail's All Mail and Starred). Their
/// messages also live in real folders; importing the view too
/// would only fight dedupe for placement. Special-use flags
/// (RFC 6154) win over names, because Gmail's `[Gmail]/Sent Mail`
/// and a Dovecot `Sent` are the same folder with different names.
/// Junk maps to a custom Spam folder, not Trash: spam is not mail
/// the user deleted, and Trash semantics (auto-purge on some
/// servers) must not apply to it.
pub fn map_folder(folder: &RemoteFolder) -> Option<FolderTarget> {
    if folder.has_flag("\\Noselect") || folder.has_flag("\\All") || folder.has_flag("\\Flagged") {
        return None;
    }
    let leaf = folder
        .name
        .rsplit(folder.delimiter.as_deref().unwrap_or("/"))
        .next()
        .unwrap_or(&folder.name)
        .trim()
        .to_string();
    let leaf_lower = leaf.to_lowercase();
    if folder.name.eq_ignore_ascii_case("[Gmail]/All Mail")
        || folder.name.eq_ignore_ascii_case("[Gmail]/Starred")
    {
        return None;
    }
    if folder.name.eq_ignore_ascii_case("INBOX") {
        return Some(FolderTarget::Role("inbox"));
    }
    if folder.has_flag("\\Sent")
        || matches!(
            leaf_lower.as_str(),
            "sent" | "sent mail" | "sent items" | "sent messages"
        )
    {
        return Some(FolderTarget::Role("sent"));
    }
    if folder.has_flag("\\Drafts") || matches!(leaf_lower.as_str(), "drafts" | "draft") {
        return Some(FolderTarget::Role("drafts"));
    }
    if folder.has_flag("\\Trash")
        || matches!(
            leaf_lower.as_str(),
            "trash" | "deleted items" | "deleted messages" | "bin"
        )
    {
        return Some(FolderTarget::Role("trash"));
    }
    if folder.has_flag("\\Archive") || matches!(leaf_lower.as_str(), "archive" | "archives") {
        return Some(FolderTarget::Role("archive"));
    }
    if folder.has_flag("\\Junk") || matches!(leaf_lower.as_str(), "junk" | "spam" | "junk e-mail") {
        return Some(FolderTarget::Custom("Spam".to_string()));
    }
    Some(FolderTarget::Custom(custom_folder_name(folder)))
}

/// Flatten a source folder path into one custom folder name:
/// `Work/Projects` becomes `Work - Projects`, `[Gmail]/Important`
/// becomes `Important`. Control characters are dropped and the
/// name is capped, because it becomes a JMAP mailbox name.
fn custom_folder_name(folder: &RemoteFolder) -> String {
    let delim = folder.delimiter.as_deref().unwrap_or("/");
    let stripped = folder
        .name
        .strip_prefix("[Gmail]")
        .map(|rest| rest.trim_start_matches(delim))
        .unwrap_or(&folder.name);
    let flattened = stripped
        .split(delim)
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" - ");
    let cleaned: String = flattened
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        "Imported".to_string()
    } else {
        cleaned
    }
}

/// Validate the host string before any DNS lookup. This is shape
/// only; the address check after resolution is the real guard.
/// Names that can only mean "this machine or this LAN" are refused
/// here too, so they fail fast with a clear rule instead of a DNS
/// answer the user cannot see.
pub fn validate_host(host: &str) -> Result<(), ImapError> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(ImapError::Blocked("host is not a valid name"));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let lower = host.to_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
    {
        return Err(ImapError::Blocked("host is a local name"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(ImapError::Blocked("host must be a full domain name"));
    }
    // An all-numeric last label is an inet_aton address form
    // (2130706433, 0177.0.0.1) or a bare number, never a public
    // IMAP host name. The post-resolution address check would
    // catch the private ones; refusing the shape closes the rest.
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ImapError::Blocked("host is not a valid name"));
    }
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if !labels.iter().all(|label| valid_label(label)) {
        return Err(ImapError::Blocked("host is not a valid name"));
    }
    Ok(())
}

/// Only the two standard IMAP ports, each with its TLS mode.
/// Anything else is refused before connecting, so import cannot be
/// aimed at another service on a public host either.
pub fn validate_port_tls(port: u16, tls: TlsMode) -> Result<(), ImapError> {
    match (port, tls) {
        (993, TlsMode::Implicit) | (143, TlsMode::StartTls) => Ok(()),
        _ => Err(ImapError::Blocked(
            "port must be 993 with SSL/TLS or 143 with STARTTLS",
        )),
    }
}

/// True only for a public unicast address. Private, loopback,
/// link-local, CGNAT, documentation, benchmarking, reserved,
/// multicast and unspecified ranges are all refused, for IPv4 and
/// IPv6, including IPv4-mapped and 6to4 forms that embed a
/// private IPv4 address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || a == 0                       // 0.0.0.0/8 "this host"
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || (a == 192 && b == 0 && c == 0)        // 192.0.0.0/24 IETF special
        || (a == 198 && (b == 18 || b == 19))    // 198.18.0.0/15 benchmarking
        || a >= 240) // 240.0.0.0/4 reserved (incl. broadcast)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let seg = ip.segments();
    // Only global unicast 2000::/3 can be public. That already
    // excludes loopback, unspecified, unique-local fc00::/7,
    // link-local fe80::/10, site-local fec0::/10, multicast
    // ff00::/8 and NAT64 64:ff9b::/96.
    if seg[0] & 0xe000 != 0x2000 {
        return false;
    }
    // Special ranges inside 2000::/3.
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false; // documentation 2001:db8::/32
    }
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return false; // Teredo 2001::/32 embeds an IPv4 address
    }
    if seg[0] == 0x2001 && seg[1] == 0x0002 {
        return false; // benchmarking 2001:2::/48
    }
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010 {
        return false; // ORCHID 2001:10::/28 (deprecated)
    }
    if seg[0] == 0x2002 {
        // 6to4 2002::/16 embeds the IPv4 address in bits 16..48.
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    true
}

/// Validate a resolved address list: non-empty, bounded, and
/// every address public. One private address in the answer
/// refuses the whole host, because the connect step picks from
/// this list and a mixed answer is exactly a rebinding attempt.
pub fn validate_resolved(addrs: &[SocketAddr]) -> Result<(), ImapError> {
    if addrs.is_empty() {
        return Err(ImapError::Unavailable("host did not resolve"));
    }
    if addrs.len() > MAX_RESOLVED_ADDRS {
        return Err(ImapError::Blocked("host resolved to too many addresses"));
    }
    if addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
        return Err(ImapError::Blocked("host resolves to a non-public address"));
    }
    Ok(())
}

/// Resolve a host once and validate every address. The returned
/// addresses are what `connect` dials; nothing resolves again.
pub async fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, ImapError> {
    validate_host(host)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addrs = vec![SocketAddr::new(ip, port)];
        validate_resolved(&addrs)?;
        return Ok(addrs);
    }
    let lookup = timeout(
        Duration::from_secs(IMPORT_CONNECT_TIMEOUT_SECS),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| ImapError::Unavailable("host lookup timed out"))?
    .map_err(|_| ImapError::Unavailable("host did not resolve"))?;
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for addr in lookup {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    validate_resolved(&addrs)?;
    Ok(addrs)
}

// The ring provider is the one reqwest already builds in this
// workspace; the aws-lc-rs provider would add a new crypto
// crate and a C build to the tree for one IMAP connection.
// ring has no post-quantum key exchange, which rustls marks
// deprecated; TLS 1.3 with X25519 is the same posture as the
// existing JMAP HTTPS client.
#[allow(deprecated)]
fn tls_connector() -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring provider protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// Connect, upgrade TLS as configured, and LOGIN. The password is
/// used here and dropped by the caller after the job; it is never
/// stored or logged. The returned client is ready for LIST.
pub async fn connect(
    host: &str,
    port: u16,
    tls: TlsMode,
    username: &str,
    password: &str,
) -> Result<ImapClient<tokio_rustls::client::TlsStream<TcpStream>>, ImapError> {
    validate_port_tls(port, tls)?;
    let addrs = resolve_public(host, port).await?;
    let mut last_err = ImapError::Unavailable("could not connect");
    for addr in addrs {
        match connect_one(host, addr, tls, username, password).await {
            Ok(client) => return Ok(client),
            // A refused LOGIN or a protocol failure will not heal
            // on the next address; only transport failures retry.
            Err(
                err @ (ImapError::Auth
                | ImapError::Protocol(_)
                | ImapError::Blocked(_)
                | ImapError::DownloadLimit
                | ImapError::Cancelled),
            ) => return Err(err),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn connect_one(
    host: &str,
    addr: SocketAddr,
    tls: TlsMode,
    username: &str,
    password: &str,
) -> Result<ImapClient<tokio_rustls::client::TlsStream<TcpStream>>, ImapError> {
    let tcp = timeout(
        Duration::from_secs(IMPORT_CONNECT_TIMEOUT_SECS),
        TcpStream::connect(addr),
    )
    .await
    .map_err(|_| ImapError::Unavailable("connect timed out"))?
    .map_err(|_| ImapError::Unavailable("could not connect"))?;
    let server_name = match host.parse::<IpAddr>() {
        Ok(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
        Err(_) => rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| ImapError::Blocked("host is not a valid name"))?,
    };
    let connector = tls_connector();
    let upgrade = |stream: TcpStream| {
        let connector = connector.clone();
        let server_name = server_name.clone();
        async move {
            timeout(
                Duration::from_secs(IMPORT_CONNECT_TIMEOUT_SECS),
                connector.connect(server_name, stream),
            )
            .await
            .map_err(|_| ImapError::Unavailable("TLS handshake timed out"))?
            .map_err(|_| ImapError::Unavailable("TLS handshake failed"))
        }
    };
    match tls {
        TlsMode::Implicit => {
            let stream = upgrade(tcp).await?;
            let mut client = ImapClient::new(stream);
            let preauth = client.read_greeting().await?;
            if !preauth {
                client.login(username, password).await?;
            }
            Ok(client)
        }
        TlsMode::StartTls => {
            let mut plain = ImapClient::new(tcp);
            let preauth = plain.read_greeting().await?;
            // The plaintext greeting and STARTTLS answer are
            // downloaded bytes too; carry the count into the
            // TLS client so the job cap charges for them.
            let pre_tls_bytes = plain.bytes_read();
            let tcp = plain.starttls().await?;
            let stream = upgrade(tcp).await?;
            let mut client = ImapClient::new(stream);
            client.bytes_read = pre_tls_bytes;
            if !preauth {
                client.login(username, password).await?;
            }
            Ok(client)
        }
    }
}

/// What EXAMINE reported for one folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExamineInfo {
    pub exists: u32,
    pub uid_validity: Option<u64>,
}

/// One message's header facts, fetched in batches so dedupe and
/// size checks happen before any body is downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageMeta {
    pub seq: u32,
    pub uid: Option<u64>,
    pub size: u64,
    pub flags: Vec<String>,
    /// INTERNALDATE as RFC3339 UTC, when the server sent a
    /// parseable one. Becomes the imported `receivedAt`.
    pub internal_date: Option<String>,
    pub message_id: Option<String>,
}

enum TaggedStatus {
    Ok,
    No,
    Bad,
}

/// Job cancel signal shared between the worker (which polls the
/// database) and the client (which checks it at line and chunk
/// boundaries and wakes a blocked read the moment it fires, so
/// a silent or slow-dripping server cannot hold the job slot
/// until the read timeout).
pub struct CancelSignal {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancelSignal {
    pub fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

impl Default for CancelSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// A connected IMAP session over any stream. Production uses a
/// TLS stream from `connect`; tests drive it over an in-memory
/// pipe with a fake server, so no test touches the network.
pub struct ImapClient<S> {
    stream: BufReader<S>,
    tag: u32,
    read_timeout: Duration,
    /// Every byte consumed from the socket since connect,
    /// greeting included. This is the number the job's total
    /// cap is charged against, so header batches, duplicates
    /// and refused messages all cost the same as imported mail.
    bytes_read: u64,
    /// Total download cap for the job, set by the caller after
    /// connect. Bytes read before it was set (greeting, LOGIN)
    /// still count toward it.
    download_limit: Option<u64>,
    /// Set by the caller when the user cancels the job. Checked
    /// at every line and literal-chunk boundary, and wakes a
    /// blocked read.
    cancel_signal: Option<Arc<CancelSignal>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ImapClient<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream: BufReader::new(stream),
            tag: 0,
            read_timeout: Duration::from_secs(IMPORT_READ_TIMEOUT_SECS),
            bytes_read: 0,
            download_limit: None,
            cancel_signal: None,
        }
    }

    /// Cap total bytes downloaded over this connection. Reading
    /// past the cap fails with `DownloadLimit`; a literal that
    /// would cross it is refused before it is read.
    pub fn set_download_limit(&mut self, limit: u64) {
        self.download_limit = Some(limit);
    }

    /// Hand the client the job's cancel signal. Once it fires,
    /// a blocked read wakes and the next line or literal chunk
    /// boundary fails with `Cancelled`.
    pub fn set_cancel_signal(&mut self, signal: Arc<CancelSignal>) {
        self.cancel_signal = Some(signal);
    }

    /// Bytes consumed from the socket so far.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    fn check_cancel(&self) -> Result<(), ImapError> {
        if self
            .cancel_signal
            .as_ref()
            .is_some_and(|signal| signal.is_cancelled())
        {
            Err(ImapError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Charge `n` freshly read bytes against the download cap.
    fn account_bytes(&mut self, n: u64) -> Result<(), ImapError> {
        self.bytes_read = self.bytes_read.saturating_add(n);
        if self
            .download_limit
            .is_some_and(|limit| self.bytes_read > limit)
        {
            Err(ImapError::DownloadLimit)
        } else {
            Ok(())
        }
    }

    /// Refuse work that would cross the download cap before it
    /// is read, so an over-cap literal is never downloaded.
    fn check_download_budget(&self, extra: u64) -> Result<(), ImapError> {
        if self
            .download_limit
            .is_some_and(|limit| self.bytes_read.saturating_add(extra) > limit)
        {
            Err(ImapError::DownloadLimit)
        } else {
            Ok(())
        }
    }

    /// Read one line, bounded. Returns the line without its CRLF.
    async fn read_line(&mut self) -> Result<Vec<u8>, ImapError> {
        let mut line = Vec::new();
        loop {
            self.check_cancel()?;
            // Race the read against cancel so a silent server
            // cannot hold the job until the read timeout. The
            // read future is only dropped when cancelling, when
            // the connection is being abandoned anyway.
            let signal = self.cancel_signal.clone();
            let buf = match &signal {
                Some(signal) => {
                    let notified = signal.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    self.check_cancel()?;
                    tokio::select! {
                        biased;
                        _ = &mut notified => return Err(ImapError::Cancelled),
                        buf = self.stream.fill_buf() => buf
                            .map_err(|_| ImapError::Unavailable("connection lost"))?,
                    }
                }
                None => self
                    .stream
                    .fill_buf()
                    .await
                    .map_err(|_| ImapError::Unavailable("connection lost"))?,
            };
            if buf.is_empty() {
                return Err(ImapError::Unavailable("connection closed"));
            }
            match buf.iter().position(|b| *b == b'\n') {
                Some(pos) => {
                    if line.len() + pos > MAX_LINE_BYTES {
                        return Err(ImapError::Protocol("response line too long"));
                    }
                    line.extend_from_slice(&buf[..pos]);
                    self.stream.consume(pos + 1);
                    self.account_bytes(pos as u64 + 1)?;
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(line);
                }
                None => {
                    if line.len() + buf.len() > MAX_LINE_BYTES {
                        return Err(ImapError::Protocol("response line too long"));
                    }
                    let len = buf.len();
                    line.extend_from_slice(buf);
                    self.stream.consume(len);
                    self.account_bytes(len as u64)?;
                }
            }
        }
    }

    /// Read exactly `n` literal bytes, in chunks so cancel and
    /// the download cap are re-checked while it arrives. A
    /// literal that would cross the cap is refused unread.
    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, ImapError> {
        self.check_download_budget(n as u64)?;
        let mut buf = vec![0u8; n];
        let mut filled = 0;
        while filled < n {
            self.check_cancel()?;
            let end = (filled + READ_CHUNK_BYTES).min(n);
            let signal = self.cancel_signal.clone();
            match &signal {
                Some(signal) => {
                    let notified = signal.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    self.check_cancel()?;
                    tokio::select! {
                        biased;
                        _ = &mut notified => return Err(ImapError::Cancelled),
                        read = self.stream.read_exact(&mut buf[filled..end]) => read
                            .map_err(|_| ImapError::Unavailable("connection lost"))?,
                    };
                }
                None => {
                    self.stream
                        .read_exact(&mut buf[filled..end])
                        .await
                        .map_err(|_| ImapError::Unavailable("connection lost"))?;
                }
            }
            self.account_bytes((end - filled) as u64)?;
            filled = end;
        }
        Ok(buf)
    }

    /// Read a whole command response: untagged lines with their
    /// literals inlined, up to and including the tagged completion
    /// line. `max_literal` bounds any one literal and, with
    /// overhead, the whole response held in memory.
    async fn read_response(
        &mut self,
        tag: &str,
        max_literal: usize,
        max_total: usize,
    ) -> Result<(TaggedStatus, Vec<u8>), ImapError> {
        let cap = max_total;
        let mut out = Vec::new();
        let mut lines = 0usize;
        loop {
            lines += 1;
            if lines > MAX_RESPONSE_LINES {
                return Err(ImapError::Protocol("response has too many lines"));
            }
            let line = self.read_line().await?;
            if line.starts_with(b"* BYE") {
                return Err(ImapError::Unavailable("server closed the session"));
            }
            if line.starts_with(b"+ ") || line == b"+" {
                return Err(ImapError::Protocol("unexpected continuation"));
            }
            let tagged = line
                .strip_prefix(tag.as_bytes())
                .and_then(|rest| rest.strip_prefix(b" "));
            out.extend_from_slice(&line);
            out.push(b'\n');
            if out.len() > cap {
                return Err(ImapError::Protocol("response too large"));
            }
            if let Some(rest) = tagged {
                let status = if rest.starts_with(b"OK") {
                    TaggedStatus::Ok
                } else if rest.starts_with(b"NO") {
                    TaggedStatus::No
                } else {
                    TaggedStatus::Bad
                };
                return Ok((status, out));
            }
            if let Some(n) = literal_len(&line) {
                if n > max_literal {
                    return Err(ImapError::TooLarge);
                }
                let literal = self.read_exact(n).await?;
                out.extend_from_slice(&literal);
                out.push(b'\n');
                if out.len() > cap {
                    return Err(ImapError::Protocol("response too large"));
                }
            }
        }
    }

    /// Send one command and read its response. The command text
    /// is never copied into an error: LOGIN carries the password.
    async fn command(
        &mut self,
        command: &str,
        max_literal: usize,
    ) -> Result<(TaggedStatus, Vec<u8>), ImapError> {
        self.command_capped(
            command,
            max_literal,
            max_literal.saturating_add(RESPONSE_OVERHEAD_BYTES),
        )
        .await
    }

    async fn command_capped(
        &mut self,
        command: &str,
        max_literal: usize,
        max_total: usize,
    ) -> Result<(TaggedStatus, Vec<u8>), ImapError> {
        self.check_cancel()?;
        self.tag += 1;
        let tag = format!("a{:03}", self.tag);
        let line = format!("{tag} {command}\r\n");
        let write = async {
            self.stream
                .get_mut()
                .write_all(line.as_bytes())
                .await
                .map_err(|_| ImapError::Unavailable("connection lost"))?;
            self.stream
                .get_mut()
                .flush()
                .await
                .map_err(|_| ImapError::Unavailable("connection lost"))
        };
        timeout(self.read_timeout, write)
            .await
            .map_err(|_| ImapError::Unavailable("command timed out"))??;
        timeout(
            self.read_timeout,
            self.read_response(&tag, max_literal, max_total),
        )
        .await
        .map_err(|_| ImapError::Unavailable("command timed out"))?
    }

    /// Read the server greeting. Returns true on PREAUTH (already
    /// authenticated; LOGIN is skipped by the caller).
    pub async fn read_greeting(&mut self) -> Result<bool, ImapError> {
        let line = timeout(self.read_timeout, self.read_line())
            .await
            .map_err(|_| ImapError::Unavailable("greeting timed out"))??;
        if line.starts_with(b"* OK") {
            Ok(false)
        } else if line.starts_with(b"* PREAUTH") {
            Ok(true)
        } else if line.starts_with(b"* BYE") {
            Err(ImapError::Unavailable("server refused the session"))
        } else {
            Err(ImapError::Protocol("bad greeting"))
        }
    }

    /// LOGIN with quoted credentials. CR, LF and control
    /// characters in either value are refused before sending, so
    /// a credential can never inject a second command.
    pub async fn login(&mut self, username: &str, password: &str) -> Result<(), ImapError> {
        for value in [username, password] {
            if value.is_empty() || value.chars().any(|c| c.is_control()) {
                return Err(ImapError::Blocked("username or password is not valid"));
            }
        }
        let command = format!("LOGIN {} {}", quote(username), quote(password));
        let (status, _) = self.command(&command, 0).await?;
        match status {
            TaggedStatus::Ok => Ok(()),
            TaggedStatus::No => Err(ImapError::Auth),
            TaggedStatus::Bad => Err(ImapError::Protocol("login refused")),
        }
    }

    /// STARTTLS upgrade point: send STARTTLS, require OK, and hand
    /// back the raw stream for the TLS wrap. Any plaintext bytes
    /// already buffered past the OK are a protocol violation (the
    /// server must not speak again until TLS starts), so they
    /// refuse the upgrade instead of being silently dropped.
    pub async fn starttls(mut self) -> Result<S, ImapError> {
        let (status, _) = self.command("STARTTLS", 0).await?;
        match status {
            TaggedStatus::Ok => {}
            _ => return Err(ImapError::Protocol("STARTTLS refused")),
        }
        if !self.stream.buffer().is_empty() {
            return Err(ImapError::Protocol("data before TLS upgrade"));
        }
        Ok(self.stream.into_inner())
    }

    /// LIST all folders.
    pub async fn list_folders(&mut self) -> Result<Vec<RemoteFolder>, ImapError> {
        let (status, response) = self.command("LIST \"\" \"*\"", MAX_LINE_BYTES).await?;
        match status {
            TaggedStatus::Ok => parse_list(&response, self.cancel_signal.clone()),
            _ => Err(ImapError::Protocol("folder list refused")),
        }
    }

    /// EXAMINE one folder read-only: message count and
    /// UIDVALIDITY (part of the dedupe key for messages with no
    /// Message-ID).
    pub async fn examine(&mut self, raw_name: &str) -> Result<ExamineInfo, ImapError> {
        if raw_name.chars().any(|c| c.is_control()) {
            return Err(ImapError::Protocol("bad folder name"));
        }
        let command = format!("EXAMINE {}", quote(raw_name));
        let (status, response) = self.command(&command, 0).await?;
        match status {
            TaggedStatus::Ok => parse_examine(&response),
            TaggedStatus::No => Err(ImapError::Protocol("folder cannot be opened")),
            TaggedStatus::Bad => Err(ImapError::Protocol("examine refused")),
        }
    }

    /// Header facts for a sequence range, one batch. Bodies are
    /// not downloaded here; the caller dedupes and size-checks
    /// first, then fetches only what it will import.
    pub async fn fetch_headers(
        &mut self,
        start_seq: u32,
        end_seq: u32,
    ) -> Result<Vec<MessageMeta>, ImapError> {
        let command = format!(
            "FETCH {start_seq}:{end_seq} \
             (UID RFC822.SIZE FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])"
        );
        // One small header literal per message in the batch.
        let batch = (end_seq.saturating_sub(start_seq) as usize).saturating_add(1);
        let (status, response) = self
            .command_capped(
                &command,
                MAX_LINE_BYTES,
                MAX_LINE_BYTES
                    .saturating_mul(batch.max(1))
                    .saturating_add(RESPONSE_OVERHEAD_BYTES),
            )
            .await?;
        match status {
            TaggedStatus::Ok => {
                let metas = parse_fetch_headers(&response, self.cancel_signal.clone())?;
                // More entries than asked for, or entries outside
                // the asked range, is a hostile server inflating
                // the batch the caller bounded.
                if metas.len() > batch
                    || metas
                        .iter()
                        .any(|meta| meta.seq < start_seq || meta.seq > end_seq)
                {
                    return Err(ImapError::Protocol("header fetch out of range"));
                }
                Ok(metas)
            }
            _ => Err(ImapError::Protocol("header fetch refused")),
        }
    }

    /// Download one message raw, peeked so its flags do not
    /// change. Over `max_bytes` is `TooLarge` and leaves the
    /// connection unusable; the caller checks RFC822.SIZE first,
    /// so this only fires when a server understates its sizes.
    pub async fn fetch_message(
        &mut self,
        seq: u32,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ImapError> {
        let command = format!("FETCH {seq} (BODY.PEEK[])");
        let (status, response) = self.command(&command, max_bytes).await?;
        match status {
            TaggedStatus::Ok => parse_fetch_body(&response, self.cancel_signal.clone()),
            _ => Err(ImapError::Protocol("message fetch refused")),
        }
    }

    /// Best-effort LOGOUT. Failure here changes nothing: the mail
    /// is already copied or the job already failed.
    pub async fn logout(&mut self) {
        // After cancel or the download cap the connection may be
        // desynced and the server may never answer; dropping it
        // is the clean end, waiting out the read timeout is not.
        if self.check_cancel().is_err() || self.check_download_budget(1).is_err() {
            return;
        }
        let _ = self.command("LOGOUT", 0).await;
    }
}

/// IMAP quoted string with `\` and `"` escaped.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Literal length at the end of a response line: `{123}` or
/// `{123+}` (literal-plus). Anything else is not a literal.
fn literal_len(line: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(line).ok()?;
    let open = text.rfind('{')?;
    let inner = text[open + 1..].strip_suffix('}')?;
    let digits = inner.strip_suffix('+').unwrap_or(inner);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Iteration, deadline and cancel budget for one synchronous
/// parse. The parsers below run on the job's thread with no
/// await point, so a hostile response that makes a loop spin
/// without consuming input would otherwise hold a worker thread
/// and grow memory until the process dies, and the job's cancel
/// would never be read. Every loop ticks this budget and checks
/// that it actually consumed input; either failure is a clean
/// protocol error (or `Cancelled`), never a spin.
struct ParseBudget {
    deadline: Instant,
    iterations: u64,
    cancel_signal: Option<Arc<CancelSignal>>,
}

impl ParseBudget {
    fn new(cancel_signal: Option<Arc<CancelSignal>>) -> Self {
        Self {
            deadline: Instant::now() + PARSE_DEADLINE,
            iterations: 0,
            cancel_signal,
        }
    }

    fn tick(&mut self) -> Result<(), ImapError> {
        self.iterations += 1;
        // Clock and flag reads every iteration would cost more
        // than the parse; every 1024 ticks is still sub-ms.
        if self.iterations.is_multiple_of(1024) {
            if self
                .cancel_signal
                .as_ref()
                .is_some_and(|signal| signal.is_cancelled())
            {
                return Err(ImapError::Cancelled);
            }
            if Instant::now() > self.deadline {
                return Err(ImapError::Protocol("response parse timed out"));
            }
        }
        Ok(())
    }
}

/// Cursor over a response for the small parsers below. Responses
/// have literals inlined after their `{n}` line, separated by the
/// newline `read_response` inserted; the cursor knows how to read
/// a literal by its declared length, so literal content is never
/// mistaken for protocol.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_spaces(&mut self) {
        while matches!(self.peek(), Some(b' ')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), ImapError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(ImapError::Protocol("bad response shape"))
        }
    }

    /// Read an atom: up to the next space, `)` or newline. A
    /// `BODY[...]` key keeps its inner spaces and parentheses.
    fn atom(&mut self) -> String {
        let start = self.pos;
        if self.bytes[self.pos..].starts_with(b"BODY[") {
            let mut depth = 0i32;
            while let Some(b) = self.peek() {
                self.pos += 1;
                match b {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        } else {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b')' | b'\n' | b'\r') {
                    break;
                }
                self.pos += 1;
            }
        }
        String::from_utf8_lossy(&self.bytes[start..self.pos]).to_string()
    }

    /// Read a quoted string, unescaping `\"` and `\\`.
    fn quoted(&mut self) -> Result<String, ImapError> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(b'\n') => return Err(ImapError::Protocol("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(String::from_utf8_lossy(&out).to_string());
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b) => {
                            out.push(b);
                            self.pos += 1;
                        }
                        None => return Err(ImapError::Protocol("unterminated string")),
                    }
                }
                Some(b) => {
                    out.push(b);
                    self.pos += 1;
                }
            }
        }
    }

    /// Read a `{n}` literal marker, its newline, then n bytes.
    fn literal(&mut self) -> Result<Vec<u8>, ImapError> {
        self.expect(b'{')?;
        let start = self.pos;
        while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
            self.pos += 1;
        }
        let digits = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| ImapError::Protocol("bad literal"))?;
        let n: usize = digits
            .parse()
            .map_err(|_| ImapError::Protocol("bad literal"))?;
        if self.peek() == Some(b'+') {
            self.pos += 1;
        }
        self.expect(b'}')?;
        // read_response joins the marker line and the literal with
        // one newline, and the literal and the rest with another.
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        }
        if self.pos + n > self.bytes.len() {
            return Err(ImapError::Protocol("short literal"));
        }
        let out = self.bytes[self.pos..self.pos + n].to_vec();
        self.pos += n;
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        }
        Ok(out)
    }

    /// Read a parenthesized flag list: `(\Seen \Flagged)`.
    fn flag_list(&mut self, budget: &mut ParseBudget) -> Result<Vec<String>, ImapError> {
        self.expect(b'(')?;
        let mut flags = Vec::new();
        loop {
            budget.tick()?;
            self.skip_spaces();
            match self.peek() {
                Some(b')') => {
                    self.pos += 1;
                    return Ok(flags);
                }
                None | Some(b'\n') => return Err(ImapError::Protocol("unterminated flags")),
                _ => {
                    let before = self.pos;
                    let flag = self.atom();
                    // atom() stops at \r without consuming it; a
                    // flag list containing one must error, not
                    // push empty flags forever.
                    if self.pos == before || flag.is_empty() {
                        return Err(ImapError::Protocol("bad flag list"));
                    }
                    flags.push(flag);
                    if flags.len() > MAX_FLAGS_PER_LIST {
                        return Err(ImapError::Protocol("too many flags"));
                    }
                }
            }
        }
    }

    /// Skip to the next line start.
    fn next_line(&mut self) {
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'\n' {
                break;
            }
        }
    }
}

fn parse_list(
    response: &[u8],
    cancel_signal: Option<Arc<CancelSignal>>,
) -> Result<Vec<RemoteFolder>, ImapError> {
    let mut budget = ParseBudget::new(cancel_signal);
    let mut folders = Vec::new();
    let mut cursor = Cursor::new(response);
    while cursor.peek().is_some() {
        budget.tick()?;
        let line_start = cursor.pos;
        if !response[line_start..].starts_with(b"* LIST ") {
            cursor.next_line();
            if cursor.pos == line_start {
                return Err(ImapError::Protocol("bad folder list"));
            }
            continue;
        }
        cursor.pos += b"* LIST ".len();
        let flags = cursor.flag_list(&mut budget)?;
        cursor.skip_spaces();
        let delimiter = if response[cursor.pos..].starts_with(b"NIL") {
            cursor.pos += 3;
            None
        } else {
            Some(cursor.quoted()?)
        };
        cursor.skip_spaces();
        let raw_name = if cursor.peek() == Some(b'{') {
            String::from_utf8_lossy(&cursor.literal()?).to_string()
        } else if cursor.peek() == Some(b'"') {
            cursor.quoted()?
        } else {
            cursor.atom()
        };
        cursor.next_line();
        if raw_name.is_empty() {
            continue;
        }
        if folders.len() >= MAX_LIST_FOLDERS {
            return Err(ImapError::Protocol("too many folders"));
        }
        folders.push(RemoteFolder {
            name: decode_modified_utf7(&raw_name),
            raw_name,
            delimiter,
            flags,
        });
    }
    Ok(folders)
}

fn parse_examine(response: &[u8]) -> Result<ExamineInfo, ImapError> {
    let text = String::from_utf8_lossy(response);
    let mut exists = None;
    let mut uid_validity = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("* ") {
            if let Some((count, _)) = rest.split_once(" EXISTS") {
                exists = count.trim().parse().ok();
            }
        }
        if let Some(at) = line.find("[UIDVALIDITY ") {
            let rest = &line[at + "[UIDVALIDITY ".len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            uid_validity = digits.parse().ok();
        }
    }
    let exists = exists.ok_or(ImapError::Protocol("examine gave no count"))?;
    // A count no import job could ever walk is a broken or
    // hostile server. Refusing it here keeps the folder walk,
    // the job total and the batch loop bounded by a real number.
    if exists > MAX_IMPORT_FOLDER_EXISTS {
        return Err(ImapError::Protocol("folder count too large"));
    }
    Ok(ExamineInfo {
        exists,
        uid_validity,
    })
}

/// One FETCH item value.
enum FetchValue {
    Atom(String),
    Quoted(String),
    Flags(Vec<String>),
    Literal(Vec<u8>),
}

/// (sequence number, items) for one FETCH response entry.
type FetchEntry = (u32, Vec<(String, FetchValue)>);

/// Parse every `* n FETCH (...)` in a response into (seq, items).
fn parse_fetch_items(
    response: &[u8],
    cancel_signal: Option<Arc<CancelSignal>>,
) -> Result<Vec<FetchEntry>, ImapError> {
    let mut budget = ParseBudget::new(cancel_signal);
    let mut out = Vec::new();
    let mut cursor = Cursor::new(response);
    while cursor.peek().is_some() {
        budget.tick()?;
        // Find the next "* <seq> FETCH (" at a line start. Literal
        // content is consumed by the item parser below, so a
        // message body containing this text is never matched here:
        // the cursor only scans protocol lines between items.
        let line_start = cursor.pos;
        let rest = &response[line_start..];
        let is_fetch = rest.starts_with(b"* ")
            && rest
                .iter()
                .skip(2)
                .take_while(|b| b.is_ascii_digit())
                .count()
                > 0
            && {
                let digits = rest
                    .iter()
                    .skip(2)
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                rest[2 + digits..].starts_with(b" FETCH (")
            };
        if !is_fetch {
            cursor.next_line();
            if cursor.pos == line_start {
                return Err(ImapError::Protocol("bad fetch response"));
            }
            continue;
        }
        if out.len() >= MAX_FETCH_ENTRIES {
            return Err(ImapError::Protocol("too many fetch entries"));
        }
        cursor.pos += 2;
        let seq: u32 = cursor
            .atom()
            .parse()
            .map_err(|_| ImapError::Protocol("bad fetch sequence"))?;
        cursor.skip_spaces();
        // atom() stopped at the space; consume "FETCH".
        let _ = cursor.atom();
        cursor.skip_spaces();
        cursor.expect(b'(')?;
        let mut items = Vec::new();
        loop {
            budget.tick()?;
            cursor.skip_spaces();
            match cursor.peek() {
                Some(b')') => {
                    cursor.pos += 1;
                    break;
                }
                None => return Err(ImapError::Protocol("unterminated fetch")),
                _ => {}
            }
            // Guard: every item must consume input and the entry
            // must stay small. atom() stops at \n and \r without
            // consuming them, so an unterminated entry like
            // `(UID 1\n` would otherwise push empty items
            // forever on the job thread, growing memory with no
            // await point where cancel could be read.
            let before = cursor.pos;
            let key = cursor.atom();
            cursor.skip_spaces();
            let value = match cursor.peek() {
                Some(b'(') => FetchValue::Flags(cursor.flag_list(&mut budget)?),
                Some(b'"') => FetchValue::Quoted(cursor.quoted()?),
                Some(b'{') => FetchValue::Literal(cursor.literal()?),
                _ => FetchValue::Atom(cursor.atom()),
            };
            if cursor.pos == before || key.is_empty() {
                return Err(ImapError::Protocol("bad fetch item"));
            }
            items.push((key, value));
            if items.len() > MAX_FETCH_ITEMS_PER_ENTRY {
                return Err(ImapError::Protocol("too many fetch items"));
            }
        }
        cursor.next_line();
        out.push((seq, items));
    }
    Ok(out)
}

fn parse_fetch_headers(
    response: &[u8],
    cancel_signal: Option<Arc<CancelSignal>>,
) -> Result<Vec<MessageMeta>, ImapError> {
    let mut metas: Vec<MessageMeta> = Vec::new();
    // Unsolicited flag updates are legal during FETCH (RFC 3501
    // section 5.2): the server may report a concurrent flag
    // change for any message in the folder, including one outside
    // the requested range. A FLAGS-only entry is that
    // notification, not a requested header record, so it never
    // counts against the batch range or size the caller bounded.
    // When it names a message already in the batch, its flags are
    // the fresher ones and replace the record's.
    let mut flag_updates: Vec<(u32, Vec<String>)> = Vec::new();
    for (seq, items) in parse_fetch_items(response, cancel_signal)? {
        if !items.is_empty()
            && items
                .iter()
                .all(|(key, value)| key == "FLAGS" && matches!(value, FetchValue::Flags(_)))
        {
            for (_, value) in items {
                if let FetchValue::Flags(flags) = value {
                    flag_updates.push((seq, flags));
                }
            }
            continue;
        }
        let mut meta = MessageMeta {
            seq,
            uid: None,
            size: 0,
            flags: Vec::new(),
            internal_date: None,
            message_id: None,
        };
        for (key, value) in items {
            match (key.as_str(), value) {
                ("UID", FetchValue::Atom(v)) => meta.uid = v.parse().ok(),
                ("RFC822.SIZE", FetchValue::Atom(v)) => {
                    meta.size = v.parse().unwrap_or(0);
                }
                ("FLAGS", FetchValue::Flags(flags)) => meta.flags = flags,
                ("INTERNALDATE", FetchValue::Quoted(v)) => {
                    meta.internal_date = parse_internal_date(&v);
                }
                (key, FetchValue::Literal(bytes)) if key.starts_with("BODY[") => {
                    meta.message_id = extract_message_id(&bytes);
                }
                _ => {}
            }
        }
        metas.push(meta);
    }
    for (seq, flags) in flag_updates {
        if let Some(meta) = metas.iter_mut().find(|m| m.seq == seq) {
            meta.flags = flags;
        }
    }
    metas.sort_by_key(|m| m.seq);
    Ok(metas)
}

fn parse_fetch_body(
    response: &[u8],
    cancel_signal: Option<Arc<CancelSignal>>,
) -> Result<Vec<u8>, ImapError> {
    for (_, items) in parse_fetch_items(response, cancel_signal)? {
        for (key, value) in items {
            if key.starts_with("BODY[") {
                if let FetchValue::Literal(bytes) = value {
                    return Ok(bytes);
                }
            }
        }
    }
    Err(ImapError::Protocol("fetch gave no message"))
}

/// Extract the Message-ID from a header block (the fetched
/// HEADER.FIELDS literal, or the head of a raw message). Returns
/// the id without angle brackets, or None when absent or
/// malformed. A malformed id is treated as no id: dedupe falls
/// back to the source identity instead of trusting garbage.
pub fn extract_message_id(headers: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(headers);
    // Unfold continuation lines, stop at the blank line that ends
    // the header block when given a whole raw message.
    let mut unfolded: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded.is_empty() {
            let last = unfolded.len() - 1;
            unfolded[last].push(' ');
            unfolded[last].push_str(line.trim());
        } else {
            unfolded.push(line.to_string());
        }
    }
    for line in unfolded {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("message-id") {
            continue;
        }
        let value = value.trim();
        let id = match (value.find('<'), value.rfind('>')) {
            (Some(open), Some(close)) if close > open => &value[open + 1..close],
            (Some(_), Some(_)) => return None,
            _ => value,
        };
        let id = id.trim();
        if id.is_empty()
            || id.len() > 998
            || id.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return None;
        }
        return Some(id.to_string());
    }
    None
}

/// IMAP INTERNALDATE (`17-Jul-1996 02:44:25 -0700`) to RFC3339
/// UTC. The day may be space-padded (` 1-Jul-1996 ...`).
fn parse_internal_date(text: &str) -> Option<String> {
    let cleaned = text.trim().replace("  ", " ");
    for format in ["%d-%b-%Y %H:%M:%S %z", "%e-%b-%Y %H:%M:%S %z"] {
        if let Ok(parsed) = chrono::DateTime::parse_from_str(&cleaned, format) {
            return Some(
                parsed
                    .with_timezone(&chrono::Utc)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            );
        }
    }
    None
}

/// Decode IMAP modified UTF-7 (RFC 3501 section 5.1.3) for
/// display. `&` starts a shifted sequence ending at `-`, with
/// `,` for `/` in the base64 and UTF-16BE inside; `&-` is a
/// literal `&`. A malformed sequence is kept as-is rather than
/// failing the whole folder list.
fn decode_modified_utf7(raw: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let mut out = String::new();
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        if let Some(after) = rest.strip_prefix('-') {
            out.push('&');
            rest = after;
            continue;
        }
        let Some(end) = rest.find('-') else {
            out.push('&');
            out.push_str(rest);
            return out;
        };
        let shifted = &rest[..end];
        rest = &rest[end + 1..];
        let mut b64 = shifted.replace(',', "/");
        while !b64.len().is_multiple_of(4) {
            b64.push('=');
        }
        let decoded = BASE64.decode(&b64).ok().and_then(|bytes| {
            if bytes.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            String::from_utf16(&units).ok()
        });
        match decoded {
            Some(text) => out.push_str(&text),
            None => {
                out.push('&');
                out.push_str(shifted);
                out.push('-');
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn public_ip_guard_refuses_every_non_public_range() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "192.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2002:7f00:0001::1",
            "64:ff9b::a9fe:0101",
        ] {
            assert!(!is_public_ip(ip(blocked)), "{blocked} must be refused");
        }
        for allowed in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(ip(allowed)), "{allowed} must be allowed");
        }
    }

    #[test]
    fn resolved_list_with_one_private_address_is_refused_whole() {
        // The rebinding shape: a public answer plus a private one.
        // Picking either is unsafe, so the host is refused.
        let mixed: Vec<SocketAddr> = vec![
            "8.8.8.8:993".parse().unwrap(),
            "127.0.0.1:993".parse().unwrap(),
        ];
        assert!(matches!(
            validate_resolved(&mixed),
            Err(ImapError::Blocked(_))
        ));
        assert!(validate_resolved(&["8.8.8.8:993".parse().unwrap()]).is_ok());
        assert!(matches!(
            validate_resolved(&[]),
            Err(ImapError::Unavailable(_))
        ));
    }

    #[test]
    fn host_shape_guard() {
        for ok in ["imap.gmail.com", "mail.example.co.id", "8.8.8.8"] {
            assert!(validate_host(ok).is_ok(), "{ok}");
        }
        for bad in [
            "localhost",
            "foo.localhost",
            "printer.local",
            "db.internal",
            "router.home.arpa",
            "2130706433",
            "0177.0.0.1",
            "imap",
            "-bad.example.com",
            "bad-.example.com",
            "bad_host.example.com",
            "exa mple.com",
            "example.com:993",
            "user@example.com",
            "",
        ] {
            assert!(validate_host(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn only_standard_port_tls_pairs() {
        assert!(validate_port_tls(993, TlsMode::Implicit).is_ok());
        assert!(validate_port_tls(143, TlsMode::StartTls).is_ok());
        for (port, tls) in [
            (993, TlsMode::StartTls),
            (143, TlsMode::Implicit),
            (25, TlsMode::Implicit),
            (8080, TlsMode::Implicit),
            (0, TlsMode::StartTls),
        ] {
            assert!(validate_port_tls(port, tls).is_err(), "{port}");
        }
    }

    #[test]
    fn folder_mapping_canonical_first_and_views_skipped() {
        let folder = |name: &str, flags: &[&str]| RemoteFolder {
            raw_name: name.to_string(),
            name: name.to_string(),
            delimiter: Some("/".to_string()),
            flags: flags.iter().map(|f| f.to_string()).collect(),
        };
        assert_eq!(
            map_folder(&folder("INBOX", &[])),
            Some(FolderTarget::Role("inbox"))
        );
        assert_eq!(
            map_folder(&folder("[Gmail]/Sent Mail", &["\\HasNoChildren", "\\Sent"])),
            Some(FolderTarget::Role("sent"))
        );
        assert_eq!(map_folder(&folder("[Gmail]/All Mail", &["\\All"])), None);
        assert_eq!(map_folder(&folder("[Gmail]/Starred", &[])), None);
        assert_eq!(
            map_folder(&folder("[Gmail]/Spam", &["\\Junk"])),
            Some(FolderTarget::Custom("Spam".to_string()))
        );
        assert_eq!(
            map_folder(&folder("Work/Projects", &[])),
            Some(FolderTarget::Custom("Work - Projects".to_string()))
        );
        assert_eq!(
            map_folder(&folder("[Gmail]/Important", &[])),
            Some(FolderTarget::Custom("Important".to_string()))
        );
        assert_eq!(map_folder(&folder("Parent", &["\\Noselect"])), None);
        assert_eq!(
            map_folder(&folder("Deleted Items", &[])),
            Some(FolderTarget::Role("trash"))
        );
    }

    #[test]
    fn message_id_extraction() {
        assert_eq!(
            extract_message_id(b"Message-ID: <abc123@example.com>\r\n\r\n"),
            Some("abc123@example.com".to_string())
        );
        assert_eq!(
            extract_message_id(b"message-id:\r\n\t<folded@example.com>\r\nSubject: x\r\n"),
            Some("folded@example.com".to_string())
        );
        assert_eq!(extract_message_id(b"Subject: none\r\n\r\n"), None);
        assert_eq!(extract_message_id(b"Message-ID: <>\r\n"), None);
        assert_eq!(extract_message_id(b"Message-ID: <has space@x>\r\n"), None);
    }

    #[test]
    fn internal_date_to_rfc3339() {
        assert_eq!(
            parse_internal_date("17-Jul-1996 02:44:25 -0700").as_deref(),
            Some("1996-07-17T09:44:25Z")
        );
        assert_eq!(
            parse_internal_date(" 1-Jan-2026 00:00:00 +0700").as_deref(),
            Some("2025-12-31T17:00:00Z")
        );
        assert_eq!(parse_internal_date("not a date"), None);
    }

    #[test]
    fn modified_utf7_folder_names() {
        // RFC 3501 example: Entw&APw-rfe is Entwürfe.
        assert_eq!(decode_modified_utf7("Entw&APw-rfe"), "Entwürfe");
        assert_eq!(decode_modified_utf7("A &- B"), "A & B");
        assert_eq!(decode_modified_utf7("INBOX"), "INBOX");
    }

    /// Scripted fake IMAP server over an in-memory pipe. Answers
    /// by command verb and records every line the client sent, so
    /// tests can assert EXAMINE (not SELECT) and BODY.PEEK.
    async fn fake_server(mut stream: DuplexStream, sent: Arc<tokio::sync::Mutex<Vec<String>>>) {
        stream.write_all(b"* OK fake ready\r\n").await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let line = String::from_utf8_lossy(&line).trim().to_string();
                sent.lock().await.push(line.clone());
                let (tag, command) = line.split_once(' ').unwrap_or(("", ""));
                let reply = if command.starts_with("LOGIN") {
                    if command.contains("wrong") {
                        format!("{tag} NO authentication failed\r\n")
                    } else {
                        format!("{tag} OK logged in\r\n")
                    }
                } else if command.starts_with("STARTTLS") {
                    format!("{tag} OK begin TLS\r\n")
                } else if command.starts_with("LIST") {
                    format!(
                        "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
                         * LIST (\\HasNoChildren \\Sent) \"/\" \"[Gmail]/Sent Mail\"\r\n\
                         * LIST (\\HasNoChildren \\All) \"/\" \"[Gmail]/All Mail\"\r\n\
                         {tag} OK list done\r\n"
                    )
                } else if command.starts_with("EXAMINE") {
                    format!(
                        "* 2 EXISTS\r\n* 0 RECENT\r\n\
                         * OK [UIDVALIDITY 4242] uids valid\r\n\
                         * OK [READ-ONLY] examine done\r\n\
                         {tag} OK examine done\r\n"
                    )
                } else if command.starts_with("FETCH") && command.contains("HEADER.FIELDS") {
                    let header1 = "Message-ID: <one@example.com>\r\n\r\n";
                    let header2 = "Subject: no id here\r\n\r\n";
                    format!(
                        "* 1 FETCH (UID 11 RFC822.SIZE 512 FLAGS (\\Seen) \
                         INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" \
                         BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\r\n{header1})\r\n\
                         * 2 FETCH (UID 12 RFC822.SIZE 900 FLAGS () \
                         INTERNALDATE \"18-Jul-1996 02:44:25 -0700\" \
                         BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\r\n{header2})\r\n\
                         {tag} OK fetch done\r\n",
                        header1.len(),
                        header2.len()
                    )
                } else if command.starts_with("FETCH") {
                    let body =
                        "From: a@example.com\r\nMessage-ID: <one@example.com>\r\n\r\nhello\r\n";
                    format!(
                        "* 1 FETCH (BODY[] {{{}}}\r\n{body})\r\n{tag} OK fetch done\r\n",
                        body.len()
                    )
                } else if command.starts_with("LOGOUT") {
                    format!("* BYE logging out\r\n{tag} OK logout done\r\n")
                } else {
                    format!("{tag} BAD unknown\r\n")
                };
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        }
    }

    fn fake_client() -> (
        ImapClient<DuplexStream>,
        Arc<tokio::sync::Mutex<Vec<String>>>,
    ) {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let sent = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        tokio::spawn(fake_server(server_side, sent.clone()));
        (ImapClient::new(client_side), sent)
    }

    #[tokio::test]
    async fn fake_server_full_import_walk() {
        let (mut client, sent) = fake_client();
        assert!(!client.read_greeting().await.unwrap());
        client
            .login("user@example.com", &["app-", "pass"].concat())
            .await
            .unwrap();
        let folders = client.list_folders().await.unwrap();
        assert_eq!(folders.len(), 3);
        assert_eq!(folders[1].name, "[Gmail]/Sent Mail");
        assert_eq!(map_folder(&folders[2]), None, "All Mail view is skipped");
        let info = client.examine("INBOX").await.unwrap();
        assert_eq!(info.exists, 2);
        assert_eq!(info.uid_validity, Some(4242));
        let metas = client.fetch_headers(1, 2).await.unwrap();
        assert_eq!(metas.len(), 2);
        assert_eq!(metas[0].uid, Some(11));
        assert_eq!(metas[0].size, 512);
        assert_eq!(metas[0].flags, vec!["\\Seen".to_string()]);
        assert_eq!(
            metas[0].internal_date.as_deref(),
            Some("1996-07-17T09:44:25Z")
        );
        assert_eq!(metas[0].message_id.as_deref(), Some("one@example.com"));
        assert_eq!(metas[1].message_id, None);
        let raw = client.fetch_message(1, 1024 * 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("hello"));
        client.logout().await;
        let sent = sent.lock().await;
        assert!(
            sent.iter().any(|l| l.contains("EXAMINE")),
            "read-only examine, never SELECT: {sent:?}"
        );
        assert!(!sent.iter().any(|l| l.contains("SELECT")));
        assert!(
            sent.iter().all(|l| !l.contains("BODY[]")),
            "peek only, flags on the source never change: {sent:?}"
        );
    }

    #[tokio::test]
    async fn login_refusal_is_auth_error_without_password_echo() {
        let (mut client, _sent) = fake_client();
        client.read_greeting().await.unwrap();
        let err = client
            .login("user@example.com", &["wrong-", "pass"].concat())
            .await
            .unwrap_err();
        assert!(matches!(err, ImapError::Auth));
        assert!(!format!("{err}").contains("wrong"));
    }

    #[tokio::test]
    async fn starttls_negotiation_hands_back_stream() {
        let (mut client, sent) = fake_client();
        client.read_greeting().await.unwrap();
        let _stream = client.starttls().await.unwrap();
        assert!(sent.lock().await.iter().any(|l| l.contains("STARTTLS")));
    }

    #[test]
    fn hostile_fetch_parse_without_progress_errors_instead_of_spinning() {
        // Unterminated entry and a CR inside a flag list both
        // used to spin the synchronous parser forever, pushing
        // empty items with no await point where cancel could be
        // read. Parse on a side thread so a regression fails
        // this test by timeout instead of hanging the suite.
        for response in [
            b"* 1 FETCH (UID 11 RFC822.SIZE 10\na001 OK done\n".to_vec(),
            b"* 1 FETCH (FLAGS (\\Seen\r) UID 11)\na001 OK done\n".to_vec(),
            b"* 1 FETCH (UID 11 FLAGS (\r))\na001 OK done\n".to_vec(),
        ] {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(parse_fetch_headers(&response, None).map(|_| ()));
            });
            let result = rx
                .recv_timeout(Duration::from_millis(500))
                .expect("hostile parse must terminate");
            assert!(
                matches!(result, Err(ImapError::Protocol(_))),
                "hostile parse must be a clean protocol error: {result:?}"
            );
        }
    }

    #[test]
    fn unsolicited_flag_updates_do_not_fail_the_header_batch() {
        // Batch 1:2 plus a legal unsolicited flag update for
        // message 3, outside the requested range, and one for
        // message 1 with fresher flags. The records import; the
        // notifications do not count as extra records.
        let header = "Message-ID: <one@example.com>\r\n\r\n";
        // read_response joins literal markers with single
        // newlines before the parser sees them.
        let response = format!(
            "* 1 FETCH (UID 11 RFC822.SIZE 512 FLAGS () BODY[HEADER.FIELDS (MESSAGE-ID)] {{{}}}\n{header}\n)\n\
             * 3 FETCH (FLAGS (\\Seen))\n\
             * 2 FETCH (UID 12 RFC822.SIZE 900 FLAGS () BODY[HEADER.FIELDS (MESSAGE-ID)] {{2}}\n\r\n\n)\n\
             * 1 FETCH (FLAGS (\\Flagged))\na001 OK done\n",
            header.len()
        );
        let metas = parse_fetch_headers(response.as_bytes(), None).unwrap();
        assert_eq!(metas.len(), 2);
        assert_eq!(metas[0].seq, 1);
        assert_eq!(metas[0].flags, vec!["\\Flagged".to_string()]);
        assert_eq!(metas[1].seq, 2);
        // A FLAGS entry carrying anything else is a record again
        // and stays subject to the caller's range guard.
        let metas = parse_fetch_headers(b"* 9 FETCH (UID 99 FLAGS (\\Seen))\na001 OK done\n", None)
            .unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].seq, 9);
    }

    #[test]
    fn hostile_exists_count_is_refused() {
        assert!(matches!(
            parse_examine(b"* 4294967295 EXISTS\n* OK [UIDVALIDITY 1] x\n"),
            Err(ImapError::Protocol(_))
        ));
        let at_cap = format!("* {MAX_IMPORT_FOLDER_EXISTS} EXISTS\n");
        assert_eq!(
            parse_examine(at_cap.as_bytes()).unwrap().exists,
            MAX_IMPORT_FOLDER_EXISTS
        );
    }

    #[tokio::test]
    async fn hostile_endless_untagged_response_hits_response_cap() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = server_side.write_all(b"* OK fake ready\r\n").await;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let Ok(n) = server_side.read(&mut chunk).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line).to_string();
                    if line.contains("LOGIN") {
                        let tag = line.split(' ').next().unwrap_or("a001");
                        let _ = server_side
                            .write_all(format!("{tag} OK logged in\r\n").as_bytes())
                            .await;
                    } else if line.contains("LIST") {
                        // Untagged lines forever, never the tagged
                        // completion.
                        loop {
                            if server_side.write_all(b"* OK spam\r\n").await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        let mut client = ImapClient::new(client_side);
        client.read_greeting().await.unwrap();
        client
            .login("user@example.com", &["app-", "pass"].concat())
            .await
            .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(10), client.list_folders())
            .await
            .expect("endless response must terminate")
            .unwrap_err();
        assert!(matches!(err, ImapError::Protocol(_)), "{err:?}");
    }

    #[tokio::test]
    async fn download_cap_counts_every_byte_not_only_imported() {
        let (mut client, _sent) = fake_client();
        client.read_greeting().await.unwrap();
        client
            .login("user@example.com", &["app-", "pass"].concat())
            .await
            .unwrap();
        assert!(client.bytes_read() > 0, "greeting and LOGIN count");
        // Header batches are downloads too: repeated batches
        // must spend the cap even though nothing is imported.
        client.set_download_limit(client.bytes_read() + 400);
        let mut hit_cap = false;
        for _ in 0..20 {
            match client.fetch_headers(1, 2).await {
                Ok(_) => {}
                Err(ImapError::DownloadLimit) => {
                    hit_cap = true;
                    break;
                }
                Err(err) => panic!("unexpected error: {err:?}"),
            }
        }
        assert!(hit_cap, "repeated header downloads must hit the cap");

        // A body literal that would cross the cap is refused
        // before it is read.
        let (mut client, _sent) = fake_client();
        client.read_greeting().await.unwrap();
        client
            .login("user@example.com", &["app-", "pass"].concat())
            .await
            .unwrap();
        client.set_download_limit(client.bytes_read() + 10);
        let err = client.fetch_message(1, 1024 * 1024).await.unwrap_err();
        assert!(matches!(err, ImapError::DownloadLimit), "{err:?}");
    }

    #[tokio::test]
    async fn cancel_wakes_a_blocked_read() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = server_side.write_all(b"* OK fake ready\r\n").await;
            // Then silence: no LOGIN or LIST answer ever comes.
            let mut chunk = [0u8; 4096];
            loop {
                match server_side.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });
        let mut client = ImapClient::new(client_side);
        client.read_greeting().await.unwrap();
        let signal = Arc::new(CancelSignal::new());
        client.set_cancel_signal(signal.clone());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            signal.cancel();
        });
        let err = tokio::time::timeout(Duration::from_secs(5), client.list_folders())
            .await
            .expect("cancel must wake the blocked read")
            .unwrap_err();
        assert!(matches!(err, ImapError::Cancelled), "{err:?}");
    }

    #[tokio::test]
    async fn oversize_literal_is_too_large() {
        let (mut client, _sent) = fake_client();
        client.read_greeting().await.unwrap();
        client
            .login("user@example.com", &["app-", "pass"].concat())
            .await
            .unwrap();
        // The fake body is longer than 10 bytes.
        let err = client.fetch_message(1, 10).await.unwrap_err();
        assert!(matches!(err, ImapError::TooLarge));
    }
}
