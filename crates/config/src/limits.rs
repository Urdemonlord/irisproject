//! Compile-time limits shared by the API and the mail crate.
//!
//! Single home for every hard-coded cap in the workspace: mail size caps,
//! compose validation, rate limits, temp-inbox quotas, login throttling
//! and request caps. Values are unchanged from where each constant used
//! to live; only the location moved, so behaviour is identical.
//!
//! Constants that merely share a value keep separate names, because they
//! cap different things: `MAX_RAW_BYTES` and `MAX_PREVIEW_BYTES` are both
//! 5_000_000, `MAX_RECIPIENTS`, `MAX_FAILED_LOGINS_PER_IP`,
//! `DEFAULT_LIST_LIMIT` and `TEMP_INBOX_MESSAGE_LIMIT` are all 50, and
//! `MAX_FAILED_LOGINS` and `IP_CREATES_PER_HOUR` are both 10. Retuning one
//! must never silently retune the other.

// --- Mail size caps (were `crates/mail/src/lib.rs`) -----------------------

/// A raw message over this is refused with 413 rather than buffered.
pub const MAX_RAW_BYTES: u64 = 5_000_000;
/// An attachment over this is refused with 413 instead of downloaded.
pub const MAX_ATTACHMENT_BYTES: u64 = 25_000_000;
/// An attachment over this gets no text preview (413); download still works.
pub const MAX_PREVIEW_BYTES: u64 = 5_000_000;
/// Extracted preview text is truncated at this many bytes instead of refused,
/// so a big DMARC report still shows its first records.
pub const MAX_PREVIEW_TEXT: usize = 2_000_000;
/// Max messages returned for one thread. A runaway thread (a busy
/// mailing list) must not pull an unbounded `Email/get`; the newest
/// slice is still a useful conversation view.
pub const MAX_THREAD_MESSAGES: usize = 200;
/// Max messages fetched with bodies in one `Email/get` call while
/// resolving a thread. One call still materializes its whole JSON
/// answer, so the thread fetch is batched: a 200-message thread must
/// never arrive as a single 200 MB response.
pub const MAX_THREAD_FETCH_BATCH: usize = 20;
/// Max total body bytes materialized for one thread fetch (text + HTML
/// bodies summed over the fetched messages). Batches run newest first
/// and stop once the budget is reached, so an over-budget thread still
/// returns its newest slice — the same truncation as the message cap,
/// but by bytes instead of count.
pub const MAX_THREAD_BODY_BYTES: usize = 10_000_000;
/// Max inbox messages with attachments one DMARC scan examines, newest
/// first. A scan that walked the whole inbox would take minutes and
/// download without bound; reports are recent mail, so the newest
/// slice is the useful one. Re-scanning after more reports arrive
/// picks up the rest.
pub const MAX_DMARC_SCAN_MESSAGES: u32 = 100;
/// Max size of one attachment a DMARC scan downloads. Reports are
/// small XML (gzip / zip); anything bigger is not a report.
pub const MAX_DMARC_SCAN_ATTACHMENT_BYTES: u64 = 5_000_000;
/// Max per-source rows stored for one DMARC report. A report can carry
/// thousands of records; the report totals still count every record,
/// only the drill-down list is capped.
pub const MAX_DMARC_RECORDS_PER_REPORT: usize = 5000;
/// Max imported DMARC reports per user. Past the cap a scan imports
/// nothing new until old reports are pruned (cleanup, same pass as
/// the other retention jobs).
pub const MAX_DMARC_REPORTS_PER_USER: i64 = 1000;
/// Max messages destroyed per JMAP `destroy_to` / `destroy_before` call.
pub const MAX_DESTROY_PER_CALL: u32 = 500;
/// Max passes when clearing a label keyword: one pass handles at most
/// MAX_DESTROY_PER_CALL messages, so 100 passes clear 50,000. Past that
/// the clear fails instead of looping forever (see `clear_keyword`).
pub const MAX_CLEAR_KEYWORD_BATCHES: u32 = 100;

// --- Compose validation (were `apps/api/src/compose.rs`) ------------------

/// Max total recipients across to + cc + bcc.
pub const MAX_RECIPIENTS: usize = 50;
/// Max subject length in bytes.
pub const MAX_SUBJECT: usize = 998;
/// Max body length in bytes.
pub const MAX_BODY: usize = 1_000_000;
/// Max composed HTML body length in bytes. Markup runs longer than the
/// text it renders, so this is roomier than MAX_BODY, but it still has
/// to fit inside MAX_COMPOSE_JSON_BYTES next to the attachments.
pub const MAX_COMPOSE_HTML_BYTES: usize = 4_000_000;
/// Max signature length in characters, per variant (plain text and
/// HTML each). A signature is a sign-off, not a letter.
pub const MAX_SIGNATURE_CHARS: usize = 10_000;
/// Max threading header ids kept from In-Reply-To / References.
pub const MAX_HEADER_IDS: usize = 20;
/// Max length in bytes of one threading header id.
pub const MAX_HEADER_ID_LEN: usize = 250;
/// Max sends per user per hour.
pub const SENDS_PER_HOUR: i64 = 100;
/// Max attachments on one composed message.
pub const MAX_COMPOSE_ATTACHMENTS: usize = 5;
/// Max size of one composed attachment, in bytes (decoded).
pub const MAX_COMPOSE_ATTACHMENT_BYTES: usize = 5_000_000;
/// Max total size of all attachments on one composed message, in bytes (decoded).
pub const MAX_COMPOSE_ATTACHMENTS_TOTAL_BYTES: usize = 10_000_000;
/// Max attachment filename length, in characters.
pub const MAX_ATTACHMENT_NAME_CHARS: usize = 255;
/// Max JSON body for the compose send/draft endpoints. Base64 inflates the
/// 10 MB attachment cap to ~13.4 MB, plus up to 1 MB of body text; 16 MB
/// leaves headroom without letting an unbounded body reach the handlers.
/// (Named separately from the attachment caps: retuning one must never
/// silently retune the other.)
pub const MAX_COMPOSE_JSON_BYTES: usize = 16_000_000;

// --- Temp inboxes (were `apps/api/src/temp.rs`) ----------------------------

/// Max temp-inbox creations per IP per hour.
pub const IP_CREATES_PER_HOUR: i64 = 10;
/// Max active temp inboxes per client cookie.
pub const ACTIVE_PER_CLIENT: i64 = 3;
/// Max messages listed for one temp inbox per request.
pub const TEMP_INBOX_MESSAGE_LIMIT: u32 = 50;
/// Hours added by one temp-inbox extension.
pub const TEMP_EXTEND_HOURS: i64 = 1;
/// Max extensions per temp inbox. Five 1-hour extensions on top of the
/// default 1-hour life is 6 hours; the lifetime cap below is the backstop
/// for a large configured default lifetime.
pub const MAX_TEMP_EXTENSIONS: i64 = 5;
/// Max total lifetime of a temp inbox from creation, in hours, no matter
/// how many extensions were used.
pub const MAX_TEMP_INBOX_LIFETIME_HOURS: i64 = 24;

// --- Login throttling (were `apps/api/src/main.rs`) ------------------------

/// Max failed logins per email per 15 minutes.
pub const MAX_FAILED_LOGINS: i64 = 10;
/// Max failed logins per client IP per 15 minutes (tolerant of shared NAT).
pub const MAX_FAILED_LOGINS_PER_IP: i64 = 50;
/// Max failed logins per client IP per 1 minute (Pakem A8, finding 014:
/// 5 attempts/min/IP). The 15-minute bucket above still bounds sustained
/// abuse (5/min x 15 min = 75 > 50); this one bounds the burst: without
/// it an attacker could try 50 passwords inside a single minute.
/// Only failures count, as before: a successful login proves possession
/// of the credential and must never lock out a shared-NAT user.
pub const MAX_FAILED_LOGINS_PER_IP_PER_MINUTE: i64 = 5;
/// Max failed second-factor code checks per user per 15 minutes
/// (TOTP and recovery codes at sign-in, enroll confirm, and
/// disable share one bucket). A 6-digit code has a million values
/// and three live steps; five guesses per quarter hour keeps a
/// stolen password from becoming a code oracle. Sign-in code
/// failures also count in the login buckets above.
pub const MAX_FAILED_TOTP_CODES: i64 = 5;
/// Minutes a pending TOTP enroll stays confirmable. The secret is
/// shown once at enroll; after this the user enrolls again and a
/// fresh secret replaces the pending one.
pub const TOTP_ENROLL_TTL_MINUTES: i64 = 10;

/// Max failed Turnstile verifications per client IP per 15 minutes.
/// Separate from the login buckets: a failed verification never
/// reaches JMAP, so it never increments them, and without its own cap
/// an attacker could force one outbound Siteverify call per attempt,
/// forever.
pub const MAX_TURNSTILE_ATTEMPTS_PER_IP: i64 = 20;

// --- Authenticated message reads (debt round 2, slice 9) -------------------
// One shared bucket for every JMAP-backed read behind the session:
// list_messages, get_message, get_thread, get_message_raw,
// get_attachment, get_attachment_preview and compose::folders. The web polls list +
// folders every 30 s while visible (4 reads/min per tab) and debounces
// search to one list call per 300 ms pause, so 600 reads per 10 minutes
// leaves ~15x headroom for a single tab — search bursts, load-more paging
// and opening messages included — while a client hammering the API tops
// out at ~1 read/sec per user instead of unbounded JMAP round-trips.
// Keyed per user, not per IP: reads are authenticated, so one user's
// hammering must never block another user behind the same NAT.
//
// The live mailbox stream (`notify::MailWatch`, `MAIL_WATCH_POLL_SECS`)
// does NOT draw from this bucket: it is server-driven, one shared
// watcher per mailbox, one small JMAP poll per interval no matter how
// many tabs are open, and it stops when the last tab disconnects.
// That bound is the rate limit for the stream — charging the bucket
// per reconnect instead would let a flapping EventSource burn the
// budget the user's own list reads need.
/// Max authenticated message reads per user per window.
pub const MAX_READS_PER_WINDOW: i64 = 600;
/// Window for MAX_READS_PER_WINDOW, in minutes.
pub const READ_WINDOW_MINUTES: i64 = 10;

/// How often one shared mailbox watcher polls JMAP for new mail, in
/// seconds. One small `Email/query` per mailbox per interval, shared
/// by every open tab on that mailbox; the web falls back to its 30 s
/// list poll only while the stream is down.
pub const MAIL_WATCH_POLL_SECS: u64 = 15;
/// How often the SSE stream sends a keep-alive comment, in seconds:
/// inside the 60 s read timeout a reverse proxy typically applies to
/// an idle response.
pub const MAIL_WATCH_KEEPALIVE_SECS: u64 = 30;

// --- Request caps (were `apps/api/src/main.rs`) ----------------------------

/// Default page size for message listing.
pub const DEFAULT_LIST_LIMIT: u32 = 50;
/// Max page size a client may request for message listing.
pub const MAX_LIST_LIMIT: u32 = 100;
/// Search terms are truncated to this many characters before going to JMAP.
pub const MAX_SEARCH_QUERY_CHARS: usize = 200;
/// Max request body for the password-reset webhook endpoint.
pub const MAX_PASSWORD_RESET_BODY_BYTES: usize = 1_024;
/// Max request body for the transactional-email send endpoint.
/// Sized for a full 6000-char body_text in worst-case JSON
/// escaping (12 bytes per astral char as a surrogate pair)
/// plus the fixed fields, so the documented char cap is
/// reachable for multibyte and escaped text too.
pub const MAX_TRANSACTIONAL_EMAIL_BODY_BYTES: usize = 80 * 1024;

// --- Separate mail-content origin (one-time HTML render URLs) -----------
// The iframe `src` path serves a stored HTML body under a random one-time
// token, so the body never crosses the wire to the browser as page data
// and the render origin never learns the session cookie (host-only).

/// Max HTML body stored for one one-time render URL (same value as
/// MAX_RAW_BYTES, separate name: retuning one must never retune the other).
pub const MAX_HTML_BODY_BYTES: u64 = 5_000_000;
/// How long a minted render URL stays valid, in seconds.
pub const HTML_BODY_TOKEN_TTL_SECS: u64 = 120;
/// Max render URLs pending at once; minting past this is refused with 429
/// so a runaway client cannot grow the in-memory store without bound.
pub const MAX_PENDING_HTML_BODIES: usize = 512;
/// Max total bytes of pending HTML bodies across every mailbox. The
/// entry cap alone allowed 512 bodies near MAX_HTML_BODY_BYTES each
/// (about 2.5 GB); this byte cap is the real memory bound.
pub const MAX_PENDING_HTML_BODY_BYTES_TOTAL: usize = 64 * 1024 * 1024;
/// Max pending HTML body bytes for one mailbox, so one mailbox cannot
/// fill the whole store and starve every other mailbox. At the 5 MB
/// single-body cap this still allows one large body plus small ones.
pub const MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX: usize = 8 * 1024 * 1024;
/// How long a claimed body's image grant stays valid, in seconds. The
/// grant is bound to the exact remote image URLs of that one body and
/// is only revealed inside the claimed HTML, so a short window after
/// the claim is enough for the frame to load its images. Kept short
/// because the grant travels in the image URL query string (an
/// `<img src>` cannot set a header), where logs may record it.
pub const HTML_BODY_IMAGE_GRANT_TTL_SECS: u64 = 300;
/// Max distinct remote image URLs one image grant may carry. Images
/// past the cap keep their original source and stay blocked by the
/// body CSP; they never load directly.
pub const MAX_HTML_BODY_IMAGE_URLS: usize = 200;
/// Max fetches of one granted image URL (browser retries and repeat
/// references to the same URL share this budget).
pub const MAX_HTML_BODY_IMAGE_FETCHES_PER_URL: usize = 5;
/// Max image grants alive at once; claiming past this evicts the
/// oldest grant instead of growing the store without bound.
pub const MAX_HTML_BODY_IMAGE_GRANTS: usize = 512;
/// Max total bytes of granted image URL strings held at once.
pub const MAX_HTML_BODY_IMAGE_GRANT_URL_BYTES: usize = 8 * 1024 * 1024;

// --- Contacts ---------------------------------------------------------------
// The address book is per user, not per mailbox: one list shared across
// every mailbox they own, so a single cap covers all of them.

/// Max contacts one user can store.
pub const MAX_CONTACTS_PER_USER: i64 = 500;
/// Max length of a contact name, in characters.
pub const MAX_CONTACT_NAME_CHARS: usize = 100;
/// Search terms are truncated to this many characters before going to SQL.
pub const MAX_CONTACT_SEARCH_CHARS: usize = 100;
/// Max company directory searches per user per minute. Compose
/// autocomplete debounces typing, so a person composing mail stays
/// far below this; the cap bounds directory enumeration by script.
pub const MAX_DIRECTORY_SEARCHES_PER_MINUTE: i64 = 60;

// --- Remote image proxy ---------------------------------------------------
// The proxy fetches a sender-chosen https URL server-side. The session
// route and the html-body image grant route share this per-user cap,
// keyed by the reader (or the user who minted the grant).

/// Max proxied image fetches per user per minute. One large
/// newsletter can carry a hundred images, so the burst stays
/// generous; sustained use tops out at two fetches per second.
pub const MAX_IMG_PROXY_FETCHES_PER_MINUTE: i64 = 120;
/// Max concurrent proxied fetches per user. Extra images queue
/// inside the request deadline instead of failing, and one reader
/// cannot occupy the whole global fetch pool.
pub const MAX_IMG_PROXY_CONCURRENT_PER_USER: usize = 2;

// --- Aliases and catch-all -------------------------------------------
// Alias management talks to the Stalwart management API with an admin
// credential (see `crates/config`): every alias is one entry in the
// account's server-side alias list, so the cap bounds both the IRIS
// mirror rows and the server list a user can grow.

/// Max mail aliases one user can own across all their mailboxes.
pub const MAX_ALIASES_PER_USER: i64 = 20;

// --- IMAP import (Slice B) -------------------------------------------------
// One background job copies mail from a user-supplied IMAP server into
// the user's own personal mailbox. Every cap below bounds one job, so a
// hostile or broken source server cannot make IRIS download, buffer or
// store without bound. A job that hits a cap stops cleanly with
// `limit_reached` set; running import again resumes past the messages
// already copied, because dedupe skips them.

/// Max messages one import job examines (imported, skipped and failed
/// all count). Past this the job stops and says the limit was reached.
pub const MAX_IMPORT_MESSAGES_PER_JOB: u64 = 10_000;
/// Max size of one imported message. Bigger messages are skipped and
/// counted, never buffered. Matches MAX_ATTACHMENT_BYTES: a message
/// whose attachments IRIS would refuse to download is not imported.
pub const MAX_IMPORT_MESSAGE_BYTES: u64 = 25_000_000;
/// Max total bytes one job may download from the source server,
/// counted on the socket: greeting, protocol lines, header
/// batches, bodies later skipped as duplicates or refused by the
/// destination, everything. Counting only bytes that landed in
/// the mailbox would let a hostile server make IRIS download
/// without bound through duplicates and failures. Past this the
/// job stops and says the limit was reached.
pub const MAX_IMPORT_TOTAL_BYTES: u64 = 500_000_000;
/// Max message count one source folder may claim in EXAMINE.
/// A job examines at most MAX_IMPORT_MESSAGES_PER_JOB messages,
/// so a folder claiming more than this is broken or hostile;
/// its EXAMINE is refused and the folder is marked failed
/// instead of the job walking batch after empty batch toward a
/// count that cannot be real for import purposes.
pub const MAX_IMPORT_FOLDER_EXISTS: u32 = 1_000_000;
/// Max source folders one job walks. Extra folders are skipped and
/// counted in the job error detail, never walked.
pub const MAX_IMPORT_FOLDERS: usize = 100;
/// Max import jobs running at once across all users, checked at
/// job start. Each job holds one outbound connection and streams
/// messages through memory, so this bounds load on a small
/// install. It is a load bound, not a security boundary: two
/// starts racing the check can exceed it briefly. One user gets
/// at most one active job, hard-enforced by a partial unique
/// index (migration 023).
pub const MAX_CONCURRENT_IMPORT_JOBS: i64 = 2;
/// Max import jobs one user can start per hour. Starting a job makes
/// IRIS connect to a user-chosen server, so starts are rate limited
/// even though each job is capped on its own.
pub const MAX_IMPORT_STARTS_PER_HOUR: i64 = 5;
/// Seconds to wait for the TCP connect and TLS handshake to the
/// source server before the job fails as unreachable.
pub const IMPORT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Seconds to wait for one IMAP command response (a message fetch
/// included) before the job fails as a lost connection.
pub const IMPORT_READ_TIMEOUT_SECS: u64 = 120;
/// Messages whose headers one FETCH asks for at a time while walking
/// a folder. Header batches keep dedupe checks cheap: a duplicate is
/// skipped without downloading its body.
pub const IMPORT_HEADER_BATCH: u32 = 100;
/// Default page size for contact listing.
pub const DEFAULT_CONTACTS_LIMIT: u32 = 50;
/// Max page size a client may request for contact listing.
pub const MAX_CONTACTS_LIMIT: u32 = 100;

// --- Backup and restore (Slice C) ------------------------------------------
// The owner downloads one container file holding a consistent copy of
// the IRIS SQLite database plus a manifest, and uploads the same file
// to restore. The cap bounds the upload body buffered in memory; the
// IRIS database holds account and company metadata, not mailbox
// content, so it stays far below this on a small install.

/// Max size of one uploaded backup container. Bigger uploads are
/// refused with 413 before any validation runs.
pub const MAX_BACKUP_UPLOAD_BYTES: usize = 256_000_000;

// --- Labels, custom folders and filters ------------------------------------

/// Max labels one mailbox can define.
pub const MAX_LABELS: i64 = 50;
/// Max custom folders one mailbox can have.
pub const MAX_CUSTOM_FOLDERS: usize = 50;
/// Max length of a custom folder name, in characters.
pub const MAX_FOLDER_NAME_CHARS: usize = 64;
/// Max filter rules per mailbox.
pub const MAX_FILTERS: i64 = 50;
/// Max length of a filter's match text, in characters.
pub const MAX_FILTER_VALUE_CHARS: usize = 200;

#[cfg(test)]
mod tests {
    use super::*;

    /// Values must never drift silently: a retune is a deliberate change
    /// and should update this test in the same commit.
    #[test]
    fn values_are_unchanged() {
        assert_eq!(MAX_RAW_BYTES, 5_000_000);
        assert_eq!(MAX_ATTACHMENT_BYTES, 25_000_000);
        assert_eq!(MAX_PREVIEW_BYTES, 5_000_000);
        assert_eq!(MAX_PREVIEW_TEXT, 2_000_000);
        assert_eq!(MAX_DESTROY_PER_CALL, 500);
        assert_eq!(MAX_THREAD_MESSAGES, 200);
        assert_eq!(MAX_THREAD_FETCH_BATCH, 20);
        assert_eq!(MAX_THREAD_BODY_BYTES, 10_000_000);
        assert_eq!(MAX_DMARC_SCAN_MESSAGES, 100);
        assert_eq!(MAX_DMARC_SCAN_ATTACHMENT_BYTES, 5_000_000);
        assert_eq!(MAX_DMARC_RECORDS_PER_REPORT, 5000);
        assert_eq!(MAX_DMARC_REPORTS_PER_USER, 1000);
        assert_eq!(MAX_CLEAR_KEYWORD_BATCHES, 100);
        assert_eq!(MAX_RECIPIENTS, 50);
        assert_eq!(MAX_SUBJECT, 998);
        assert_eq!(MAX_BODY, 1_000_000);
        assert_eq!(MAX_COMPOSE_HTML_BYTES, 4_000_000);
        assert_eq!(MAX_SIGNATURE_CHARS, 10_000);
        assert_eq!(MAX_HEADER_IDS, 20);
        assert_eq!(MAX_HEADER_ID_LEN, 250);
        assert_eq!(SENDS_PER_HOUR, 100);
        assert_eq!(MAX_COMPOSE_ATTACHMENTS, 5);
        assert_eq!(MAX_COMPOSE_ATTACHMENT_BYTES, 5_000_000);
        assert_eq!(MAX_COMPOSE_ATTACHMENTS_TOTAL_BYTES, 10_000_000);
        assert_eq!(MAX_ATTACHMENT_NAME_CHARS, 255);
        assert_eq!(MAX_COMPOSE_JSON_BYTES, 16_000_000);
        assert_eq!(IP_CREATES_PER_HOUR, 10);
        assert_eq!(ACTIVE_PER_CLIENT, 3);
        assert_eq!(TEMP_INBOX_MESSAGE_LIMIT, 50);
        assert_eq!(MAX_FAILED_LOGINS, 10);
        assert_eq!(MAX_FAILED_LOGINS_PER_IP, 50);
        assert_eq!(MAX_FAILED_LOGINS_PER_IP_PER_MINUTE, 5);
        assert_eq!(MAX_TURNSTILE_ATTEMPTS_PER_IP, 20);
        assert_eq!(MAX_FAILED_TOTP_CODES, 5);
        assert_eq!(TOTP_ENROLL_TTL_MINUTES, 10);
        assert_eq!(MAIL_WATCH_POLL_SECS, 15);
        assert_eq!(MAIL_WATCH_KEEPALIVE_SECS, 30);
        assert_eq!(MAX_READS_PER_WINDOW, 600);
        assert_eq!(READ_WINDOW_MINUTES, 10);
        assert_eq!(DEFAULT_LIST_LIMIT, 50);
        assert_eq!(MAX_LIST_LIMIT, 100);
        assert_eq!(MAX_SEARCH_QUERY_CHARS, 200);
        assert_eq!(MAX_PASSWORD_RESET_BODY_BYTES, 1_024);
        assert_eq!(MAX_TRANSACTIONAL_EMAIL_BODY_BYTES, 80 * 1024);
        assert_eq!(MAX_HTML_BODY_BYTES, 5_000_000);
        assert_eq!(HTML_BODY_TOKEN_TTL_SECS, 120);
        assert_eq!(MAX_PENDING_HTML_BODIES, 512);
        assert_eq!(MAX_PENDING_HTML_BODY_BYTES_TOTAL, 64 * 1024 * 1024);
        assert_eq!(MAX_PENDING_HTML_BODY_BYTES_PER_MAILBOX, 8 * 1024 * 1024);
        assert_eq!(HTML_BODY_IMAGE_GRANT_TTL_SECS, 300);
        assert_eq!(MAX_HTML_BODY_IMAGE_URLS, 200);
        assert_eq!(MAX_HTML_BODY_IMAGE_FETCHES_PER_URL, 5);
        assert_eq!(MAX_HTML_BODY_IMAGE_GRANTS, 512);
        assert_eq!(MAX_HTML_BODY_IMAGE_GRANT_URL_BYTES, 8 * 1024 * 1024);
        assert_eq!(MAX_DIRECTORY_SEARCHES_PER_MINUTE, 60);
        assert_eq!(MAX_IMG_PROXY_FETCHES_PER_MINUTE, 120);
        assert_eq!(MAX_IMG_PROXY_CONCURRENT_PER_USER, 2);
        assert_eq!(MAX_ALIASES_PER_USER, 20);
        assert_eq!(MAX_IMPORT_MESSAGES_PER_JOB, 10_000);
        assert_eq!(MAX_IMPORT_MESSAGE_BYTES, 25_000_000);
        assert_eq!(MAX_IMPORT_TOTAL_BYTES, 500_000_000);
        assert_eq!(MAX_IMPORT_FOLDER_EXISTS, 1_000_000);
        assert_eq!(MAX_IMPORT_FOLDERS, 100);
        assert_eq!(MAX_CONCURRENT_IMPORT_JOBS, 2);
        assert_eq!(MAX_IMPORT_STARTS_PER_HOUR, 5);
        assert_eq!(IMPORT_CONNECT_TIMEOUT_SECS, 15);
        assert_eq!(IMPORT_READ_TIMEOUT_SECS, 120);
        assert_eq!(IMPORT_HEADER_BATCH, 100);
        assert_eq!(MAX_BACKUP_UPLOAD_BYTES, 256_000_000);
    }
}
