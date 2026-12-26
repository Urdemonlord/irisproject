//! Booking pages: a public page where a guest picks a free slot
//! on one calendar (see migration 024). Authenticated handlers
//! manage pages and bookings; two public handlers serve the slug.
//!
//! Access is the same chokepoint as mail and calendar, at the
//! manage level (bug-hunt L3): `owned_mailbox_manage` per
//! handler, so only the personal owner or a shared-mailbox
//! owner manages pages and sees guest bookings. An editor or
//! viewer on the shared mailbox gets 403, a nonmember 404, so a
//! page in a mailbox the user cannot open does not exist for
//! them and guest PII never reaches read or write-only members.
//!
//! A guest has no session, so the public handlers cannot use
//! session credentials. Creating a page therefore mints a
//! dedicated Stalwart app password (365 days) with the creator's
//! session credential and stores it sealed with the server
//! secret alone, the pending-sends pattern. For a shared mailbox
//! the credential is the creating member's own and `account_id`
//! is the group account, exactly like a shared calendar read; if
//! that member later loses the grant, the page stops working
//! until a member recreates it. Deleting the page destroys the
//! app password; a credential no live page owns is recorded in
//! `booking_credential_orphans` (migration 027) and retried by
//! an opportunistic sweep, never dropped unrecorded. PATCH
//! never remints.
//!
//! Timezones are fixed offsets only. Supported: `UTC`,
//! `Asia/Jakarta` (+07), `Asia/Makassar` (+08), `Asia/Jayapura`
//! (+09), and `UTC+HH:MM` / `UTC-HH:MM`. There is no chrono-tz
//! dependency, so DST zones cannot be expressed: a page in a DST
//! zone must use the fixed offset currently in force and be
//! edited when the clocks change. A busy event in an unsupported
//! timezone blocks the widest interval it could occupy under
//! any real UTC offset, and an event the mail layer cannot read
//! at all fails the slot computation closed (no slots offered)
//! instead of being dropped silently.
//!
//! The public slot list never carries event data: busy events
//! only remove slots. Public reads serve a short-TTL per-page
//! slot cache; a booking attempt always recomputes fresh under
//! a per-calendar lock that calendar event mutations also take,
//! so a manual event created through IRIS cannot land between
//! the slot recheck and the booking insert. The booking row is
//! inserted before the calendar event is created, inside a
//! `BEGIN IMMEDIATE` transaction that checks overlap against
//! every confirmed booking on the same calendar (mailbox +
//! calendar, so two pages over one calendar cannot
//! double-book) and the daily caps (per page, per guest email,
//! global); partial unique indexes on page and on
//! calendar are the backstop. A failed event create deletes
//! the row again (or marks it cancelled, freeing the slot); a
//! created event whose id cannot be stored fails the booking
//! the same way, with the event deleted or recorded as
//! pending cleanup, never a success with no cancel handle.
use crate::email_address::valid_compose_address;
use crate::{
    check_read_limit, client_ip, mailbox_creds, owned_mailbox_manage, ApiError, ApiResult,
    AppState, Creds, CurrentUser, S,
};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Timelike, Utc, Weekday};
use iris_auth as auth;
use iris_config::limits::SENDS_PER_HOUR;
use iris_mail::calendar::parse_local;
use iris_mail::{CalendarEvent, CalendarEventInput, Compose, Recurrence};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

const RESERVED_SLUGS: [&str; 9] = [
    "admin", "api", "book", "calendar", "login", "mail", "organize", "temp", "invite",
];
const DURATIONS: [i64; 4] = [15, 30, 45, 60];
const MAX_TITLE_CHARS: usize = 120;
const MAX_GUEST_NAME_CHARS: usize = 100;
const MAX_NOTE_CHARS: usize = 1000;
/// Safety cap only: a valid page (duration >= 15m, at most 91
/// bookable dates, working hours inside one day) can generate
/// at most 91 * 96 = 8736 slots, so this never truncates a
/// real horizon and a far valid slot is never misreported as
/// taken because of the cap.
const MAX_SLOTS: usize = 10_000;
/// Confirmed bookings one page may accept per rolling 24h.
/// Bounds confirmation/notification mail (which draws on the
/// owner's send quota) from an unverified guest. Cancelled
/// bookings do not count toward this cap: counting them let
/// 20 spam bookings that the owner cancelled lock the page
/// for a day. The mail volume of a book/cancel cycle is
/// bounded by the guest and global caps below instead, which
/// do count cancelled bookings.
const MAX_BOOKINGS_PER_PAGE_PER_DAY: i64 = 20;
/// Bookings one guest email may create per rolling 24h,
/// across every page (M1), cancelled ones included: each
/// creation already sent confirmation and notification mail,
/// so freeing the cap slot on cancel let a book/cancel cycle
/// send mail without bound. Plus-address variants
/// (`a+tag@x`) share the base address's cap. Tradeoff: an
/// attacker booking under a victim's address can lock that
/// address out for the rest of the 24h window; the lockout
/// is bounded by this cap and window, and the alternative
/// (counting only live bookings) is unbounded mail.
const MAX_BOOKINGS_PER_GUEST_EMAIL_PER_DAY: i64 = 5;
/// Bookings the whole install may create per rolling 24h
/// (M1), cancelled ones included, for the same mail-volume
/// reason as the guest cap. A backstop above the per-page
/// and per-email caps so distributed attempts across many
/// pages and addresses still cannot flood owners.
const MAX_BOOKINGS_GLOBAL_PER_DAY: i64 = 200;
/// Booking pages one user may own (L4). Each page holds a
/// 365-day app password and a global slug, so creation cannot
/// be unbounded.
const MAX_BOOKING_PAGES_PER_USER: i64 = 10;
/// Public slot cache lifetime per page (M13). Short enough
/// that a manual event or a booking shows up quickly, long
/// enough that anonymous read floods hit memory, not the mail
/// server. Booking attempts never read the cache.
const SLOT_CACHE_TTL: StdDuration = StdDuration::from_secs(30);
/// Cached pages held at once; beyond this the cache is cleared
/// rather than grown by slug enumeration.
const SLOT_CACHE_MAX_PAGES: usize = 512;
const MAX_BOOKINGS_LISTED: i64 = 500;
/// How long a write path waits for the per-calendar lock
/// before answering a retryable 503. The holder's JMAP calls
/// are bounded per request (15s in `JmapClient::new`) and
/// few in sequence, so a wait past this means a hung or
/// flooded calendar; queueing without bound would pile up
/// tasks behind it. No state changes before the lock is
/// held, so refusing is always safe to retry.
const CALENDAR_LOCK_WAIT: StdDuration = StdDuration::from_secs(30);
/// Shorter lock wait for the anonymous public slot read: a
/// guest can retry, and the slot cache makes the retry cheap
/// once the holder has filled it.
const CALENDAR_LOCK_WAIT_PUBLIC_READ: StdDuration = StdDuration::from_secs(10);
/// Overall bound on the busy-event fetch made under the
/// lock. `list_events_detailed` pages through query/get
/// calls, each with its own 15s request timeout, so without
/// an overall bound a large calendar on a slow server could
/// hold the lock for minutes. The fetch is read-only and
/// runs before any write, so cancelling it at the deadline
/// leaves nothing half-done. Mutation calls under the lock
/// keep only the per-request bound: cancelling a create
/// mid-flight could orphan a calendar event or a booking
/// row, which a bounded wait does not.
const BUSY_FETCH_TIMEOUT: StdDuration = StdDuration::from_secs(20);
/// Public booking attempts per IP per hour.
const BOOKING_ATTEMPTS_PER_HOUR: i64 = 10;
/// Public slot-list reads per IP per hour. Each read hits the
/// mail server with the page credential, so the unauthenticated
/// endpoint needs its own cap; it is far above a guest browsing.
const BOOKING_READS_PER_HOUR: i64 = 120;
const DAY_KEYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

fn invalid_page() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "invalid_booking_page")
}

fn invalid_booking() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "invalid_booking")
}

fn slot_taken() -> ApiError {
    ApiError(StatusCode::CONFLICT, "slot_taken")
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not_found")
}

/// One booking page row plus the display fields the contract
/// needs (`owner_name`, mailbox address) joined in at read time.
/// The credential columns never leave this module.
#[derive(Debug, Clone, sqlx::FromRow)]
struct PageRow {
    id: String,
    mailbox_id: String,
    calendar_id: String,
    owner_user_id: String,
    slug: String,
    title: String,
    duration_minutes: i64,
    timezone: String,
    buffer_minutes: i64,
    min_notice_hours: i64,
    max_days_ahead: i64,
    enabled: i64,
    working_hours: String,
    auth_email: String,
    account_id: String,
    credential_id: String,
    credential_sealed: String,
    created_at: String,
    updated_at: String,
    mailbox_email: String,
    owner_name: String,
    /// Display name safe for the public page: mailbox or user
    /// display name, never an email address (L1). Empty when
    /// neither display name is set.
    public_owner_name: String,
}

const PAGE_SELECT: &str = "SELECT bp.id, bp.mailbox_id, bp.calendar_id, bp.owner_user_id, \
    bp.slug, bp.title, bp.duration_minutes, bp.timezone, bp.buffer_minutes, \
    bp.min_notice_hours, bp.max_days_ahead, bp.enabled, bp.working_hours, \
    bp.auth_email, bp.account_id, bp.credential_id, bp.credential_sealed, \
    bp.created_at, bp.updated_at, pm.email_address AS mailbox_email, \
    CASE WHEN pm.display_name <> '' THEN pm.display_name \
         WHEN au.display_name <> '' THEN au.display_name \
         ELSE au.email END AS owner_name, \
    CASE WHEN pm.display_name <> '' THEN pm.display_name \
         WHEN au.display_name <> '' THEN au.display_name \
         ELSE '' END AS public_owner_name \
    FROM booking_pages bp \
    JOIN permanent_mailboxes pm ON pm.id = bp.mailbox_id \
    JOIN app_users au ON au.id = bp.owner_user_id";

impl PageRow {
    fn working_hours_json(&self) -> Value {
        serde_json::from_str(&self.working_hours).unwrap_or_else(|_| json!({}))
    }

    /// The full contract Page JSON (authenticated handlers).
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "mailbox_id": self.mailbox_id,
            "calendar_id": self.calendar_id,
            "slug": self.slug,
            "title": self.title,
            "owner_name": self.owner_name,
            "duration_minutes": self.duration_minutes,
            "timezone": self.timezone,
            "buffer_minutes": self.buffer_minutes,
            "min_notice_hours": self.min_notice_hours,
            "max_days_ahead": self.max_days_ahead,
            "enabled": self.enabled != 0,
            "working_hours": self.working_hours_json(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    /// The public page JSON: only what a guest needs to pick a
    /// slot. No ids, no mailbox address, no working hours, and
    /// no owner email when no display name is set (L1).
    fn to_public_json(&self) -> Value {
        json!({
            "slug": self.slug,
            "title": self.title,
            "owner_name": self.public_owner_name,
            "duration_minutes": self.duration_minutes,
            "timezone": self.timezone,
            "buffer_minutes": self.buffer_minutes,
        })
    }

    /// The stored app-password credential, unsealed with the
    /// server secret. `None` when the seal no longer opens
    /// (secret rotated): the page cannot act until recreated.
    fn creds(&self, s: &AppState) -> Option<Creds> {
        auth::open_server(&s.config.session_secret, &self.credential_sealed).map(|pass| Creds {
            user: self.auth_email.clone(),
            pass,
        })
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct BookingRow {
    id: String,
    guest_name: String,
    guest_email: String,
    note: Option<String>,
    start_utc: String,
    end_utc: String,
    status: String,
    event_id: Option<String>,
    cancel_reason: Option<String>,
    cleanup_event_id: Option<String>,
    created_at: String,
}

impl BookingRow {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "guest_name": self.guest_name,
            "guest_email": self.guest_email,
            "note": self.note.clone().unwrap_or_default(),
            "start_utc": self.start_utc,
            "end_utc": self.end_utc,
            "status": self.status,
            // Owner-only list: the event id is the cleanup
            // handle for a booking cancelled by overlap dedupe
            // or with a pending event cleanup, so it is shown
            // here (never on the public page).
            "event_id": self.event_id,
            "cancel_reason": self.cancel_reason,
            "cleanup_event_id": self.cleanup_event_id,
            "created_at": self.created_at,
        })
    }
}

// ---------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------

/// Slug contract: `^[a-z0-9][a-z0-9-]{2,39}$`, never a reserved
/// word that would shadow an app route.
fn valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    (3..=40).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !RESERVED_SLUGS.contains(&slug)
}

/// Fixed UTC offset in minutes for a supported timezone name.
/// See the module doc: no DST, by design and by dependency.
fn tz_offset_minutes(tz: &str) -> Option<i64> {
    match tz {
        "UTC" => Some(0),
        "Asia/Jakarta" => Some(7 * 60),
        "Asia/Makassar" => Some(8 * 60),
        "Asia/Jayapura" => Some(9 * 60),
        _ => {
            let (sign, rest) = match tz.strip_prefix("UTC+") {
                Some(r) => (1i64, r),
                None => (-1i64, tz.strip_prefix("UTC-")?),
            };
            let (hh, mm) = rest.split_once(':')?;
            // Digits only: a signed component (`UTC+-1:00`) must
            // not parse into a negative offset part.
            if hh.len() != 2
                || mm.len() != 2
                || !hh.bytes().all(|b| b.is_ascii_digit())
                || !mm.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let hh: i64 = hh.parse().ok()?;
            let mm: i64 = mm.parse().ok()?;
            if hh > 14 || mm > 59 || (hh == 14 && mm != 0) {
                return None;
            }
            Some(sign * (hh * 60 + mm))
        }
    }
}

/// `HH:MM` to minutes after midnight, `00:00` to `23:59` (the
/// web time inputs cannot express `24:00`, so the API does not
/// accept it either).
fn parse_hhmm(s: &str) -> Option<i64> {
    let (hh, mm) = s.split_once(':')?;
    // Digits only: `-1:00` and `+9:00` are not times. A signed
    // hour once flowed into slot computation and panicked the
    // public endpoint.
    if hh.len() != 2
        || mm.len() != 2
        || !hh.bytes().all(|b| b.is_ascii_digit())
        || !mm.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hh: i64 = hh.parse().ok()?;
    let mm: i64 = mm.parse().ok()?;
    if mm > 59 || hh > 23 {
        return None;
    }
    Some(hh * 60 + mm)
}

/// Working hours as validated minutes: day key -> (open, close).
type WorkingHours = BTreeMap<&'static str, Option<(i64, i64)>>;

/// Validate the working-hours object and normalize it to all
/// seven day keys. Unknown keys, malformed ranges, and a week
/// with no open day are all refused.
fn validate_working_hours(v: &Value) -> Result<WorkingHours, ApiError> {
    let obj = v.as_object().ok_or_else(invalid_page)?;
    if obj.keys().any(|k| !DAY_KEYS.contains(&k.as_str())) {
        return Err(invalid_page());
    }
    let mut out = WorkingHours::new();
    let mut any_open = false;
    for day in DAY_KEYS {
        let entry = obj.get(day).cloned().unwrap_or(Value::Null);
        let range = match entry {
            Value::Null => None,
            Value::Array(items) if items.len() == 2 => {
                let start = items[0].as_str().and_then(parse_hhmm);
                let end = items[1].as_str().and_then(parse_hhmm);
                match (start, end) {
                    (Some(s), Some(e)) if s < e => {
                        any_open = true;
                        Some((s, e))
                    }
                    _ => return Err(invalid_page()),
                }
            }
            _ => return Err(invalid_page()),
        };
        out.insert(day, range);
    }
    if !any_open {
        return Err(invalid_page());
    }
    Ok(out)
}

fn working_hours_to_json(hours: &WorkingHours) -> Value {
    let mut obj = serde_json::Map::new();
    for day in DAY_KEYS {
        let value = match hours.get(day).copied().flatten() {
            Some((s, e)) => json!([
                format!("{:02}:{:02}", s / 60, s % 60),
                format!("{:02}:{:02}", e / 60, e % 60)
            ]),
            None => Value::Null,
        };
        obj.insert(day.to_string(), value);
    }
    Value::Object(obj)
}

fn working_hours_from_stored(text: &str) -> WorkingHours {
    let value: Value = serde_json::from_str(text).unwrap_or_else(|_| json!({}));
    // Stored rows passed validation on the way in; a row that no
    // longer parses yields an empty week and therefore no slots,
    // never a panic on the public path.
    validate_working_hours(&value).unwrap_or_default()
}

/// The validated page fields shared by create and patch.
struct PageFields {
    slug: String,
    title: String,
    duration_minutes: i64,
    timezone: String,
    buffer_minutes: i64,
    min_notice_hours: i64,
    max_days_ahead: i64,
    enabled: bool,
    working_hours: WorkingHours,
}

#[allow(clippy::too_many_arguments)]
fn validate_fields(
    slug: &str,
    title: &str,
    duration_minutes: i64,
    timezone: &str,
    buffer_minutes: i64,
    min_notice_hours: i64,
    max_days_ahead: i64,
    enabled: bool,
    working_hours: &Value,
) -> Result<PageFields, ApiError> {
    let slug = slug.trim().to_string();
    if !valid_slug(&slug) {
        return Err(invalid_page());
    }
    let title = title.trim().to_string();
    if title.is_empty()
        || title.chars().count() > MAX_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(invalid_page());
    }
    if !DURATIONS.contains(&duration_minutes) {
        return Err(invalid_page());
    }
    let timezone = timezone.trim().to_string();
    if tz_offset_minutes(&timezone).is_none() {
        return Err(invalid_page());
    }
    if !(0..=120).contains(&buffer_minutes)
        || !(0..=720).contains(&min_notice_hours)
        || !(1..=90).contains(&max_days_ahead)
    {
        return Err(invalid_page());
    }
    Ok(PageFields {
        slug,
        title,
        duration_minutes,
        timezone,
        buffer_minutes,
        min_notice_hours,
        max_days_ahead,
        enabled,
        working_hours: validate_working_hours(working_hours)?,
    })
}

// ---------------------------------------------------------------------
// Slot computation
// ---------------------------------------------------------------------

fn day_key(date: NaiveDate) -> &'static str {
    match date.weekday() {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    }
}

fn fmt_utc(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn parse_utc(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// A busy interval in UTC: start, end.
type BusyInterval = (DateTime<Utc>, DateTime<Utc>);

/// One busy interval in UTC, from a calendar event. Timed events
/// convert from their own timezone when it is supported; a
/// floating event (empty timezone) reads in the page timezone.
/// A timed event in an unsupported timezone cannot be placed
/// exactly without a tz database, so it blocks the widest
/// interval it could occupy under any real UTC offset (UTC-12
/// to UTC+14): fail closed for the slots around it, never a
/// guessed instant that double-books (M2). An all-day event
/// blocks its day(s) in the page timezone: from its start date
/// to its end date (exclusive at midnight), at least one day.
/// `Err(())` means the event cannot be read at all; the caller
/// fails the whole slot computation closed. `Ok(None)` is a
/// readable zero-length timed event, which blocks nothing.
fn event_busy(ev: &CalendarEvent, page_offset: i64) -> Result<Option<BusyInterval>, ()> {
    let start = parse_local(&ev.start).ok_or(())?;
    let end = parse_local(&ev.end).ok_or(())?;
    if ev.all_day {
        let start_date = start.date();
        let end_exclusive =
            if end.time().num_seconds_from_midnight() == 0 && end.date() > start_date {
                end.date()
            } else {
                end.date().succ_opt().ok_or(())?
            };
        let to_utc = |d: NaiveDate| {
            let local = d.and_hms_opt(0, 0, 0)?;
            Some(DateTime::from_naive_utc_and_offset(
                local - Duration::minutes(page_offset),
                Utc,
            ))
        };
        let (s, e) = (
            to_utc(start_date).ok_or(())?,
            to_utc(end_exclusive).ok_or(())?,
        );
        return Ok((e > s).then_some((s, e)));
    }
    if end <= start {
        return Ok(None);
    }
    let to_utc = |t: NaiveDateTime, offset: i64| {
        DateTime::from_naive_utc_and_offset(t - Duration::minutes(offset), Utc)
    };
    if ev.timezone.is_empty() {
        return Ok(Some((to_utc(start, page_offset), to_utc(end, page_offset))));
    }
    match tz_offset_minutes(&ev.timezone) {
        Some(offset) => Ok(Some((to_utc(start, offset), to_utc(end, offset)))),
        // Unknown offset in [-12h, +14h]: the earliest the event
        // can start is wall time minus 14h, the latest it can
        // end is wall time plus 12h. Block that whole span.
        None => Ok(Some((to_utc(start, 14 * 60), to_utc(end, -12 * 60)))),
    }
}

/// Busy intervals for a fetched event list, fail closed: one
/// unreadable event (`skipped` from the mail layer, or an
/// unparseable start/end) fails the whole computation, because
/// its true interval is unknown and offering slots around a
/// guess double-books the owner (M2).
fn busy_intervals(
    events: &[CalendarEvent],
    skipped: usize,
    page_offset: i64,
) -> Result<Vec<BusyInterval>, ApiError> {
    if skipped > 0 {
        tracing::warn!("booking busy check: {skipped} unreadable calendar events, failing closed");
        return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"));
    }
    let mut busy = Vec::with_capacity(events.len());
    for ev in events {
        match event_busy(ev, page_offset) {
            Ok(Some(interval)) => busy.push(interval),
            Ok(None) => {}
            Err(()) => {
                tracing::warn!("booking busy check: unreadable event times, failing closed");
                return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"));
            }
        }
    }
    Ok(busy)
}

/// Free slot starts in UTC, ascending, capped at `MAX_SLOTS`.
/// Slots step by duration + buffer from opening time, must end
/// by closing time, start at or after `now + min_notice`, and
/// fall on a page-local date at most `max_days_ahead` after
/// today (page-local). Busy intervals block with the buffer
/// applied on both sides; confirmed bookings are passed in as
/// busy intervals by the caller.
#[allow(clippy::too_many_arguments)]
fn compute_slots(
    timezone: &str,
    duration_minutes: i64,
    buffer_minutes: i64,
    min_notice_hours: i64,
    max_days_ahead: i64,
    hours: &WorkingHours,
    busy: &[BusyInterval],
    now: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
    let Some(offset) = tz_offset_minutes(timezone) else {
        return Vec::new();
    };
    // Stored rows passed validation, but a corrupt row must
    // yield no slots, never a panic or an endless loop on the
    // public path (zero/negative step, absurd horizon).
    if !DURATIONS.contains(&duration_minutes)
        || !(0..=120).contains(&buffer_minutes)
        || !(0..=720).contains(&min_notice_hours)
        || !(0..=90).contains(&max_days_ahead)
    {
        return Vec::new();
    }
    let earliest = now + Duration::hours(min_notice_hours);
    let today_local = (now + Duration::minutes(offset)).date_naive();
    let duration = Duration::minutes(duration_minutes);
    let buffer = Duration::minutes(buffer_minutes);
    let mut slots = Vec::new();
    for day_offset in 0..=max_days_ahead {
        let Some(date) = today_local.checked_add_signed(Duration::days(day_offset)) else {
            break;
        };
        let Some(Some((open, close))) = hours.get(day_key(date)).copied() else {
            continue;
        };
        // Corrupt stored hours (negative, past midnight) close
        // the day instead of panicking.
        if !(0..=24 * 60).contains(&open) || !(0..=24 * 60).contains(&close) || open >= close {
            continue;
        }
        let mut cursor = open;
        while cursor + duration_minutes <= close {
            let Some(local) = date.and_hms_opt((cursor / 60) as u32, (cursor % 60) as u32, 0)
            else {
                break;
            };
            let start = DateTime::from_naive_utc_and_offset(local - Duration::minutes(offset), Utc);
            let end = start + duration;
            let blocked = busy
                .iter()
                .any(|(bs, be)| start < *be + buffer && *bs - buffer < end);
            if start >= earliest && !blocked {
                slots.push(start);
                if slots.len() >= MAX_SLOTS {
                    return slots;
                }
            }
            cursor += duration_minutes + buffer_minutes;
        }
    }
    slots
}

/// Local window bounds for the busy-event query, in page-local
/// time: today at midnight through the last bookable day's end,
/// padded a day on both sides so an event in another timezone
/// that overlaps the window is still returned. The exact busy
/// math happens in UTC afterwards.
fn busy_window(page: &PageRow, now: DateTime<Utc>) -> (String, String) {
    let offset = tz_offset_minutes(&page.timezone).unwrap_or(0);
    let today_local = (now + Duration::minutes(offset)).date_naive();
    let after = today_local
        .checked_sub_signed(Duration::days(1))
        .unwrap_or(today_local);
    let horizon = page.max_days_ahead.clamp(1, 90);
    let before = today_local
        .checked_add_signed(Duration::days(horizon + 2))
        .unwrap_or(today_local);
    (
        format!("{}T00:00:00", after.format("%Y-%m-%d")),
        format!("{}T00:00:00", before.format("%Y-%m-%d")),
    )
}

/// Free slots for a page right now: busy calendar events
/// (recurrences expanded by the server) plus confirmed bookings
/// remove slots. Event titles and details never leave this
/// function; only the surviving instants do.
async fn free_slots(s: &AppState, page: &PageRow) -> Result<Vec<DateTime<Utc>>, ApiError> {
    let creds = page
        .creds(s)
        .ok_or(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"))?;
    let now = Utc::now();
    let (after, before) = busy_window(page, now);
    let fetched = s
        .jmap
        .list_events_detailed(
            &creds.user,
            &creds.pass,
            &page.account_id,
            &page.calendar_id,
            Some(&after),
            Some(&before),
            // Bounds are page-local; name the zone when it is an
            // IANA name the server understands. Fixed-offset
            // pages keep the server default and rely on the
            // padded window plus exact UTC busy math.
            (!page.timezone.starts_with("UTC+") && !page.timezone.starts_with("UTC-"))
                .then_some(page.timezone.as_str()),
        )
        .await
        .map_err(|e| {
            // An expired or revoked page credential is a server
            // problem for the guest, never a 401: they have no
            // session to renew.
            tracing::warn!("booking busy-event fetch failed: {e}");
            ApiError(StatusCode::BAD_GATEWAY, "mail_server_error")
        })?;
    let offset = tz_offset_minutes(&page.timezone).unwrap_or(0);
    let events: Vec<CalendarEvent> = fetched.events.into_iter().map(|d| d.event).collect();
    let mut busy = busy_intervals(&events, fetched.skipped, offset)?;
    // Confirmed bookings on the whole calendar, not just this
    // page: a second page over the same calendar blocks the
    // same instants.
    let booked: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT b.start_utc, b.end_utc, bp.buffer_minutes FROM bookings b \
         JOIN booking_pages bp ON bp.id = b.page_id \
         WHERE b.mailbox_id = ? AND b.calendar_id = ? \
           AND b.status = 'confirmed' AND b.end_utc > ?",
    )
    .bind(&page.mailbox_id)
    .bind(&page.calendar_id)
    .bind(fmt_utc(now - Duration::days(1)))
    .fetch_all(&s.pool)
    .await?;
    for (start, end, other_buffer) in booked {
        if let (Some(start), Some(end)) = (parse_utc(&start), parse_utc(&end)) {
            // `compute_slots` applies this page's buffer around
            // busy intervals; widen by any extra buffer the
            // booked page requires so a slot inside that buffer
            // is not offered here and then refused at insert.
            let extra = Duration::minutes((other_buffer - page.buffer_minutes).max(0));
            busy.push((start - extra, end + extra));
        }
    }
    Ok(compute_slots(
        &page.timezone,
        page.duration_minutes,
        page.buffer_minutes,
        page.min_notice_hours,
        page.max_days_ahead,
        &working_hours_from_stored(&page.working_hours),
        &busy,
        now,
    ))
}

// ---------------------------------------------------------------------
// Per-calendar lock and public slot cache (M2, M13)
// ---------------------------------------------------------------------

/// Process-local locks keyed by mailbox + calendar. One process
/// serves this API (the organize-lock reasoning in `AppState`),
/// so a mutex map is enough to serialize the booking recheck
/// and insert against manual calendar event mutations made
/// through IRIS, which take the same lock. Events created by
/// external calendar clients cannot take it; the fresh recheck
/// under the lock narrows that window to the event create
/// itself. A static, not `AppState` fields: every test module
/// builds its own `AppState`, and the lock identity is the
/// calendar, not the state instance.
///
/// Idle entries are evicted when the last guard drops (the
/// credential-lock pattern in `apply.rs`), so a calendar id
/// taken from a request path cannot plant registry entries
/// without bound. Acquisition is time-bounded
/// (`CALENDAR_LOCK_WAIT`): the holder runs JMAP calls bounded
/// per request (15s in `JmapClient::new`) with the busy fetch
/// bounded overall (`BUSY_FETCH_TIMEOUT`), and a waiter past
/// the bound gets a retryable 503 instead of queueing without
/// limit behind a hung calendar.
#[derive(Default)]
struct BookingLocks {
    inner: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl BookingLocks {
    fn lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Remove `key` when only the map and the dropping guard
    /// hold the lock: no waiter has cloned it. A waiter keeps
    /// the count above two and its own drop removes the entry
    /// instead. The map lock makes check-and-remove atomic
    /// against a new caller cloning the entry.
    fn evict_on_guard_drop(&self, key: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = map.get(key) {
            if Arc::strong_count(lock) <= 2 {
                map.remove(key);
            }
        }
    }

    /// Remove `key` when only the map holds the lock. Used by
    /// a waiter that timed out: its clone is already gone, and
    /// a count of one means the holder also released, so no
    /// later drop would evict the entry. A count above one
    /// means a holder or waiter still owns it; evicting then
    /// would let a new caller mint a second mutex for the
    /// same calendar and break mutual exclusion.
    fn evict_if_idle(&self, key: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lock) = map.get(key) {
            if Arc::strong_count(lock) == 1 {
                map.remove(key);
            }
        }
    }
}

static BOOKING_LOCKS: std::sync::OnceLock<BookingLocks> = std::sync::OnceLock::new();

fn booking_locks() -> &'static BookingLocks {
    BOOKING_LOCKS.get_or_init(BookingLocks::default)
}

/// Held per-calendar lock; dropping it evicts the registry
/// entry when nobody is waiting on it.
pub(crate) struct CalendarLockGuard {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    key: String,
}

impl Drop for CalendarLockGuard {
    fn drop(&mut self) {
        booking_locks().evict_on_guard_drop(&self.key);
    }
}

/// Take the per-calendar booking lock, waiting at most
/// `wait`. `None` means the wait expired; nothing was
/// changed, so the caller answers a retryable 503. Hold the
/// guard across the slot recheck, the booking insert, and
/// the calendar event create (booking path), or across the
/// event mutation itself (calendar handlers). Never hold it
/// across mail sends.
async fn calendar_lock_wait(
    mailbox_id: &str,
    calendar_id: &str,
    wait: StdDuration,
) -> Option<CalendarLockGuard> {
    let key = format!("{mailbox_id}|{calendar_id}");
    let lock = booking_locks().lock_for(&key);
    match tokio::time::timeout(wait, lock.lock_owned()).await {
        Ok(guard) => Some(CalendarLockGuard { _guard: guard, key }),
        Err(_) => {
            booking_locks().evict_if_idle(&key);
            None
        }
    }
}

/// Write-path lock acquisition: bounded wait, retryable 503
/// on expiry.
pub(crate) async fn calendar_lock(
    mailbox_id: &str,
    calendar_id: &str,
) -> Result<CalendarLockGuard, ApiError> {
    calendar_lock_wait(mailbox_id, calendar_id, CALENDAR_LOCK_WAIT)
        .await
        .ok_or_else(calendar_busy)
}

fn calendar_busy() -> ApiError {
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "mail_server_unavailable")
}

#[cfg(test)]
fn calendar_lock_registered(mailbox_id: &str, calendar_id: &str) -> bool {
    booking_locks()
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&format!("{mailbox_id}|{calendar_id}"))
}

struct CachedSlots {
    page_updated_at: String,
    fetched_at: Instant,
    slots: Vec<String>,
}

/// Short-TTL slot cache for the public page read (M13), keyed
/// by page id and fenced on the page `updated_at`, so an edit
/// never serves the old page shape. Mutations that change
/// availability (booking create/cancel, page edit/delete,
/// calendar event mutation) clear it; the TTL bounds how long
/// an external calendar change can stay invisible.
#[derive(Default)]
struct SlotCache {
    inner: Mutex<HashMap<String, CachedSlots>>,
}

impl SlotCache {
    fn get(&self, page: &PageRow, now: Instant) -> Option<Vec<String>> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(&page.id)?;
        if entry.page_updated_at != page.updated_at
            || now.duration_since(entry.fetched_at) >= SLOT_CACHE_TTL
        {
            return None;
        }
        Some(entry.slots.clone())
    }

    fn put(&self, page: &PageRow, slots: Vec<String>, now: Instant) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= SLOT_CACHE_MAX_PAGES && !map.contains_key(&page.id) {
            map.clear();
        }
        map.insert(
            page.id.clone(),
            CachedSlots {
                page_updated_at: page.updated_at.clone(),
                fetched_at: now,
                slots,
            },
        );
    }

    fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

static SLOT_CACHE: std::sync::OnceLock<SlotCache> = std::sync::OnceLock::new();

fn slot_cache() -> &'static SlotCache {
    SLOT_CACHE.get_or_init(SlotCache::default)
}

/// Drop every cached slot list. Called after any mutation that
/// changes availability; the cache is small and repopulates on
/// the next public read.
pub(crate) fn invalidate_slot_cache() {
    slot_cache().clear();
}

/// `free_slots` under the overall busy-fetch bound, for call
/// sites holding the per-calendar lock. Read-only and before
/// any write, so a deadline expiry is a retryable 503 with
/// nothing half-done.
async fn free_slots_bounded(s: &AppState, page: &PageRow) -> Result<Vec<DateTime<Utc>>, ApiError> {
    match tokio::time::timeout(BUSY_FETCH_TIMEOUT, free_slots(s, page)).await {
        Ok(slots) => slots,
        Err(_) => {
            tracing::warn!("booking busy-event fetch timed out under the calendar lock");
            Err(calendar_busy())
        }
    }
}

/// Free slots for the public read: cache hit within the TTL,
/// otherwise one fresh computation under the per-calendar lock
/// (double-checked, so a read flood on a cold cache makes one
/// mail-server query, not one per reader). The anonymous read
/// waits only `CALENDAR_LOCK_WAIT_PUBLIC_READ` for the lock
/// and then answers a retryable 503, so readers cannot queue
/// without bound behind a hung calendar. Booking attempts do
/// not use this; they recompute fresh under the lock.
async fn cached_free_slots(s: &AppState, page: &PageRow) -> Result<Vec<String>, ApiError> {
    if let Some(slots) = slot_cache().get(page, Instant::now()) {
        return Ok(slots);
    }
    let _guard = calendar_lock_wait(
        &page.mailbox_id,
        &page.calendar_id,
        CALENDAR_LOCK_WAIT_PUBLIC_READ,
    )
    .await
    .ok_or_else(calendar_busy)?;
    if let Some(slots) = slot_cache().get(page, Instant::now()) {
        return Ok(slots);
    }
    let slots: Vec<String> = free_slots_bounded(s, page)
        .await?
        .into_iter()
        .map(fmt_utc)
        .collect();
    slot_cache().put(page, slots.clone(), Instant::now());
    Ok(slots)
}

// ---------------------------------------------------------------------
// Authenticated handlers
// ---------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(crate) struct CreatePageBody {
    #[serde(default)]
    mailbox_id: String,
    #[serde(default)]
    calendar_id: String,
    #[serde(default)]
    slug: String,
    #[serde(default)]
    title: String,
    #[serde(default = "default_duration")]
    duration_minutes: i64,
    #[serde(default = "default_timezone")]
    timezone: String,
    #[serde(default)]
    buffer_minutes: i64,
    #[serde(default)]
    min_notice_hours: i64,
    #[serde(default = "default_max_days")]
    max_days_ahead: i64,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    working_hours: Value,
}

/// PATCH accepts the create fields minus mailbox/calendar, each
/// optional: omitted fields keep their stored value, so a full
/// object and a partial edit both work.
#[derive(Deserialize, Default)]
pub(crate) struct PatchPageBody {
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    duration_minutes: Option<i64>,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    buffer_minutes: Option<i64>,
    #[serde(default)]
    min_notice_hours: Option<i64>,
    #[serde(default)]
    max_days_ahead: Option<i64>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    working_hours: Option<Value>,
}

fn default_duration() -> i64 {
    30
}
fn default_timezone() -> String {
    "UTC".to_string()
}
fn default_max_days() -> i64 {
    30
}
fn default_enabled() -> bool {
    true
}

async fn load_page(s: &AppState, page_id: &str) -> Result<Option<PageRow>, ApiError> {
    Ok(
        sqlx::query_as::<_, PageRow>(&format!("{PAGE_SELECT} WHERE bp.id = ?"))
            .bind(page_id)
            .fetch_optional(&s.pool)
            .await?,
    )
}

/// Load a page and run the mailbox manage chokepoint: a page in
/// a mailbox the user cannot open is a 404, same as a missing
/// page, so existence never leaks to nonmembers. An editor or
/// viewer on a shared mailbox gets 403: booking pages and guest
/// bookings are owner-only (bug-hunt L3). Every authenticated
/// page handler (update, delete, list bookings, cancel booking)
/// goes through here.
async fn accessible_page(
    s: &AppState,
    u: &CurrentUser,
    page_id: &str,
) -> Result<PageRow, ApiError> {
    let page = load_page(s, page_id).await?.ok_or_else(not_found)?;
    owned_mailbox_manage(s, u, &page.mailbox_id).await?;
    Ok(page)
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(|db| db.is_unique_violation())
}

async fn audit_booking(
    s: &AppState,
    actor: Option<(&str, &str)>,
    action: &str,
    page: &PageRow,
    booking_id: Option<&str>,
    ip: Option<&str>,
) {
    // Ids only: never the guest name, email, or note.
    let (user_id, email) = match actor {
        Some((id, email)) => (Some(id), email),
        None => (None, ""),
    };
    crate::audit::record(
        &s.pool,
        user_id,
        email,
        action,
        Some(if booking_id.is_some() {
            "booking"
        } else {
            "booking_page"
        }),
        Some(booking_id.unwrap_or(&page.id)),
        json!({
            "page_id": page.id,
            "mailbox_id": page.mailbox_id,
            "calendar_id": page.calendar_id,
            "booking_id": booking_id,
        }),
        ip,
    )
    .await;
}

/// Record a minted app password that no live page row owns
/// (finding 2). Idempotent per credential: re-recording
/// updates the reason and keeps the original creation time,
/// so the sweep age gate measures from first orphaning.
async fn record_credential_orphan(
    pool: &sqlx::SqlitePool,
    auth_email: &str,
    credential_id: &str,
    credential_sealed: &str,
    reason: &str,
    now: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO booking_credential_orphans \
         (id, auth_email, credential_id, credential_sealed, reason, created_at) \
         VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT(credential_id) DO UPDATE SET \
           auth_email = excluded.auth_email, \
           credential_sealed = excluded.credential_sealed, \
           reason = excluded.reason",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(auth_email)
    .bind(credential_id)
    .bind(credential_sealed)
    .bind(reason)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Orphans due a destroy retry: `pending_create` rows wait an
/// hour from creation (a create still in flight owns its
/// credential; the NOT EXISTS guard also spares any
/// credential a live page now owns, e.g. when removing the
/// orphan record after a successful create failed). Every
/// reason then waits five minutes from the last attempt, not
/// from creation, so a failing destroy is not retried on
/// every page list. `last_attempt_at` rides along so the
/// claim below can compare-and-swap on it.
async fn due_credential_orphans(
    pool: &sqlx::SqlitePool,
    pending_before: &str,
    failed_before: &str,
    limit: i64,
) -> Result<Vec<(String, String, String, String, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT o.id, o.auth_email, o.credential_id, o.credential_sealed, \
                o.last_attempt_at \
         FROM booking_credential_orphans o \
         WHERE NOT EXISTS (SELECT 1 FROM booking_pages bp \
                           WHERE bp.credential_id = o.credential_id) \
           AND (o.last_attempt_at IS NULL OR o.last_attempt_at < ?) \
           AND ((o.reason = 'pending_create' AND o.created_at < ?) \
                OR (o.reason <> 'pending_create' \
                    AND (o.last_attempt_at IS NOT NULL \
                         OR o.created_at < ?))) \
         ORDER BY o.created_at, o.id LIMIT ?",
    )
    .bind(failed_before)
    .bind(pending_before)
    .bind(failed_before)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Atomically claim one due orphan for a destroy attempt:
/// stamp `last_attempt_at` (and count the attempt) only if
/// it still holds the value the due query read, and only
/// while no live page owns the credential. Two concurrent
/// sweeps read the same due row, but one claim wins; the
/// loser skips it. The stamp also fences the post-destroy
/// delete, so a slow sweep cannot delete a record a newer
/// claim now owns. `false` means another sweep owns it.
async fn claim_credential_orphan(
    pool: &sqlx::SqlitePool,
    id: &str,
    credential_id: &str,
    expected_last_attempt_at: Option<&str>,
    claim_at: &str,
) -> Result<bool, sqlx::Error> {
    let claimed = sqlx::query(
        "UPDATE booking_credential_orphans \
         SET attempts = attempts + 1, last_attempt_at = ? \
         WHERE id = ? \
           AND ((last_attempt_at IS NULL AND ? IS NULL) \
                OR last_attempt_at = ?) \
           AND NOT EXISTS (SELECT 1 FROM booking_pages bp \
                           WHERE bp.credential_id = ?)",
    )
    .bind(claim_at)
    .bind(id)
    .bind(expected_last_attempt_at)
    .bind(expected_last_attempt_at)
    .bind(credential_id)
    .execute(pool)
    .await?;
    Ok(claimed.rows_affected() == 1)
}

/// Best-effort cleanup path for orphaned booking credentials:
/// claim each due row, retry the destroy with the credential
/// itself, delete the record on success (or already-gone).
/// The claim already counted the attempt and stamped
/// `last_attempt_at`, so a failure needs no further write:
/// the five-minute gate runs from the claim. Called
/// opportunistically from the page handlers; never fails
/// the request that triggered it.
async fn sweep_credential_orphans(s: &AppState) {
    let now = Utc::now();
    let due = due_credential_orphans(
        &s.pool,
        &fmt_utc(now - Duration::hours(1)),
        &fmt_utc(now - Duration::minutes(5)),
        10,
    )
    .await;
    let due = match due {
        Ok(due) => due,
        Err(e) => {
            tracing::warn!("booking credential orphan sweep query failed: {e}");
            return;
        }
    };
    for (id, auth_email, credential_id, sealed, last_attempt_at) in due {
        let claim_at = auth::now();
        match claim_credential_orphan(
            &s.pool,
            &id,
            &credential_id,
            last_attempt_at.as_deref(),
            &claim_at,
        )
        .await
        {
            Ok(true) => {}
            // Another sweep claimed it first, or a live page
            // owns the credential now: not ours to destroy.
            Ok(false) => continue,
            Err(e) => {
                tracing::warn!("booking credential orphan {credential_id} claim failed: {e}");
                continue;
            }
        }
        let destroyed = match auth::open_server(&s.config.session_secret, &sealed) {
            Some(secret) => {
                match s
                    .jmap
                    .destroy_app_password(&auth_email, &secret, &credential_id)
                    .await
                {
                    Ok(()) | Err(iris_mail::MailError::NotFound) => true,
                    Err(e) => {
                        tracing::warn!(
                            "booking credential orphan {credential_id} destroy retry failed: {e}"
                        );
                        false
                    }
                }
            }
            None => {
                tracing::warn!(
                    "booking credential orphan {credential_id} seal does not open; kept for manual cleanup"
                );
                false
            }
        };
        if destroyed {
            // Fenced on the claim stamp: if a newer claim took
            // over during a slow destroy, that claim owns the
            // record and its own destroy settles it.
            let result = sqlx::query(
                "DELETE FROM booking_credential_orphans \
                 WHERE id = ? AND last_attempt_at = ?",
            )
            .bind(&id)
            .bind(&claim_at)
            .execute(&s.pool)
            .await;
            if let Err(e) = result {
                tracing::warn!(
                    "booking credential orphan {credential_id} record delete failed: {e}"
                );
            }
        }
    }
}

/// GET /api/v1/booking/pages: pages in every mailbox the user
/// owns (own personal plus shared mailboxes where the grant is
/// owner). Editor and viewer grants do not list pages.
pub(crate) async fn list_pages(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    check_read_limit(&s, &u).await?;
    sweep_credential_orphans(&s).await;
    let pages: Vec<PageRow> = sqlx::query_as(&format!(
        "{PAGE_SELECT} \
         WHERE pm.status = 'active' \
           AND (pm.user_id = ? \
                OR EXISTS (SELECT 1 FROM mailbox_access ma \
                           WHERE ma.mailbox_id = pm.id AND ma.user_id = ? \
                             AND ma.access_role IN ('owner', 'manager'))) \
         ORDER BY bp.created_at, bp.id"
    ))
    .bind(&u.user_id)
    .bind(&u.user_id)
    .fetch_all(&s.pool)
    .await?;
    let pages: Vec<Value> = pages.iter().map(PageRow::to_json).collect();
    Ok(Json(json!({ "pages": pages })).into_response())
}

/// Destroy a minted page credential whose page row never
/// landed, keeping the orphan record until a destroy succeeds
/// so the sweep retries instead of the credential living out
/// its 365 days unrecorded.
async fn destroy_unlanded_credential(
    s: &AppState,
    auth_email: &str,
    secret: &str,
    credential_id: &str,
    sealed: &str,
) {
    match s
        .jmap
        .destroy_app_password(auth_email, secret, credential_id)
        .await
    {
        Ok(()) | Err(iris_mail::MailError::NotFound) => {
            if let Err(e) =
                sqlx::query("DELETE FROM booking_credential_orphans WHERE credential_id = ?")
                    .bind(credential_id)
                    .execute(&s.pool)
                    .await
            {
                tracing::warn!("booking credential orphan record delete failed: {e}");
            }
        }
        Err(e) => {
            tracing::warn!(
                "booking app password destroy after failed insert failed, orphan recorded for sweep: {e}"
            );
            if let Err(e) = record_credential_orphan(
                &s.pool,
                auth_email,
                credential_id,
                sealed,
                "destroy_failed",
                &auth::now(),
            )
            .await
            {
                tracing::error!("booking credential {credential_id} orphan re-record failed: {e}");
            }
        }
    }
}

/// Page insert with the per-user cap (L4) inside the statement:
/// the row lands only while the owner is below the cap, so
/// concurrent creates cannot both pass a count check. Zero
/// rows affected means the cap refused it. Parameters: the 19
/// page columns, then owner user id again and the cap.
const PAGE_INSERT_SQL: &str = "INSERT INTO booking_pages \
     (id, mailbox_id, calendar_id, owner_user_id, slug, title, duration_minutes, \
      timezone, buffer_minutes, min_notice_hours, max_days_ahead, enabled, \
      working_hours, auth_email, account_id, credential_id, credential_sealed, \
      created_at, updated_at) \
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? \
     WHERE (SELECT COUNT(*) FROM booking_pages WHERE owner_user_id = ?) < ?";

/// POST /api/v1/booking/pages: validate, mint the page's app
/// password with the session credential, store it sealed.
pub(crate) async fn create_page(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Json(b): Json<CreatePageBody>,
) -> ApiResult {
    let mb = owned_mailbox_manage(&s, &u, &b.mailbox_id).await?;
    // Shared: the member's own login opens the group account.
    // Personal: that mailbox's session credential, locked -> 403.
    let creds = if mb.is_shared() {
        u.creds.clone()
    } else {
        mailbox_creds(&u, &b.mailbox_id)?.clone()
    };
    let fields = validate_fields(
        &b.slug,
        &b.title,
        b.duration_minutes,
        &b.timezone,
        b.buffer_minutes,
        b.min_notice_hours,
        b.max_days_ahead,
        b.enabled,
        &b.working_hours,
    )?;
    let calendar_id = b.calendar_id.trim().to_string();
    if calendar_id.is_empty() || calendar_id.chars().count() > 200 {
        return Err(invalid_page());
    }
    // The calendar must exist in the account, or the public page
    // would serve slots against nothing.
    let calendars = s
        .jmap
        .list_calendars(&creds.user, &creds.pass, &mb.account_id)
        .await?;
    if !calendars.iter().any(|c| c.id == calendar_id) {
        return Err(invalid_page());
    }
    // Cheap per-user page cap pre-check (L4) so a refused
    // create does not mint an app password; the insert
    // statement rechecks it atomically.
    let owned_pages: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM booking_pages WHERE owner_user_id = ?")
            .bind(&u.user_id)
            .fetch_one(&s.pool)
            .await?;
    if owned_pages >= MAX_BOOKING_PAGES_PER_USER {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "booking_page_limit",
        ));
    }
    // Cheap slug pre-check so a taken slug does not mint (and
    // then destroy) an app password; the UNIQUE constraint is
    // still the race guard on insert.
    let taken: Option<String> = sqlx::query_scalar("SELECT id FROM booking_pages WHERE slug = ?")
        .bind(&fields.slug)
        .fetch_optional(&s.pool)
        .await?;
    if taken.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "slug_taken"));
    }
    let expiry = Utc::now() + Duration::days(365);
    let (credential_id, secret) = s
        .jmap
        .create_app_password(
            &creds.user,
            &creds.pass,
            &format!("IRIS booking page {}", fields.slug),
            &expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )
        .await?;
    // Record the credential before the page row exists
    // (finding 2): a crash or failed insert between mint and
    // insert otherwise leaves a live app password with its id
    // recorded nowhere. The record is removed once the page
    // lands; if that removal fails, the sweep's live-page
    // guard spares the credential.
    let sealed = auth::seal_server(&s.config.session_secret, &secret);
    if let Err(e) = record_credential_orphan(
        &s.pool,
        &creds.user,
        &credential_id,
        &sealed,
        "pending_create",
        &auth::now(),
    )
    .await
    {
        tracing::error!(
            "booking credential {credential_id} orphan record failed, destroying it: {e}"
        );
        if let Err(e) = s
            .jmap
            .destroy_app_password(&creds.user, &secret, &credential_id)
            .await
        {
            tracing::error!(
                "booking credential {credential_id} destroy after orphan-record failure also failed; it expires in 365 days: {e}"
            );
        }
        return Err(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
        ));
    }
    let page_id = uuid::Uuid::new_v4().to_string();
    let now = auth::now();
    let inserted = sqlx::query(PAGE_INSERT_SQL)
        .bind(&page_id)
        .bind(&b.mailbox_id)
        .bind(&calendar_id)
        .bind(&u.user_id)
        .bind(&fields.slug)
        .bind(&fields.title)
        .bind(fields.duration_minutes)
        .bind(&fields.timezone)
        .bind(fields.buffer_minutes)
        .bind(fields.min_notice_hours)
        .bind(fields.max_days_ahead)
        .bind(i64::from(fields.enabled))
        .bind(working_hours_to_json(&fields.working_hours).to_string())
        .bind(&creds.user)
        .bind(&mb.account_id)
        .bind(&credential_id)
        .bind(&sealed)
        .bind(&now)
        .bind(&now)
        .bind(&u.user_id)
        .bind(MAX_BOOKING_PAGES_PER_USER)
        .execute(&s.pool)
        .await;
    if let Ok(done) = &inserted {
        if done.rows_affected() == 0 {
            // The per-user cap refused the row (a concurrent
            // create took the last page slot after the
            // pre-check). Same credential cleanup as a failed
            // insert.
            destroy_unlanded_credential(&s, &creds.user, &secret, &credential_id, &sealed).await;
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "booking_page_limit",
            ));
        }
    }
    if let Err(e) = inserted {
        // Do not leak a live app password for a page that never
        // landed (slug race, mailbox deleted mid-create, ...).
        destroy_unlanded_credential(&s, &creds.user, &secret, &credential_id, &sealed).await;
        if is_unique_violation(&e) {
            return Err(ApiError(StatusCode::CONFLICT, "slug_taken"));
        }
        return Err(e.into());
    }
    if let Err(e) = sqlx::query("DELETE FROM booking_credential_orphans WHERE credential_id = ?")
        .bind(&credential_id)
        .execute(&s.pool)
        .await
    {
        // Harmless: the sweep never destroys a credential a
        // live page owns.
        tracing::warn!("booking credential orphan record delete after create failed: {e}");
    }
    let page = load_page(&s, &page_id).await?.ok_or_else(not_found)?;
    audit_booking(
        &s,
        Some((&u.user_id, &u.email)),
        crate::audit::BOOKING_PAGE_CREATE,
        &page,
        None,
        Some(&u.ip),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "page": page.to_json() }))).into_response())
}

/// PATCH /api/v1/booking/pages/:id: merged-field update. The
/// mailbox, calendar, and stored credential never change here.
pub(crate) async fn update_page(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(page_id): Path<String>,
    Json(b): Json<PatchPageBody>,
) -> ApiResult {
    let page = accessible_page(&s, &u, &page_id).await?;
    let fields = validate_fields(
        b.slug.as_deref().unwrap_or(&page.slug),
        b.title.as_deref().unwrap_or(&page.title),
        b.duration_minutes.unwrap_or(page.duration_minutes),
        b.timezone.as_deref().unwrap_or(&page.timezone),
        b.buffer_minutes.unwrap_or(page.buffer_minutes),
        b.min_notice_hours.unwrap_or(page.min_notice_hours),
        b.max_days_ahead.unwrap_or(page.max_days_ahead),
        b.enabled.unwrap_or(page.enabled != 0),
        b.working_hours
            .as_ref()
            .unwrap_or(&page.working_hours_json()),
    )?;
    let updated = sqlx::query(
        "UPDATE booking_pages SET slug = ?, title = ?, duration_minutes = ?, \
         timezone = ?, buffer_minutes = ?, min_notice_hours = ?, max_days_ahead = ?, \
         enabled = ?, working_hours = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&fields.slug)
    .bind(&fields.title)
    .bind(fields.duration_minutes)
    .bind(&fields.timezone)
    .bind(fields.buffer_minutes)
    .bind(fields.min_notice_hours)
    .bind(fields.max_days_ahead)
    .bind(i64::from(fields.enabled))
    .bind(working_hours_to_json(&fields.working_hours).to_string())
    .bind(auth::now())
    .bind(&page.id)
    .execute(&s.pool)
    .await;
    if let Err(e) = updated {
        if is_unique_violation(&e) {
            return Err(ApiError(StatusCode::CONFLICT, "slug_taken"));
        }
        return Err(e.into());
    }
    let page = load_page(&s, &page.id).await?.ok_or_else(not_found)?;
    invalidate_slot_cache();
    audit_booking(
        &s,
        Some((&u.user_id, &u.email)),
        crate::audit::BOOKING_PAGE_UPDATE,
        &page,
        None,
        Some(&u.ip),
    )
    .await;
    Ok(Json(json!({ "page": page.to_json() })).into_response())
}

/// DELETE /api/v1/booking/pages/:id: orphan record first,
/// then the row (and its bookings), then the app password
/// best-effort: a mail-server failure must not keep a page
/// the owner deleted, and a crash at any point after the
/// record must not drop the only handle on a live
/// credential. While the page row still exists the sweep
/// spares the credential (live-page guard), so recording
/// first is safe even if the row delete then fails.
pub(crate) async fn delete_page(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(page_id): Path<String>,
) -> ApiResult {
    let page = accessible_page(&s, &u, &page_id).await?;
    // Record before deleting the row: the old order (row,
    // destroy, record on failure) lost the credential id for
    // its full 365 days if the process died, or the record
    // write failed, between row delete and record. If the
    // record cannot be written, stop here: the page row
    // still holds the credential and the delete is retryable.
    record_credential_orphan(
        &s.pool,
        &page.auth_email,
        &page.credential_id,
        &page.credential_sealed,
        "pending_delete",
        &auth::now(),
    )
    .await?;
    sqlx::query("DELETE FROM booking_pages WHERE id = ?")
        .bind(&page.id)
        .execute(&s.pool)
        .await?;
    let destroy = match page.creds(&s) {
        Some(creds) => {
            s.jmap
                .destroy_app_password(&creds.user, &creds.pass, &page.credential_id)
                .await
        }
        None => Err(iris_mail::MailError::Protocol(
            "stored booking credential does not open".into(),
        )),
    };
    match destroy {
        Ok(()) | Err(iris_mail::MailError::NotFound) => {
            // Destroyed: the pre-delete orphan record has done
            // its job. If removing it fails, the sweep retries
            // the destroy, hears already-gone, and removes it.
            if let Err(e) =
                sqlx::query("DELETE FROM booking_credential_orphans WHERE credential_id = ?")
                    .bind(&page.credential_id)
                    .execute(&s.pool)
                    .await
            {
                tracing::warn!("booking credential orphan record delete failed: {e}");
            }
        }
        Err(e) => {
            let reason = if page.creds(&s).is_none() {
                "seal_unreadable"
            } else {
                "destroy_failed"
            };
            tracing::warn!("booking app password destroy failed, orphan recorded: {e}");
            // Re-record only refines the reason; the
            // pending_delete record from before the row delete
            // already keeps the credential findable if this
            // write fails too.
            if let Err(e) = record_credential_orphan(
                &s.pool,
                &page.auth_email,
                &page.credential_id,
                &page.credential_sealed,
                reason,
                &auth::now(),
            )
            .await
            {
                tracing::warn!(
                    "booking credential {} orphan re-record failed: {e}",
                    page.credential_id
                );
            }
        }
    }
    invalidate_slot_cache();
    audit_booking(
        &s,
        Some((&u.user_id, &u.email)),
        crate::audit::BOOKING_PAGE_DELETE,
        &page,
        None,
        Some(&u.ip),
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// GET /api/v1/booking/pages/:id/bookings: upcoming confirmed
/// first, then the rest by start.
pub(crate) async fn list_bookings(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(page_id): Path<String>,
) -> ApiResult {
    let page = accessible_page(&s, &u, &page_id).await?;
    check_read_limit(&s, &u).await?;
    let bookings: Vec<BookingRow> = sqlx::query_as(
        "SELECT id, guest_name, guest_email, note, start_utc, end_utc, \
         status, event_id, cancel_reason, cleanup_event_id, created_at FROM bookings WHERE page_id = ? \
         ORDER BY CASE WHEN status = 'confirmed' AND start_utc >= ? THEN 0 \
                       WHEN status = 'confirmed' THEN 1 ELSE 2 END, \
                  start_utc ASC, created_at ASC LIMIT ?",
    )
    .bind(&page.id)
    .bind(fmt_utc(Utc::now()))
    .bind(MAX_BOOKINGS_LISTED)
    .fetch_all(&s.pool)
    .await?;
    let bookings: Vec<Value> = bookings.iter().map(BookingRow::to_json).collect();
    Ok(Json(json!({ "bookings": bookings })).into_response())
}

/// Send one booking mail (guest confirmation, owner
/// notification, cancellation) through the same delivery
/// decision as a calendar invite: relay for external recipients
/// when configured, JMAP submission otherwise, hourly send quota
/// reserved against the page owner. Any failure is `false`,
/// never an error: mail must not fail a booking that exists.
async fn send_booking_mail(s: &AppState, page: &PageRow, compose: Compose) -> bool {
    let Some(creds) = page.creds(s) else {
        tracing::warn!("booking mail not sent: stored credential does not open");
        return false;
    };
    let external = crate::compose::first_external(s, &compose).is_some();
    if external && s.relay.is_none() && !s.config.send_external {
        tracing::warn!("booking mail not sent: external sending disabled");
        return false;
    }
    let subject = auth::hash_token(&format!("send:{}", page.owner_user_id));
    let slot_id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    let reserved = iris_database::sending::reserve_send_slot(
        &s.pool,
        &slot_id,
        &subject,
        &crate::temp::ts(now),
        &crate::temp::ts(now - Duration::hours(1)),
        SENDS_PER_HOUR,
    )
    .await;
    if !matches!(reserved, Ok(true)) {
        tracing::warn!("booking mail not sent: send quota reservation refused");
        return false;
    }
    let sent = match (&s.relay, external) {
        (Some(relay), true) => match relay.send(&compose).await {
            Ok(_) => {
                if let Err(e) = s
                    .jmap
                    .store_sent(&creds.user, &creds.pass, &page.account_id, &compose, None)
                    .await
                {
                    tracing::error!("booking mail Sent copy failed: {e}");
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        _ => {
            s.jmap
                .send(&creds.user, &creds.pass, &page.account_id, &compose, None)
                .await
        }
    };
    if let Err(e) = sent {
        tracing::warn!("booking mail send failed: {e}");
        if let Err(e) = iris_database::sending::refund_send_slot(&s.pool, &slot_id).await {
            tracing::warn!("booking mail send-slot refund failed: {e}");
        }
        return false;
    }
    true
}

/// Strip controls from a mail subject: page titles are
/// validated control-free, this is the second line.
fn clean_subject(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn when_text(page: &PageRow, start: DateTime<Utc>, end: DateTime<Utc>) -> String {
    let offset = tz_offset_minutes(&page.timezone).unwrap_or(0);
    let local = |t: DateTime<Utc>| (t + Duration::minutes(offset)).format("%Y-%m-%d %H:%M");
    format!("{} to {} ({})", local(start), local(end), page.timezone)
}

/// Who is cancelling: the page owner (authenticated) or the
/// guest holding the cancel token. Only the notification mail
/// and the audit actor differ; the event delete, the state
/// flip, and the slot freeing are one path.
enum CancelActor<'a> {
    Owner(&'a CurrentUser),
    Guest,
}

/// Cancel one booking row: delete the calendar event(s), mark
/// cancelled (frees the slot), mail the other party. Cancelling
/// a booking that is already cancelled but still carries an
/// event id (overlap-dedupe cancel, pending cleanup, or a
/// pre-fix row) deletes that event and clears the handle
/// instead of no-opping, so the owner cleanup path in the
/// booking list actually works; with no event left it is a
/// no-op that returns the booking. The per-calendar lock
/// serializes the flip against a booking attempt rechecking
/// the same slot.
async fn cancel_booking_row(
    s: &AppState,
    page: &PageRow,
    booking: BookingRow,
    actor: CancelActor<'_>,
    ip: Option<&str>,
) -> Result<BookingRow, ApiError> {
    let guard = calendar_lock(&page.mailbox_id, &page.calendar_id).await?;
    // Reload under the lock: event creation may have persisted an
    // event handle while this cancel waited, and the caller's
    // snapshot would skip deleting that event and then clear the
    // handle, orphaning a busy calendar event.
    let booking: BookingRow = sqlx::query_as(
        "SELECT id, guest_name, guest_email, note, start_utc, end_utc, \
         status, event_id, cancel_reason, cleanup_event_id, created_at \
         FROM bookings WHERE id = ? AND page_id = ?",
    )
    .bind(&booking.id)
    .bind(&page.id)
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(not_found)?;
    let mut event_ids: Vec<&str> = Vec::new();
    for id in [&booking.event_id, &booking.cleanup_event_id]
        .into_iter()
        .flatten()
    {
        if !event_ids.contains(&id.as_str()) {
            event_ids.push(id.as_str());
        }
    }
    if booking.status == "cancelled" && event_ids.is_empty() {
        return Ok(booking);
    }
    // Delete the calendar event(s) first. If that fails the
    // booking state is unchanged and the cancel is retryable,
    // instead of flipping to cancelled (freeing the row slot
    // forever) while the event keeps blocking the calendar.
    // Already-gone is success.
    if !event_ids.is_empty() {
        let creds = page
            .creds(s)
            .ok_or(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"))?;
        for event_id in &event_ids {
            match s
                .jmap
                .delete_event(
                    &creds.user,
                    &creds.pass,
                    &page.account_id,
                    &page.calendar_id,
                    event_id,
                )
                .await
            {
                Ok(()) | Err(iris_mail::MailError::NotFound) => {}
                Err(e) => {
                    tracing::warn!("booking event delete failed, cancel not applied: {e}");
                    return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"));
                }
            }
        }
    }
    // Conditional update: only the request that flips a
    // confirmed booking mails the other party; a cleanup-only
    // cancel just clears the event handles.
    let was_confirmed = booking.status == "confirmed";
    let flipped = sqlx::query(
        "UPDATE bookings SET status = 'cancelled', event_id = NULL, \
         cleanup_event_id = NULL, updated_at = ? \
         WHERE id = ? AND (status = 'confirmed' \
                           OR event_id IS NOT NULL \
                           OR cleanup_event_id IS NOT NULL)",
    )
    .bind(auth::now())
    .bind(&booking.id)
    .execute(&s.pool)
    .await?;
    let flipped = flipped.rows_affected() == 1;
    drop(guard);
    if flipped {
        invalidate_slot_cache();
    }
    if was_confirmed && flipped {
        if let (Some(start), Some(end)) =
            (parse_utc(&booking.start_utc), parse_utc(&booking.end_utc))
        {
            let compose = match &actor {
                CancelActor::Owner(_) => Compose {
                    from: page.mailbox_email.clone(),
                    to: vec![booking.guest_email.clone()],
                    subject: clean_subject(&format!("Cancelled: {}", page.title)),
                    text: format!(
                        "Hello {},\n\nYour booking \"{}\" on {} has been cancelled.\n",
                        booking.guest_name,
                        page.title,
                        when_text(page, start, end)
                    ),
                    ..Default::default()
                },
                CancelActor::Guest => Compose {
                    from: page.mailbox_email.clone(),
                    to: vec![page.mailbox_email.clone()],
                    subject: clean_subject(&format!("Booking cancelled: {}", page.title)),
                    text: format!(
                        "{} ({}) cancelled their booking \"{}\".\n\nWhen: {}\n",
                        booking.guest_name,
                        booking.guest_email,
                        page.title,
                        when_text(page, start, end)
                    ),
                    ..Default::default()
                },
            };
            send_booking_mail(s, page, compose).await;
        }
    }
    if flipped {
        let audit_actor = match &actor {
            CancelActor::Owner(u) => Some((u.user_id.as_str(), u.email.as_str())),
            CancelActor::Guest => None,
        };
        audit_booking(
            s,
            audit_actor,
            crate::audit::BOOKING_CANCEL,
            page,
            Some(&booking.id),
            ip,
        )
        .await;
    }
    let booking: BookingRow = sqlx::query_as(
        "SELECT id, guest_name, guest_email, note, start_utc, end_utc, \
         status, event_id, cancel_reason, cleanup_event_id, created_at FROM bookings WHERE id = ?",
    )
    .bind(&booking.id)
    .fetch_one(&s.pool)
    .await?;
    Ok(booking)
}

/// POST /api/v1/booking/pages/:id/bookings/:booking_id/cancel:
/// owner cancel, see `cancel_booking_row`.
pub(crate) async fn cancel_booking(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((page_id, booking_id)): Path<(String, String)>,
) -> ApiResult {
    let page = accessible_page(&s, &u, &page_id).await?;
    let booking: Option<BookingRow> = sqlx::query_as(
        "SELECT id, guest_name, guest_email, note, start_utc, end_utc, \
         status, event_id, cancel_reason, cleanup_event_id, created_at FROM bookings WHERE id = ? AND page_id = ?",
    )
    .bind(&booking_id)
    .bind(&page.id)
    .fetch_optional(&s.pool)
    .await?;
    let booking = booking.ok_or_else(not_found)?;
    let booking =
        cancel_booking_row(&s, &page, booking, CancelActor::Owner(&u), Some(&u.ip)).await?;
    Ok(Json(json!({ "booking": booking.to_json() })).into_response())
}

// ---------------------------------------------------------------------
// Public handlers
// ---------------------------------------------------------------------

/// Load a page for the public slug routes. Unknown, disabled,
/// mailbox-not-active, and owner-not-active (M7: disabling a
/// user must kill their public pages, not just their login)
/// all answer the same 404.
async fn public_page(s: &AppState, slug: &str) -> Result<PageRow, ApiError> {
    public_page_inner(&s.pool, slug, false).await
}

/// Cancellation lookup: a disabled page closes new bookings but
/// must not strand existing ones. The active-mailbox and
/// active-owner checks stay; only `enabled` is waived, and the
/// guest token check in the handler is unchanged.
async fn public_page_for_cancel(s: &AppState, slug: &str) -> Result<PageRow, ApiError> {
    public_page_inner(&s.pool, slug, true).await
}

async fn public_page_inner(
    pool: &sqlx::SqlitePool,
    slug: &str,
    allow_disabled: bool,
) -> Result<PageRow, ApiError> {
    if !valid_slug(slug) {
        return Err(not_found());
    }
    let enabled = if allow_disabled {
        ""
    } else {
        "bp.enabled = 1 AND "
    };
    sqlx::query_as::<_, PageRow>(&format!(
        "{PAGE_SELECT} WHERE bp.slug = ? AND {enabled}pm.status = 'active' \
         AND au.status = 'active'"
    ))
    .bind(slug)
    .fetch_optional(pool)
    .await?
    .ok_or_else(not_found)
}

/// GET /api/v1/book/:slug: public page summary plus free slot
/// starts (UTC). No event titles or details, ever.
pub(crate) async fn public_get(
    State(s): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> ApiResult {
    let ip = client_ip(peer, &headers);
    check_booking_rate(&s, &ip, "booking_read", BOOKING_READS_PER_HOUR).await?;
    let page = public_page(&s, &slug).await?;
    let slots = cached_free_slots(&s, &page).await?;
    Ok(Json(json!({ "page": page.to_public_json(), "slots": slots })).into_response())
}

#[derive(Deserialize, Default)]
pub(crate) struct BookBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    start_utc: String,
    #[serde(default)]
    turnstile_token: Option<String>,
}

/// Per-IP booking attempt cap, counted on the same
/// `rate_limit_events` mechanism as login and reads. One
/// atomic INSERT ... WHERE count < cap statement (the
/// reserve-send-slot pattern): concurrent attempts cannot
/// both pass, and a refused attempt writes no row, so a
/// blocked flood cannot grow the table without bound.
async fn check_booking_rate(
    s: &AppState,
    ip: &str,
    action: &'static str,
    cap: i64,
) -> Result<(), ApiError> {
    let subject = auth::hash_token(&format!("{action}-ip:{ip}"));
    let since = (Utc::now() - Duration::hours(1)).to_rfc3339();
    let allowed = try_record_attempt(&s.pool, &subject, action, cap, &auth::now(), &since).await?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"))
    }
}

async fn try_record_attempt(
    pool: &sqlx::SqlitePool,
    subject: &str,
    action: &str,
    cap: i64,
    now: &str,
    since: &str,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO rate_limit_events (id, subject_hash, action, occurred_at, outcome) \
         SELECT ?, ?, ?, ?, 'allowed' \
         WHERE (SELECT COUNT(*) FROM rate_limit_events \
                WHERE subject_hash = ? AND action = ? AND outcome = 'allowed' \
                  AND occurred_at > ?) < ?",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(subject)
    .bind(action)
    .bind(now)
    .bind(subject)
    .bind(action)
    .bind(since)
    .bind(cap)
    .execute(pool)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

/// Outcome of the transactional booking insert.
#[derive(Debug, PartialEq, Eq)]
enum InsertOutcome {
    Inserted,
    SlotTaken,
    DailyCap,
    GuestEmailCap,
    GlobalCap,
}

/// Cap key for a guest address: lowercased, plus-tag stripped
/// from the local part, so `a+1@x`, `a+2@x`, and `A@x` share
/// one daily cap. Only the cap counts by this key; the stored
/// `guest_email` stays the address the guest gave. The guest
/// cap query applies the same transform to stored addresses
/// in SQL; keep the two in step.
fn guest_cap_key(email: &str) -> String {
    let email = email.trim().to_lowercase();
    match email.split_once('@') {
        Some((local, domain)) => {
            let local = local.split('+').next().unwrap_or(local);
            format!("{local}@{domain}")
        }
        None => email,
    }
}

/// Insert a confirmed booking inside `BEGIN IMMEDIATE` so the
/// checks and the insert serialize against every other
/// booking: overlap with any confirmed booking on the same
/// calendar (mailbox + calendar, across pages, any duration)
/// refuses as slot-taken, and the rolling-24h caps (per page,
/// per guest email, and global, M1) bound mail drawn on owner
/// quotas and slot locking from unverified guests. The page
/// cap counts live bookings only, so cancelling spam reopens
/// the page; the guest and global caps count every booking
/// created in the window, cancelled included, because each
/// creation already sent mail and a book/cancel cycle must
/// not reset them. The partial unique indexes remain the
/// backstop if a writer bypasses this.
/// `guest_cancel_token_hash` is the hash of the guest cancel
/// token; the plain token never reaches the database.
#[allow(clippy::too_many_arguments)]
async fn insert_booking(
    pool: &sqlx::SqlitePool,
    booking_id: &str,
    page: &PageRow,
    name: &str,
    email: &str,
    note: Option<&str>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    now: &str,
    cap_since: &str,
    guest_cancel_token_hash: Option<&str>,
) -> Result<InsertOutcome, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    // Page cap, live bookings only (finding 18): a cancelled
    // booking frees its page cap slot again, so spam the
    // owner cancelled cannot lock the page for a day. Mail
    // volume is bounded by the guest and global caps below.
    let recent: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM bookings WHERE page_id = ? AND created_at > ? \
         AND status IN ('confirmed', 'completed')",
    )
    .bind(&page.id)
    .bind(cap_since)
    .fetch_one(&mut *tx)
    .await?;
    if recent >= MAX_BOOKINGS_PER_PAGE_PER_DAY {
        tx.rollback().await?;
        return Ok(InsertOutcome::DailyCap);
    }
    // Per guest email cap (M1), across every page: one
    // unverified address cannot lock slots or draw
    // confirmation mail under many IPs. Every booking created
    // in the window counts, cancelled included: creation
    // already sent the mail, so a book/cancel cycle must not
    // reset the cap. Stored addresses are normalized in SQL
    // the same way `guest_cap_key` normalizes the candidate:
    // lowercased, plus-tag stripped from the local part.
    let guest_recent: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM bookings WHERE created_at > ? AND \
         (CASE \
            WHEN instr(lower(guest_email), '@') = 0 THEN lower(guest_email) \
            WHEN instr(substr(lower(guest_email), 1, \
                              instr(lower(guest_email), '@') - 1), '+') > 0 \
            THEN substr(lower(guest_email), 1, \
                        instr(substr(lower(guest_email), 1, \
                                     instr(lower(guest_email), '@') - 1), '+') - 1) \
                 || substr(lower(guest_email), instr(lower(guest_email), '@')) \
            ELSE lower(guest_email) END) = ?",
    )
    .bind(cap_since)
    .bind(guest_cap_key(email))
    .fetch_one(&mut *tx)
    .await?;
    if guest_recent >= MAX_BOOKINGS_PER_GUEST_EMAIL_PER_DAY {
        tx.rollback().await?;
        return Ok(InsertOutcome::GuestEmailCap);
    }
    // Global cap (M1): distributed attempts across pages and
    // addresses still stop at one install-wide ceiling. Like
    // the guest cap it counts every booking created in the
    // window, cancelled included, or a distributed
    // book/cancel cycle sends mail without bound.
    let global_recent: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM bookings WHERE created_at > ?")
            .bind(cap_since)
            .fetch_one(&mut *tx)
            .await?;
    if global_recent >= MAX_BOOKINGS_GLOBAL_PER_DAY {
        tx.rollback().await?;
        return Ok(InsertOutcome::GlobalCap);
    }
    // Buffer-aware overlap (finding 19): the gap to a confirmed
    // booking on the same calendar must be at least the larger
    // of the two pages' buffers, not just non-overlapping, or a
    // cross-page race inside the buffer passes the insert check
    // after slot generation refused it. `strftime` keeps the
    // bound in the same `...T...Z` lexical format as start_utc.
    let overlap: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM bookings b \
         JOIN booking_pages bp ON bp.id = b.page_id \
         WHERE b.mailbox_id = ? AND b.calendar_id = ? AND b.status = 'confirmed' \
           AND b.start_utc < strftime('%Y-%m-%dT%H:%M:%SZ', ?, \
                 '+' || max(?, bp.buffer_minutes) || ' minutes') \
           AND b.end_utc > strftime('%Y-%m-%dT%H:%M:%SZ', ?, \
                 '-' || max(?, bp.buffer_minutes) || ' minutes')",
    )
    .bind(&page.mailbox_id)
    .bind(&page.calendar_id)
    .bind(fmt_utc(end))
    .bind(page.buffer_minutes)
    .bind(fmt_utc(start))
    .bind(page.buffer_minutes)
    .fetch_one(&mut *tx)
    .await?;
    if overlap > 0 {
        tx.rollback().await?;
        return Ok(InsertOutcome::SlotTaken);
    }
    let inserted = sqlx::query(
        "INSERT INTO bookings \
         (id, page_id, mailbox_id, calendar_id, guest_name, guest_email, note, \
          start_utc, end_utc, status, event_id, guest_cancel_token_hash, \
          created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'confirmed', NULL, ?, ?, ?)",
    )
    .bind(booking_id)
    .bind(&page.id)
    .bind(&page.mailbox_id)
    .bind(&page.calendar_id)
    .bind(name)
    .bind(email)
    .bind(note)
    .bind(fmt_utc(start))
    .bind(fmt_utc(end))
    .bind(guest_cancel_token_hash)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {
            tx.commit().await?;
            Ok(InsertOutcome::Inserted)
        }
        Err(e) if is_unique_violation(&e) => {
            tx.rollback().await?;
            Ok(InsertOutcome::SlotTaken)
        }
        Err(e) => Err(e),
    }
}

/// Why a requested start is not a generated slot: outside the
/// bookable horizon (before the notice window or past the
/// last bookable date) is a client error distinct from a
/// taken/blocked slot inside the horizon.
fn slot_rejection(page: &PageRow, start: DateTime<Utc>, now: DateTime<Utc>) -> ApiError {
    let offset = tz_offset_minutes(&page.timezone).unwrap_or(0);
    let today_local = (now + Duration::minutes(offset)).date_naive();
    let start_local_date = (start + Duration::minutes(offset)).date_naive();
    let last_date = today_local
        .checked_add_signed(Duration::days(page.max_days_ahead.clamp(1, 90)))
        .unwrap_or(today_local);
    if start < now + Duration::hours(page.min_notice_hours.clamp(0, 720))
        || start_local_date > last_date
        || start_local_date < today_local
    {
        ApiError(StatusCode::BAD_REQUEST, "out_of_horizon")
    } else {
        slot_taken()
    }
}

/// Outcome of storing the created event's id on the booking.
#[derive(Debug, PartialEq, Eq)]
enum PersistEventId {
    /// Stored on a still-confirmed booking.
    Persisted,
    /// The booking left `confirmed` while the event was being
    /// created (owner cancel, page delete): the id was not
    /// stored, and the caller must delete the event and send
    /// no confirmation. Storing it anyway resurrected a
    /// cancelled booking's event handle and mailed the guest
    /// a confirmation after the cancellation mail.
    StatusChanged,
    /// The write itself failed after retries.
    Failed,
}

/// Store the created event's id on the booking, retrying a
/// transient database failure. The update is conditional on
/// the booking still being `confirmed` with no event id yet,
/// so a cancel that lands mid-create wins over the create.
/// The caller must not report a booking whose cancel has no
/// event handle, and must not confirm a cancelled one.
async fn persist_event_id(
    pool: &sqlx::SqlitePool,
    booking_id: &str,
    event_id: &str,
) -> PersistEventId {
    for attempt in 0..3 {
        match sqlx::query(
            "UPDATE bookings SET event_id = ?, updated_at = ? \
             WHERE id = ? AND status = 'confirmed' AND event_id IS NULL",
        )
        .bind(event_id)
        .bind(auth::now())
        .bind(booking_id)
        .execute(pool)
        .await
        {
            Ok(done) if done.rows_affected() == 1 => return PersistEventId::Persisted,
            Ok(_) => return PersistEventId::StatusChanged,
            Err(e) => {
                tracing::warn!("booking event id store attempt {} failed: {e}", attempt + 1);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
    PersistEventId::Failed
}

/// POST /api/v1/book/:slug: book one generated slot. Order:
/// rate limit, Turnstile (fail closed like login), guest
/// validation, then under the per-calendar lock an exact-slot
/// check against a fresh computation (never the public cache),
/// booking row insert (caps and overlap checked in its
/// transaction, unique indexes arbitrate races), and the
/// calendar event. Confirmation and notification mail go out
/// after the lock is released. The response carries the guest
/// cancel token once; only its hash is stored.
pub(crate) async fn public_book(
    State(s): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(b): Json<BookBody>,
) -> ApiResult {
    let ip = client_ip(peer, &headers);
    check_booking_rate(&s, &ip, "booking", BOOKING_ATTEMPTS_PER_HOUR).await?;
    if !s.config.turnstile_secret_key.is_empty() {
        match crate::turnstile::verify(
            &s.http,
            &s.config.turnstile_secret_key,
            b.turnstile_token.as_deref(),
            &ip,
            "booking",
            &s.config.turnstile_hostnames,
            &s.config.turnstile_siteverify_url,
        )
        .await
        {
            Ok(()) => {}
            Err(crate::turnstile::TurnstileError::MissingToken)
            | Err(crate::turnstile::TurnstileError::Invalid) => {
                return Err(ApiError(StatusCode::BAD_REQUEST, "turnstile_failed"));
            }
            Err(crate::turnstile::TurnstileError::Unavailable) => {
                return Err(ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "turnstile_unavailable",
                ));
            }
        }
    }
    let page = public_page(&s, &slug).await?;

    let name = b.name.trim().to_string();
    let email = b.email.trim().to_lowercase();
    let note = b
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string);
    if name.is_empty()
        || name.chars().count() > MAX_GUEST_NAME_CHARS
        || name.chars().any(char::is_control)
        || !valid_compose_address(&email)
        || note
            .as_deref()
            .is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS)
    {
        return Err(invalid_booking());
    }
    let start = parse_utc(&b.start_utc).ok_or_else(invalid_booking)?;
    // Serialize against manual calendar mutations and other
    // booking attempts on this calendar from the recheck until
    // the event exists (M2). Released before the mail sends.
    let guard = calendar_lock(&page.mailbox_id, &page.calendar_id).await?;
    // The start must be exactly a currently generated slot: not
    // merely free, but aligned, inside working hours, past the
    // notice window, and not blocked. Outside the horizon is
    // its own error, not slot_taken.
    let slots = free_slots_bounded(&s, &page).await?;
    if !slots.contains(&start) {
        return Err(slot_rejection(&page, start, Utc::now()));
    }
    let end = start + Duration::minutes(page.duration_minutes);
    let booking_id = uuid::Uuid::new_v4().to_string();
    // Guest cancel token (M1): two UUIDs of entropy, returned
    // once in the response and the confirmation mail. Only the
    // hash is stored, so no later response can reveal it.
    let cancel_token = format!("{}.{}", auth::new_token(), auth::new_token());
    let cancel_token_hash = auth::hash_token(&cancel_token);
    let now = auth::now();
    let cap_since = (Utc::now() - Duration::hours(24)).to_rfc3339();
    match insert_booking(
        &s.pool,
        &booking_id,
        &page,
        &name,
        &email,
        note.as_deref(),
        start,
        end,
        &now,
        &cap_since,
        Some(&cancel_token_hash),
    )
    .await?
    {
        InsertOutcome::Inserted => {}
        InsertOutcome::SlotTaken => return Err(slot_taken()),
        // One generic error for every daily cap: distinct
        // codes told an unverified guest which cap refused,
        // in particular whether a victim address had already
        // reached its guest cap. The outcomes stay distinct
        // internally for tests; the guest learns only that
        // bookings are limited today.
        InsertOutcome::DailyCap | InsertOutcome::GuestEmailCap | InsertOutcome::GlobalCap => {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "booking_global_daily_limit",
            ))
        }
    }

    // Calendar event in the page timezone. A fixed-offset page
    // timezone (`UTC+07:00`) is not an IANA name Stalwart can
    // store, so those events are written in UTC wall time; the
    // instant is the same either way.
    let offset = tz_offset_minutes(&page.timezone).unwrap_or(0);
    let (event_tz, event_offset) =
        if page.timezone.starts_with("UTC+") || page.timezone.starts_with("UTC-") {
            ("UTC".to_string(), 0)
        } else {
            (page.timezone.clone(), offset)
        };
    let local = |t: DateTime<Utc>| {
        (t + Duration::minutes(event_offset))
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string()
    };
    let input = CalendarEventInput {
        title: format!("Booking: {name}"),
        start: local(start),
        end: local(end),
        all_day: false,
        timezone: event_tz,
        location: None,
        description: note.clone(),
        attendees: vec![email.clone()],
        recurrence: Recurrence::None,
        recurrence_rule: None,
        reminder_minutes: Some(60),
    };
    let event = match page.creds(&s) {
        Some(creds) => {
            s.jmap
                .create_event(
                    &creds.user,
                    &creds.pass,
                    &page.account_id,
                    &page.calendar_id,
                    &input,
                )
                .await
        }
        None => Err(iris_mail::MailError::Protocol(
            "stored booking credential does not open".into(),
        )),
    };
    let event = match event {
        Ok(event) => event,
        Err(e) => {
            // No event, no booking: free the slot again. Delete
            // the row; if that fails, mark it cancelled (also
            // frees the slot and the unique index). Both writes
            // are conditional on `confirmed`: a booking the
            // owner cancelled mid-create keeps its cancelled
            // record (and its cancellation mail stays the last
            // word). If both fail the slot stays locked, so
            // log at error with the booking id for cleanup.
            tracing::warn!("booking event create failed: {e}");
            let deleted = sqlx::query("DELETE FROM bookings WHERE id = ? AND status = 'confirmed'")
                .bind(&booking_id)
                .execute(&s.pool)
                .await;
            if let Err(del_err) = deleted {
                tracing::warn!("booking row delete after event failure failed: {del_err}");
                if let Err(mark_err) = sqlx::query(
                    "UPDATE bookings SET status = 'cancelled', updated_at = ? \
                     WHERE id = ? AND status = 'confirmed'",
                )
                .bind(auth::now())
                .bind(&booking_id)
                .execute(&s.pool)
                .await
                {
                    tracing::error!(
                        "booking {booking_id} slot locked: event create, row delete,                          and cancel-mark all failed: {mark_err}"
                    );
                }
            }
            return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"));
        }
    };
    let persisted = persist_event_id(&s.pool, &booking_id, &event.id).await;
    if persisted != PersistEventId::Persisted {
        // The event exists but its id is not on the booking.
        // Two ways here: the store failed (finding 1), or the
        // booking left `confirmed` mid-create, e.g. the owner
        // cancelled it and the guest already has the
        // cancellation mail. Either way reporting success
        // would leave a booking whose cancel cannot delete
        // the event, block the slot, and (after a cancel)
        // mail a confirmation on top of the cancellation.
        // Delete the event, send no mail, and fail the
        // request. If the event delete also fails, persist it
        // as pending cleanup on the cancelled row so the
        // owner cancel path can retry; if even that write
        // fails, log both ids at error for manual cleanup.
        match persisted {
            PersistEventId::StatusChanged => tracing::warn!(
                "booking {booking_id} left confirmed during event create; \
                 deleting event {} and sending no confirmation",
                event.id
            ),
            _ => tracing::error!(
                "booking {booking_id} event {} id store failed; failing the booking",
                event.id
            ),
        }
        let deleted = match page.creds(&s) {
            Some(creds) => {
                s.jmap
                    .delete_event(
                        &creds.user,
                        &creds.pass,
                        &page.account_id,
                        &page.calendar_id,
                        &event.id,
                    )
                    .await
            }
            None => Err(iris_mail::MailError::Protocol(
                "stored booking credential does not open".into(),
            )),
        };
        let cleanup_event_id = match deleted {
            Ok(()) | Err(iris_mail::MailError::NotFound) => None,
            Err(e) => {
                tracing::error!(
                    "booking {booking_id} orphan event {} delete failed: {e}",
                    event.id
                );
                Some(event.id.as_str())
            }
        };
        // Settle the row without overwriting a cancel that
        // already landed: a still-confirmed row (store-failed
        // path) is cancelled with its reason; an
        // already-cancelled row only gains the pending
        // cleanup handle, never a rewritten reason.
        let settled = sqlx::query(
            "UPDATE bookings SET status = 'cancelled', \
             cancel_reason = 'event_id_store_failed', \
             cleanup_event_id = ?, updated_at = ? \
             WHERE id = ? AND status = 'confirmed'",
        )
        .bind(cleanup_event_id)
        .bind(auth::now())
        .bind(&booking_id)
        .execute(&s.pool)
        .await;
        let needs_cleanup_record = match settled {
            Ok(done) => done.rows_affected() == 0 && cleanup_event_id.is_some(),
            Err(e) => {
                tracing::error!(
                    "booking {booking_id} cancel after event id store failure failed; \
                     orphan event {} may block the slot: {e}",
                    event.id
                );
                cleanup_event_id.is_some()
            }
        };
        if needs_cleanup_record {
            if let Err(e) = sqlx::query(
                "UPDATE bookings SET cleanup_event_id = ?, updated_at = ? \
                 WHERE id = ? AND status = 'cancelled' \
                   AND event_id IS NULL AND cleanup_event_id IS NULL",
            )
            .bind(cleanup_event_id)
            .bind(auth::now())
            .bind(&booking_id)
            .execute(&s.pool)
            .await
            {
                tracing::error!(
                    "booking {booking_id} cleanup record for orphan event {} failed; \
                     it may block the slot: {e}",
                    event.id
                );
            }
        }
        return Err(ApiError(StatusCode::BAD_GATEWAY, "mail_server_error"));
    }

    drop(guard);
    invalidate_slot_cache();
    let when = when_text(&page, start, end);
    let with_line = if page.public_owner_name.is_empty() {
        String::new()
    } else {
        format!("With: {}\n", page.public_owner_name)
    };
    let confirmation = Compose {
        from: page.mailbox_email.clone(),
        to: vec![email.clone()],
        subject: clean_subject(&format!("Booked: {}", page.title)),
        text: format!(
            "Hello {name},\n\nYour booking \"{}\" is confirmed.\n\nWhen: {when}\n{with_line}\nTo cancel, open the booking page and enter this cancel token:\n{cancel_token}\n",
            page.title
        ),
        ..Default::default()
    };
    let confirmation_sent = send_booking_mail(&s, &page, confirmation).await;
    let mut owner_text = format!(
        "{name} ({email}) booked \"{}\".\n\nWhen: {when}\n",
        page.title
    );
    if let Some(note) = &note {
        owner_text += &format!("\nNote: {note}\n");
    }
    let notification = Compose {
        from: page.mailbox_email.clone(),
        to: vec![page.mailbox_email.clone()],
        subject: clean_subject(&format!("New booking: {}", page.title)),
        text: owner_text,
        ..Default::default()
    };
    send_booking_mail(&s, &page, notification).await;

    audit_booking(
        &s,
        None,
        crate::audit::BOOKING_CREATE,
        &page,
        Some(&booking_id),
        Some(&ip),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "booking": {
                "start_utc": fmt_utc(start),
                "end_utc": fmt_utc(end),
                "cancel_token": cancel_token,
            },
            "confirmation_sent": confirmation_sent,
        })),
    )
        .into_response())
}

#[derive(Deserialize, Default)]
pub(crate) struct GuestCancelBody {
    #[serde(default)]
    token: String,
}

/// POST /api/v1/book/:slug/cancel: guest cancel with the token
/// minted at booking time (M1). The token is the whole
/// credential: looked up by hash, scoped to this page, rate
/// limited per IP. An unknown token, a token for another page,
/// and a malformed token all answer the same 404. Cancelling
/// an already-cancelled booking with its token is an
/// idempotent success with no second mail. The response
/// carries no guest or owner details.
pub(crate) async fn public_cancel(
    State(s): S,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(b): Json<GuestCancelBody>,
) -> ApiResult {
    let ip = client_ip(peer, &headers);
    check_booking_rate(&s, &ip, "booking_cancel", BOOKING_ATTEMPTS_PER_HOUR).await?;
    let page = public_page_for_cancel(&s, &slug).await?;
    let token = b.token.trim();
    if token.is_empty() || token.chars().count() > 200 {
        return Err(not_found());
    }
    let token_hash = auth::hash_token(token);
    let booking: Option<BookingRow> = sqlx::query_as(
        "SELECT id, guest_name, guest_email, note, start_utc, end_utc, \
         status, event_id, cancel_reason, cleanup_event_id, created_at \
         FROM bookings WHERE page_id = ? AND guest_cancel_token_hash = ?",
    )
    .bind(&page.id)
    .bind(&token_hash)
    .fetch_optional(&s.pool)
    .await?;
    let booking = booking.ok_or_else(not_found)?;
    let booking = cancel_booking_row(&s, &page, booking, CancelActor::Guest, Some(&ip)).await?;
    Ok(Json(json!({
        "booking": {
            "start_utc": booking.start_utc,
            "end_utc": booking.end_utc,
            "status": booking.status,
        },
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hours(v: Value) -> WorkingHours {
        validate_working_hours(&v).unwrap()
    }

    fn weekday_hours() -> WorkingHours {
        hours(json!({
            "mon": ["09:00", "17:00"], "tue": ["09:00", "17:00"],
            "wed": ["09:00", "17:00"], "thu": ["09:00", "17:00"],
            "fri": ["09:00", "17:00"], "sat": null, "sun": null
        }))
    }

    fn utc(s: &str) -> DateTime<Utc> {
        parse_utc(s).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn slots(
        tz: &str,
        duration: i64,
        buffer: i64,
        notice: i64,
        max_days: i64,
        hours: &WorkingHours,
        busy: &[BusyInterval],
        now: &str,
    ) -> Vec<String> {
        compute_slots(
            tz,
            duration,
            buffer,
            notice,
            max_days,
            hours,
            busy,
            utc(now),
        )
        .into_iter()
        .map(fmt_utc)
        .collect()
    }

    #[test]
    fn slug_validation() {
        for good in ["abc", "alice-30", "a1b", "x".repeat(40).as_str()] {
            assert!(valid_slug(good), "{good}");
        }
        for bad in [
            "ab",
            "x".repeat(41).as_str(),
            "-abc",
            "Alice",
            "a_b",
            "a b",
            "a.b",
            "",
            "admin",
            "api",
            "book",
            "calendar",
            "login",
            "mail",
            "organize",
            "temp",
            "invite",
        ] {
            assert!(!valid_slug(bad), "{bad:?}");
        }
    }

    #[test]
    fn timezone_offsets() {
        assert_eq!(tz_offset_minutes("UTC"), Some(0));
        assert_eq!(tz_offset_minutes("Asia/Jakarta"), Some(420));
        assert_eq!(tz_offset_minutes("Asia/Makassar"), Some(480));
        assert_eq!(tz_offset_minutes("Asia/Jayapura"), Some(540));
        assert_eq!(tz_offset_minutes("UTC+05:30"), Some(330));
        assert_eq!(tz_offset_minutes("UTC-04:00"), Some(-240));
        assert_eq!(tz_offset_minutes("UTC+14:00"), Some(840));
        for bad in [
            "Europe/Rome",
            "UTC+-1:00",
            "UTC-+1:00",
            "UTC+7",
            "UTC+07:60",
            "UTC+15:00",
            "UTC+14:01",
            "+07:00",
            "",
        ] {
            assert_eq!(tz_offset_minutes(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn working_hours_validation() {
        // Missing days normalize to null; one open day is enough.
        let h = hours(json!({ "mon": ["09:00", "10:00"] }));
        assert_eq!(h["mon"], Some((540, 600)));
        assert_eq!(h["sun"], None);
        assert_eq!(working_hours_to_json(&h)["mon"], json!(["09:00", "10:00"]));
        for bad in [
            json!({}),
            json!({ "mon": null, "tue": null }),
            json!({ "mon": ["17:00", "09:00"] }),
            json!({ "mon": ["09:00", "09:00"] }),
            json!({ "mon": ["9:00", "17:00"] }),
            json!({ "mon": ["09:00"] }),
            json!({ "mon": "09:00-17:00" }),
            json!({ "funday": ["09:00", "17:00"] }),
            json!(["09:00", "17:00"]),
        ] {
            assert!(validate_working_hours(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn weekend_off_and_step() {
        // 2026-10-01 is a Thursday. From Thu 00:00 UTC, three
        // days ahead covers Thu..Sun; Sat/Sun are closed.
        let got = slots(
            "UTC",
            60,
            0,
            0,
            3,
            &weekday_hours(),
            &[],
            "2026-10-01T00:00:00Z",
        );
        assert_eq!(got.len(), 8 * 2); // Thu + Fri, 09:00..16:00 hourly
        assert_eq!(got[0], "2026-10-01T09:00:00Z");
        assert_eq!(got[7], "2026-10-01T16:00:00Z");
        assert_eq!(got[8], "2026-10-02T09:00:00Z");
        assert!(got.iter().all(|s| !s.starts_with("2026-10-03")));
        assert!(got.iter().all(|s| !s.starts_with("2026-10-04")));
    }

    #[test]
    fn buffer_steps_and_blocks() {
        // 30m slots with 15m buffer step every 45m; last slot
        // must still end by close.
        let h = hours(json!({ "thu": ["09:00", "11:00"] }));
        let got = slots("UTC", 30, 15, 0, 0, &h, &[], "2026-10-01T00:00:00Z");
        assert_eq!(
            got,
            vec![
                "2026-10-01T09:00:00Z",
                "2026-10-01T09:45:00Z",
                "2026-10-01T10:30:00Z"
            ]
        );
        // A busy 09:40-10:20 event with a 15m buffer also blocks
        // the 09:00 slot (ends 09:30, inside the buffer) and the
        // 10:30 slot (starts inside the buffer). A gap of exactly
        // the buffer would be allowed.
        let busy = vec![(utc("2026-10-01T09:40:00Z"), utc("2026-10-01T10:20:00Z"))];
        let got = slots("UTC", 30, 15, 0, 0, &h, &busy, "2026-10-01T00:00:00Z");
        assert!(got.is_empty(), "{got:?}");
        // Without buffer the neighbours survive.
        let got = slots("UTC", 30, 0, 0, 0, &h, &busy, "2026-10-01T00:00:00Z");
        assert_eq!(got, vec!["2026-10-01T09:00:00Z", "2026-10-01T10:30:00Z"]);
    }

    #[test]
    fn busy_overlap_removes_only_overlapping() {
        let busy = vec![(utc("2026-10-01T12:00:00Z"), utc("2026-10-01T13:00:00Z"))];
        let got = slots(
            "UTC",
            60,
            0,
            0,
            0,
            &weekday_hours(),
            &busy,
            "2026-10-01T00:00:00Z",
        );
        assert_eq!(got.len(), 7);
        assert!(!got.contains(&"2026-10-01T12:00:00Z".to_string()));
        assert!(got.contains(&"2026-10-01T11:00:00Z".to_string()));
        assert!(got.contains(&"2026-10-01T13:00:00Z".to_string()));
    }

    #[test]
    fn min_notice_and_max_days() {
        // Thu 08:00 UTC with 4h notice: first slot is 12:00.
        let got = slots(
            "UTC",
            60,
            0,
            4,
            0,
            &weekday_hours(),
            &[],
            "2026-10-01T08:00:00Z",
        );
        assert_eq!(got[0], "2026-10-01T12:00:00Z");
        // max_days_ahead counts page-local dates from today,
        // inclusive: 1 covers Thu and Fri only.
        let got = slots(
            "UTC",
            60,
            0,
            0,
            1,
            &weekday_hours(),
            &[],
            "2026-10-01T00:00:00Z",
        );
        assert_eq!(got.len(), 16);
        assert!(got.last().unwrap().starts_with("2026-10-02"));
    }

    #[test]
    fn jakarta_slots_are_utc_minus_seven() {
        // 09:00 in Jakarta is 02:00 UTC. At Wed 20:00 UTC it is
        // already Thu 03:00 in Jakarta, so Thursday's slots are
        // the first offered.
        let got = slots(
            "Asia/Jakarta",
            60,
            0,
            0,
            0,
            &weekday_hours(),
            &[],
            "2026-09-30T20:00:00Z",
        );
        assert_eq!(got.len(), 8);
        assert_eq!(got[0], "2026-10-01T02:00:00Z");
        assert_eq!(got[7], "2026-10-01T09:00:00Z");
        // The same wall clock in UTC starts seven hours later.
        let got = slots(
            "UTC",
            60,
            0,
            0,
            0,
            &weekday_hours(),
            &[],
            "2026-10-01T00:00:00Z",
        );
        assert_eq!(got[0], "2026-10-01T09:00:00Z");
    }

    fn event(start: &str, end: &str, all_day: bool, tz: &str) -> CalendarEvent {
        CalendarEvent {
            id: "ev-1".into(),
            calendar_id: "cal-1".into(),
            title: "Standup".into(),
            start: start.into(),
            end: end.into(),
            all_day,
            timezone: tz.into(),
            location: None,
            description: None,
            attendees: vec![],
            recurrence: Recurrence::None,
            recurrence_rule: None,
            reminder_minutes: None,
        }
    }

    #[test]
    fn event_busy_conversion() {
        // Supported event timezone converts on its own offset.
        let ev = event(
            "2026-10-01T12:00:00",
            "2026-10-01T13:00:00",
            false,
            "Asia/Jakarta",
        );
        assert_eq!(
            event_busy(&ev, 0),
            Ok(Some((
                utc("2026-10-01T05:00:00Z"),
                utc("2026-10-01T06:00:00Z")
            )))
        );
        // Floating event (empty timezone) reads in the page offset.
        let ev = event("2026-10-01T12:00:00", "2026-10-01T13:00:00", false, "");
        assert_eq!(
            event_busy(&ev, 420),
            Ok(Some((
                utc("2026-10-01T05:00:00Z"),
                utc("2026-10-01T06:00:00Z")
            )))
        );
        // M2: an unsupported timezone blocks the widest span it
        // could occupy (wall start minus 14h to wall end plus
        // 12h), never a guessed instant in the page offset.
        let ev = event(
            "2026-10-01T12:00:00",
            "2026-10-01T13:00:00",
            false,
            "Europe/Rome",
        );
        assert_eq!(
            event_busy(&ev, 420),
            Ok(Some((
                utc("2026-09-30T22:00:00Z"),
                utc("2026-10-02T01:00:00Z")
            )))
        );
        // All-day blocks its day in the page timezone: Oct 1 in
        // Jakarta is Sep 30 17:00 UTC to Oct 1 17:00 UTC, whether
        // the stored end is the next midnight or the same day.
        for end in ["2026-10-02T00:00:00", "2026-10-01T00:00:00"] {
            let ev = event("2026-10-01T00:00:00", end, true, "UTC");
            assert_eq!(
                event_busy(&ev, 420),
                Ok(Some((
                    utc("2026-09-30T17:00:00Z"),
                    utc("2026-10-01T17:00:00Z")
                ))),
                "end {end}"
            );
        }
        // Zero-length timed events block nothing.
        let ev = event("2026-10-01T12:00:00", "2026-10-01T12:00:00", false, "UTC");
        assert_eq!(event_busy(&ev, 0), Ok(None));
        // Unreadable times are an error, not a dropped event.
        let ev = event("not-a-time", "2026-10-01T13:00:00", false, "UTC");
        assert_eq!(event_busy(&ev, 0), Err(()));
    }

    /// M2: skipped (unreadable) events fail the busy computation
    /// closed instead of offering slots around a guess.
    #[test]
    fn busy_intervals_fail_closed_on_unreadable() {
        let good = vec![event(
            "2026-10-01T12:00:00",
            "2026-10-01T13:00:00",
            false,
            "UTC",
        )];
        assert_eq!(busy_intervals(&good, 0, 0).unwrap().len(), 1);
        let err = busy_intervals(&good, 1, 0).expect_err("skipped must fail closed");
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);
        let bad = vec![event("junk", "2026-10-01T13:00:00", false, "UTC")];
        assert!(busy_intervals(&bad, 0, 0).is_err());
    }

    /// L1: the public JSON never carries the owner email, even
    /// when no display name is set and the authenticated
    /// `owner_name` falls back to the email.
    #[test]
    fn public_json_hides_owner_email() {
        let mut page = page_row("p1", "cal-1");
        page.owner_name = "alice@example.com".into();
        page.public_owner_name = String::new();
        let v = page.to_public_json();
        assert_eq!(v["owner_name"], "");
        assert!(!v.to_string().contains("alice@example.com"), "{v}");
        page.public_owner_name = "Alice".into();
        assert_eq!(page.to_public_json()["owner_name"], "Alice");
    }

    /// M13: the slot cache serves within its TTL, expires after
    /// it, is fenced on the page `updated_at`, and clears on
    /// invalidation.
    #[test]
    fn slot_cache_ttl_and_fence() {
        let cache = SlotCache::default();
        let page = page_row("p1", "cal-1");
        let t0 = Instant::now();
        assert_eq!(cache.get(&page, t0), None);
        cache.put(&page, vec!["2026-10-02T09:00:00Z".into()], t0);
        assert_eq!(
            cache.get(&page, t0 + StdDuration::from_secs(29)),
            Some(vec!["2026-10-02T09:00:00Z".to_string()])
        );
        assert_eq!(cache.get(&page, t0 + SLOT_CACHE_TTL), None);
        // An edited page (new updated_at) never serves the old list.
        cache.put(&page, vec!["2026-10-02T09:00:00Z".into()], t0);
        let mut edited = page.clone();
        edited.updated_at = "2026-01-02T00:00:00Z".into();
        assert_eq!(cache.get(&edited, t0), None);
        cache.clear();
        assert_eq!(cache.get(&page, t0), None);
    }

    /// The partial unique index is the double-book guard: a
    /// second confirmed booking at the same start is refused by
    /// the database, and cancelling the first frees the slot.
    #[tokio::test]
    async fn double_book_unique_index() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        sqlx::query("INSERT INTO app_users (id,email,display_name,created_at,updated_at) VALUES ('u1','a@x.id','A','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) VALUES ('mb1','u1','a@x.id','acct-1','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO booking_pages (id,mailbox_id,calendar_id,owner_user_id,slug,title,duration_minutes,timezone,working_hours,auth_email,account_id,credential_id,credential_sealed,created_at,updated_at) VALUES ('p1','mb1','cal-1','u1','alice-30','Intro',30,'UTC','{}','a@x.id','acct-1','cred-1','sealed','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        let insert = |id: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query("INSERT INTO bookings (id,page_id,guest_name,guest_email,start_utc,end_utc,status,created_at,updated_at) VALUES (?,'p1','Guest','g@x.id','2026-10-01T09:00:00Z','2026-10-01T09:30:00Z','confirmed','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
                    .bind(id).execute(&pool).await
            }
        };
        insert("b1").await.unwrap();
        let err = insert("b2")
            .await
            .expect_err("second confirmed booking must fail");
        assert!(is_unique_violation(&err));
        sqlx::query("UPDATE bookings SET status='cancelled' WHERE id='b1'")
            .execute(&pool)
            .await
            .unwrap();
        insert("b3").await.unwrap();
    }

    #[test]
    fn negative_times_rejected_and_corrupt_hours_do_not_panic() {
        // Finding 1: signed components once reached slot math.
        for bad in ["-1:00", "+9:00", "09:-5", "-9:00"] {
            assert_eq!(parse_hhmm(bad), None, "{bad}");
        }
        assert!(validate_working_hours(&json!({ "mon": ["-1:00", "17:00"] })).is_err());
        // Corrupt stored hours / fields yield no slots, no panic.
        let mut corrupt = WorkingHours::new();
        corrupt.insert("thu", Some((-60, 600)));
        assert!(slots("UTC", 60, 0, 0, 0, &corrupt, &[], "2026-10-01T00:00:00Z").is_empty());
        assert!(slots(
            "UTC",
            0,
            0,
            0,
            0,
            &weekday_hours(),
            &[],
            "2026-10-01T00:00:00Z"
        )
        .is_empty());
        assert!(slots(
            "UTC",
            60,
            0,
            0,
            9999,
            &weekday_hours(),
            &[],
            "2026-10-01T00:00:00Z"
        )
        .is_empty());
    }

    fn page_row(id: &str, calendar_id: &str) -> PageRow {
        PageRow {
            id: id.into(),
            mailbox_id: "mb1".into(),
            calendar_id: calendar_id.into(),
            owner_user_id: "u1".into(),
            slug: id.into(),
            title: "Intro".into(),
            duration_minutes: 30,
            timezone: "UTC".into(),
            buffer_minutes: 0,
            min_notice_hours: 0,
            max_days_ahead: 30,
            enabled: 1,
            working_hours: "{}".into(),
            auth_email: "a@x.id".into(),
            account_id: "acct-1".into(),
            credential_id: "cred-1".into(),
            credential_sealed: "sealed".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            mailbox_email: "a@x.id".into(),
            owner_name: "A".into(),
            public_owner_name: "A".into(),
        }
    }

    async fn seeded_pool() -> sqlx::SqlitePool {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        sqlx::query("INSERT INTO app_users (id,email,display_name,created_at,updated_at) VALUES ('u1','a@x.id','A','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO permanent_mailboxes (id,user_id,email_address,mail_server_account_id,status,created_at,updated_at) VALUES ('mb1','u1','a@x.id','acct-1','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        for (id, cal) in [("p1", "cal-1"), ("p2", "cal-1"), ("p3", "cal-2")] {
            sqlx::query("INSERT INTO booking_pages (id,mailbox_id,calendar_id,owner_user_id,slug,title,duration_minutes,timezone,working_hours,auth_email,account_id,credential_id,credential_sealed,created_at,updated_at) VALUES (?,'mb1',?,'u1',?,'Intro',30,'UTC','{}','a@x.id','acct-1','cred-1','sealed','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
                .bind(id).bind(cal).bind(id).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn disabled_page_closes_booking_but_not_cancellation_lookup() {
        let pool = seeded_pool().await;
        sqlx::query("UPDATE booking_pages SET slug = 'intro-page', enabled = 0 WHERE id = 'p1'")
            .execute(&pool)
            .await
            .unwrap();
        // New bookings stay closed.
        assert!(public_page_inner(&pool, "intro-page", false).await.is_err());
        // Cancellation lookup still finds the page.
        let page = public_page_inner(&pool, "intro-page", true).await.unwrap();
        assert_eq!(page.id, "p1");
        // A disabled owner still closes cancellation too.
        sqlx::query("UPDATE app_users SET status = 'disabled' WHERE id = 'u1'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(public_page_inner(&pool, "intro-page", true).await.is_err());
    }

    /// Finding 5: the cap is one atomic statement; concurrent
    /// attempts admit exactly `cap`, refused ones write no row.
    #[tokio::test]
    async fn rate_limit_atomic_and_blocked_writes_nothing() {
        let pool = seeded_pool().await;
        let mut handles = Vec::new();
        for _ in 0..30 {
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                try_record_attempt(
                    &pool,
                    "subj",
                    "booking",
                    10,
                    "2026-10-01T00:00:00Z",
                    "2026-09-30T23:00:00Z",
                )
                .await
                .unwrap()
            }));
        }
        let mut allowed = 0;
        for h in handles {
            if h.await.unwrap() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 10);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 10, "blocked attempts must not insert");
    }

    /// Findings 6+8: a second page on the same calendar cannot
    /// overlap (even offset), another calendar can, and the
    /// per-page daily cap refuses transactionally.
    #[tokio::test]
    async fn calendar_scoped_conflict_and_daily_cap() {
        let pool = seeded_pool().await;
        let now = "2026-10-01T00:00:00Z";
        let since = "2026-09-30T00:00:00Z";
        let book = |pool: sqlx::SqlitePool,
                    id: &'static str,
                    page: PageRow,
                    start: &'static str,
                    end: &'static str| async move {
            insert_booking(
                &pool,
                id,
                &page,
                "Guest",
                &format!("{id}@x.id"),
                None,
                utc(start),
                utc(end),
                now,
                since,
                None,
            )
            .await
            .unwrap()
        };
        assert_eq!(
            book(
                pool.clone(),
                "b1",
                page_row("p1", "cal-1"),
                "2026-10-02T09:00:00Z",
                "2026-10-02T09:30:00Z"
            )
            .await,
            InsertOutcome::Inserted
        );
        // Same calendar via another page, offset overlap.
        assert_eq!(
            book(
                pool.clone(),
                "b2",
                page_row("p2", "cal-1"),
                "2026-10-02T09:15:00Z",
                "2026-10-02T09:45:00Z"
            )
            .await,
            InsertOutcome::SlotTaken
        );
        // Different calendar, same instant: fine.
        assert_eq!(
            book(
                pool.clone(),
                "b3",
                page_row("p3", "cal-2"),
                "2026-10-02T09:00:00Z",
                "2026-10-02T09:30:00Z"
            )
            .await,
            InsertOutcome::Inserted
        );
        // Daily cap: p3 already has 1 today; add 19 more on
        // distinct days, the 21st is refused.
        for i in 0..19 {
            let day = 3 + i;
            let start = format!("2026-10-{day:02}T09:00:00Z");
            let end = format!("2026-10-{day:02}T09:30:00Z");
            let outcome = insert_booking(
                &pool,
                &format!("cap{i}"),
                &page_row("p3", "cal-2"),
                "Guest",
                &format!("cap{i}@x.id"),
                None,
                utc(&start),
                utc(&end),
                now,
                since,
                None,
            )
            .await
            .unwrap();
            assert_eq!(outcome, InsertOutcome::Inserted, "cap {i}");
        }
        assert_eq!(
            book(
                pool.clone(),
                "cap-over",
                page_row("p3", "cal-2"),
                "2026-11-01T09:00:00Z",
                "2026-11-01T09:30:00Z"
            )
            .await,
            InsertOutcome::DailyCap
        );
    }

    /// Finding 19: the insert overlap check respects the
    /// larger of the two pages' buffers, in both directions;
    /// a gap of exactly the buffer is allowed.
    #[tokio::test]
    async fn buffer_aware_overlap_insert() {
        let pool = seeded_pool().await;
        // The existing booking's buffer is read from its page
        // row in the database, as in production.
        sqlx::query("UPDATE booking_pages SET buffer_minutes=30 WHERE id='p1'")
            .execute(&pool)
            .await
            .unwrap();
        let now = "2026-10-01T00:00:00Z";
        let since = "2026-09-30T00:00:00Z";
        let mut buffered = page_row("p1", "cal-1");
        buffered.buffer_minutes = 30;
        let plain = page_row("p2", "cal-1");
        // Existing booking from the buffered page.
        assert_eq!(
            insert_booking(
                &pool,
                "b1",
                &buffered,
                "G",
                "g@x.id",
                None,
                utc("2026-10-02T09:00:00Z"),
                utc("2026-10-02T09:30:00Z"),
                now,
                since,
                None
            )
            .await
            .unwrap(),
            InsertOutcome::Inserted
        );
        // 15m gap on the plain page: inside p1's buffer.
        assert_eq!(
            insert_booking(
                &pool,
                "b2",
                &plain,
                "G",
                "g@x.id",
                None,
                utc("2026-10-02T09:45:00Z"),
                utc("2026-10-02T10:15:00Z"),
                now,
                since,
                None
            )
            .await
            .unwrap(),
            InsertOutcome::SlotTaken
        );
        // Exactly 30m gap: allowed.
        assert_eq!(
            insert_booking(
                &pool,
                "b3",
                &plain,
                "G",
                "g@x.id",
                None,
                utc("2026-10-02T10:00:00Z"),
                utc("2026-10-02T10:30:00Z"),
                now,
                since,
                None
            )
            .await
            .unwrap(),
            InsertOutcome::Inserted
        );
        // Reverse: existing plain booking, new buffered page
        // 15m after it on another day is inside its own buffer.
        assert_eq!(
            insert_booking(
                &pool,
                "b4",
                &plain,
                "G",
                "g@x.id",
                None,
                utc("2026-10-03T09:00:00Z"),
                utc("2026-10-03T09:30:00Z"),
                now,
                since,
                None
            )
            .await
            .unwrap(),
            InsertOutcome::Inserted
        );
        assert_eq!(
            insert_booking(
                &pool,
                "b5",
                &buffered,
                "G",
                "g@x.id",
                None,
                utc("2026-10-03T09:45:00Z"),
                utc("2026-10-03T10:15:00Z"),
                now,
                since,
                None
            )
            .await
            .unwrap(),
            InsertOutcome::SlotTaken
        );
    }

    /// Finding 18, narrowed: cancelled bookings do not count
    /// toward the page cap, so cancelling spam reopens the
    /// page for other guests. They do count toward the guest
    /// cap: each creation already sent mail, so the address
    /// that cycled book/cancel stays capped for the window
    /// even though the page itself is open again.
    #[tokio::test]
    async fn cancelled_bookings_free_daily_cap() {
        let pool = seeded_pool().await;
        for i in 0..MAX_BOOKINGS_PER_PAGE_PER_DAY {
            sqlx::query(
                "INSERT INTO bookings (id,page_id,mailbox_id,calendar_id,guest_name,\
                 guest_email,start_utc,end_utc,status,created_at,updated_at) \
                 VALUES (?,'p1','mb1','cal-1','G','g@x.id',?,?,'cancelled',\
                         '2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')",
            )
            .bind(format!("spam{i}"))
            .bind(format!("2026-11-{:02}T09:00:00Z", i + 1))
            .bind(format!("2026-11-{:02}T09:30:00Z", i + 1))
            .execute(&pool)
            .await
            .unwrap();
        }
        // The cycling address is refused by the guest cap,
        // not admitted by the freed page cap.
        assert_eq!(
            insert_booking(
                &pool,
                "cycle",
                &page_row("p1", "cal-1"),
                "G",
                "g@x.id",
                None,
                utc("2026-12-01T09:00:00Z"),
                utc("2026-12-01T09:30:00Z"),
                "2026-10-01T01:00:00Z",
                "2026-09-30T01:00:00Z",
                None
            )
            .await
            .unwrap(),
            InsertOutcome::GuestEmailCap
        );
        // A different guest books: the page cap counts live
        // bookings only, and 20 cancelled rows are under the
        // global ceiling.
        assert_eq!(
            insert_booking(
                &pool,
                "real",
                &page_row("p1", "cal-1"),
                "G",
                "real@x.id",
                None,
                utc("2026-12-01T09:00:00Z"),
                utc("2026-12-01T09:30:00Z"),
                "2026-10-01T01:00:00Z",
                "2026-09-30T01:00:00Z",
                None
            )
            .await
            .unwrap(),
            InsertOutcome::Inserted
        );
    }

    /// A book/cancel cycle hits the guest cap: cancelling
    /// each booking does not refund the creation, so the
    /// mail each cycle sends stays bounded per address.
    #[tokio::test]
    async fn book_cancel_cycle_hits_guest_cap() {
        let pool = seeded_pool().await;
        let now = "2026-10-01T00:00:00Z";
        let since = "2026-09-30T00:00:00Z";
        for i in 0..MAX_BOOKINGS_PER_GUEST_EMAIL_PER_DAY {
            let day = 2 + i;
            let id = format!("cycle{i}");
            assert_eq!(
                insert_booking(
                    &pool,
                    &id,
                    &page_row("p1", "cal-1"),
                    "Guest",
                    "cycle@example.com",
                    None,
                    utc(&format!("2026-10-{day:02}T09:00:00Z")),
                    utc(&format!("2026-10-{day:02}T09:30:00Z")),
                    now,
                    since,
                    None,
                )
                .await
                .unwrap(),
                InsertOutcome::Inserted,
                "cycle {i}"
            );
            sqlx::query("UPDATE bookings SET status='cancelled' WHERE id=?")
                .bind(&id)
                .execute(&pool)
                .await
                .unwrap();
        }
        assert_eq!(
            insert_booking(
                &pool,
                "cycle-over",
                &page_row("p1", "cal-1"),
                "Guest",
                "cycle@example.com",
                None,
                utc("2026-10-20T09:00:00Z"),
                utc("2026-10-20T09:30:00Z"),
                now,
                since,
                None,
            )
            .await
            .unwrap(),
            InsertOutcome::GuestEmailCap
        );
    }

    /// Plus-address variants share the base address's guest
    /// cap, case-insensitively, while the stored guest email
    /// keeps the variant the guest gave.
    #[tokio::test]
    async fn plus_address_variants_share_guest_cap() {
        assert_eq!(guest_cap_key("A+Tag@Example.com"), "a@example.com");
        assert_eq!(guest_cap_key("a@example.com"), "a@example.com");
        assert_eq!(guest_cap_key("a+b+c@example.com"), "a@example.com");
        let pool = seeded_pool().await;
        let now = "2026-10-01T00:00:00Z";
        let since = "2026-09-30T00:00:00Z";
        let variants = [
            "spam+1@example.com",
            "Spam+2@Example.com",
            "spam@example.com",
            "spam+news@example.com",
            "SPAM+3@example.com",
        ];
        for (i, email) in variants.iter().enumerate() {
            let day = 2 + i as i64;
            assert_eq!(
                insert_booking(
                    &pool,
                    &format!("plus{i}"),
                    &page_row("p1", "cal-1"),
                    "Guest",
                    email,
                    None,
                    utc(&format!("2026-10-{day:02}T09:00:00Z")),
                    utc(&format!("2026-10-{day:02}T09:30:00Z")),
                    now,
                    since,
                    None,
                )
                .await
                .unwrap(),
                InsertOutcome::Inserted,
                "variant {email}"
            );
        }
        let stored: String =
            sqlx::query_scalar("SELECT guest_email FROM bookings WHERE id='plus0'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            stored, "spam+1@example.com",
            "stored email is not normalized"
        );
        assert_eq!(
            insert_booking(
                &pool,
                "plus-over",
                &page_row("p3", "cal-2"),
                "Guest",
                "spam+other@example.com",
                None,
                utc("2026-10-20T09:00:00Z"),
                utc("2026-10-20T09:30:00Z"),
                now,
                since,
                None,
            )
            .await
            .unwrap(),
            InsertOutcome::GuestEmailCap
        );
        // A different base address is unaffected.
        assert_eq!(
            insert_booking(
                &pool,
                "plus-other",
                &page_row("p3", "cal-2"),
                "Guest",
                "real+1@example.com",
                None,
                utc("2026-10-20T09:00:00Z"),
                utc("2026-10-20T09:30:00Z"),
                now,
                since,
                None,
            )
            .await
            .unwrap(),
            InsertOutcome::Inserted
        );
    }

    /// Lock wait expiry refuses instead of queueing, and the
    /// registry entry is evicted once the holder drops, so
    /// path-supplied calendar ids cannot plant entries.
    #[tokio::test]
    async fn calendar_lock_timeout_and_eviction() {
        let mailbox = format!("mb-{}", uuid::Uuid::new_v4());
        let calendar = format!("cal-{}", uuid::Uuid::new_v4());
        let guard = calendar_lock_wait(&mailbox, &calendar, StdDuration::from_secs(1))
            .await
            .expect("uncontended lock");
        assert!(calendar_lock_registered(&mailbox, &calendar));
        // A waiter past its bound gets None, not a queue slot.
        assert!(
            calendar_lock_wait(&mailbox, &calendar, StdDuration::from_millis(50))
                .await
                .is_none()
        );
        // Still held: the timed-out waiter must not evict the
        // entry from under the holder.
        assert!(calendar_lock_registered(&mailbox, &calendar));
        drop(guard);
        assert!(
            !calendar_lock_registered(&mailbox, &calendar),
            "idle lock entry evicted on guard drop"
        );
        // The calendar locks again after eviction.
        let guard = calendar_lock_wait(&mailbox, &calendar, StdDuration::from_secs(1))
            .await
            .expect("lock after eviction");
        drop(guard);
        assert!(!calendar_lock_registered(&mailbox, &calendar));
    }

    /// Finding 1: event id persistence reports failure instead
    /// of warning past it (missing row = not persisted). A
    /// booking cancelled mid-create refuses the id, so the
    /// caller deletes the event and sends no confirmation
    /// after the cancellation mail.
    #[tokio::test]
    async fn persist_event_id_reports_failure() {
        let pool = seeded_pool().await;
        insert_booking(
            &pool,
            "b1",
            &page_row("p1", "cal-1"),
            "G",
            "g@x.id",
            None,
            utc("2026-10-02T09:00:00Z"),
            utc("2026-10-02T09:30:00Z"),
            "2026-10-01T00:00:00Z",
            "2026-09-30T00:00:00Z",
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            persist_event_id(&pool, "b1", "ev-1").await,
            PersistEventId::Persisted
        );
        let stored: Option<String> =
            sqlx::query_scalar("SELECT event_id FROM bookings WHERE id='b1'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored.as_deref(), Some("ev-1"));
        assert_eq!(
            persist_event_id(&pool, "missing", "ev-2").await,
            PersistEventId::StatusChanged
        );
        // Owner cancels while the event is being created: the
        // late persist must not stamp the event id onto the
        // cancelled row.
        insert_booking(
            &pool,
            "b2",
            &page_row("p1", "cal-1"),
            "G",
            "g@x.id",
            None,
            utc("2026-10-03T09:00:00Z"),
            utc("2026-10-03T09:30:00Z"),
            "2026-10-01T00:00:00Z",
            "2026-09-30T00:00:00Z",
            None,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE bookings SET status='cancelled' WHERE id='b2'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            persist_event_id(&pool, "b2", "ev-3").await,
            PersistEventId::StatusChanged
        );
        let stored: Option<String> =
            sqlx::query_scalar("SELECT event_id FROM bookings WHERE id='b2'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, None, "cancelled booking must not gain an event id");
    }

    /// Finding 2: orphan records are idempotent per credential,
    /// age-gated by reason, and never due while a live page
    /// owns the credential.
    #[tokio::test]
    async fn credential_orphan_record_and_due_gate() {
        let pool = seeded_pool().await;
        // Seeded pages own credential_id 'cred-1'.
        record_credential_orphan(
            &pool,
            "a@x.id",
            "cred-live",
            "sealed",
            "destroy_failed",
            "2026-10-01T00:00:00Z",
        )
        .await
        .unwrap();
        sqlx::query("UPDATE booking_pages SET credential_id='cred-live' WHERE id='p1'")
            .execute(&pool)
            .await
            .unwrap();
        record_credential_orphan(
            &pool,
            "a@x.id",
            "cred-pending",
            "sealed",
            "pending_create",
            "2026-10-01T00:30:00Z",
        )
        .await
        .unwrap();
        record_credential_orphan(
            &pool,
            "a@x.id",
            "cred-failed",
            "sealed",
            "pending_create",
            "2026-10-01T00:00:00Z",
        )
        .await
        .unwrap();
        // Re-record updates the reason, keeps one row.
        record_credential_orphan(
            &pool,
            "a@x.id",
            "cred-failed",
            "sealed2",
            "destroy_failed",
            "2026-10-01T00:40:00Z",
        )
        .await
        .unwrap();
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM booking_credential_orphans WHERE credential_id='cred-failed'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rows, 1);
        // At 01:00: pending (30m old) not due, failed due,
        // live-owned never due.
        let due = due_credential_orphans(&pool, "2026-10-01T00:00:00Z", "2026-10-01T00:55:00Z", 10)
            .await
            .unwrap();
        let ids: Vec<&str> = due.iter().map(|d| d.2.as_str()).collect();
        assert_eq!(ids, vec!["cred-failed"]);
        // At 02:00 the pending orphan is due too.
        let due = due_credential_orphans(&pool, "2026-10-01T01:00:00Z", "2026-10-01T01:55:00Z", 10)
            .await
            .unwrap();
        assert_eq!(due.len(), 2);
    }

    /// Orphan sweep gate and claim: a failed attempt waits
    /// five minutes from `last_attempt_at`, not from
    /// creation, and two sweeps racing one due row produce
    /// exactly one claim.
    #[tokio::test]
    async fn credential_orphan_claim_gates_on_last_attempt() {
        let pool = seeded_pool().await;
        record_credential_orphan(
            &pool,
            "a@x.id",
            "cred-stuck",
            "sealed",
            "destroy_failed",
            "2026-10-01T00:00:00Z",
        )
        .await
        .unwrap();
        // First sweep at 01:00 claims it; a racing sweep that
        // read the same due row loses the compare-and-swap.
        let due = due_credential_orphans(&pool, "2026-10-01T00:00:00Z", "2026-10-01T00:55:00Z", 10)
            .await
            .unwrap();
        assert_eq!(due.len(), 1);
        let (id, _, credential_id, _, last_attempt_at) = &due[0];
        assert_eq!(*last_attempt_at, None);
        assert!(claim_credential_orphan(
            &pool,
            id,
            credential_id,
            last_attempt_at.as_deref(),
            "2026-10-01T01:00:00Z",
        )
        .await
        .unwrap());
        assert!(!claim_credential_orphan(
            &pool,
            id,
            credential_id,
            last_attempt_at.as_deref(),
            "2026-10-01T01:00:01Z",
        )
        .await
        .unwrap());
        let attempts: i64 = sqlx::query_scalar(
            "SELECT attempts FROM booking_credential_orphans WHERE credential_id='cred-stuck'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 1, "only the winning claim counts an attempt");
        // The destroy failed. One minute later the row is old
        // by creation but must not be due again; the gate
        // runs from the 01:00 attempt.
        let due = due_credential_orphans(&pool, "2026-10-01T00:01:00Z", "2026-10-01T00:56:00Z", 10)
            .await
            .unwrap();
        assert!(
            due.is_empty(),
            "retry must wait five minutes from the attempt"
        );
        // At 01:06 it is due again, carrying the last attempt
        // for the next claim.
        let due = due_credential_orphans(&pool, "2026-10-01T00:06:00Z", "2026-10-01T01:01:00Z", 10)
            .await
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].4.as_deref(), Some("2026-10-01T01:00:00Z"));
        assert!(claim_credential_orphan(
            &pool,
            &due[0].0,
            &due[0].2,
            due[0].4.as_deref(),
            "2026-10-01T01:06:00Z",
        )
        .await
        .unwrap());
    }

    /// Finding 14: migration 027's dedupe statement, extracted
    /// from the shipped file, cancels later overlapping
    /// confirmed bookings across pages on one calendar, keeps
    /// the earliest, keeps a booking overlapping only a
    /// cancelled duplicate, and leaves the event id plus
    /// cancel reason for owner cleanup.
    #[tokio::test]
    async fn migration_027_overlap_dedupe() {
        let pool = seeded_pool().await;
        let rows = [
            (
                "a",
                "p1",
                "cal-1",
                "2026-10-02T09:00:00Z",
                "2026-10-02T09:30:00Z",
                "confirmed",
                "2026-10-01T00:00:00Z",
            ),
            (
                "b",
                "p2",
                "cal-1",
                "2026-10-02T09:15:00Z",
                "2026-10-02T09:45:00Z",
                "confirmed",
                "2026-10-01T01:00:00Z",
            ),
            // Overlaps only b (the duplicate), not kept a.
            (
                "c",
                "p1",
                "cal-1",
                "2026-10-02T09:40:00Z",
                "2026-10-02T10:10:00Z",
                "confirmed",
                "2026-10-01T02:00:00Z",
            ),
            // Other calendar, same instant: untouched.
            (
                "d",
                "p3",
                "cal-2",
                "2026-10-02T09:15:00Z",
                "2026-10-02T09:45:00Z",
                "confirmed",
                "2026-10-01T03:00:00Z",
            ),
            // Adjacent to c: not an overlap.
            (
                "e",
                "p1",
                "cal-1",
                "2026-10-02T10:10:00Z",
                "2026-10-02T10:40:00Z",
                "confirmed",
                "2026-10-01T04:00:00Z",
            ),
        ];
        for (id, page, cal, start, end, status, created) in rows {
            sqlx::query(
                "INSERT INTO bookings (id,page_id,mailbox_id,calendar_id,guest_name,\
                 guest_email,start_utc,end_utc,status,event_id,created_at,updated_at) \
                 VALUES (?,?,'mb1',?,'G','g@x.id',?,?,?, ?, ?, ?)",
            )
            .bind(id)
            .bind(page)
            .bind(cal)
            .bind(start)
            .bind(end)
            .bind(status)
            .bind(format!("ev-{id}"))
            .bind(created)
            .bind(created)
            .execute(&pool)
            .await
            .unwrap();
        }
        let migration = include_str!("../../../migrations/027_booking_overlap_dedupe.sql");
        let stmt = migration
            .split("-- dedupe-begin")
            .nth(1)
            .unwrap()
            .split("-- dedupe-end")
            .next()
            .unwrap();
        sqlx::query(stmt).execute(&pool).await.unwrap();
        let got: Vec<(String, String, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT id, status, cancel_reason, event_id FROM bookings ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            got,
            vec![
                ("a".into(), "confirmed".into(), None, Some("ev-a".into())),
                (
                    "b".into(),
                    "cancelled".into(),
                    Some("overlap_dedupe".into()),
                    Some("ev-b".into())
                ),
                ("c".into(), "confirmed".into(), None, Some("ev-c".into())),
                ("d".into(), "confirmed".into(), None, Some("ev-d".into())),
                ("e".into(), "confirmed".into(), None, Some("ev-e".into())),
            ]
        );
        // Idempotent: a second run cancels nothing more.
        sqlx::query(stmt).execute(&pool).await.unwrap();
        let cancelled: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM bookings WHERE cancel_reason='overlap_dedupe'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(cancelled, 1);
    }

    /// M1: one guest email creates at most the per-email cap
    /// of bookings per rolling 24h across pages, counted
    /// case-insensitively; another address is unaffected, and
    /// the stored cancel credential is the token hash.
    #[tokio::test]
    async fn guest_email_daily_cap() {
        let pool = seeded_pool().await;
        let now = "2026-10-01T00:00:00Z";
        let since = "2026-09-30T00:00:00Z";
        for i in 0..MAX_BOOKINGS_PER_GUEST_EMAIL_PER_DAY {
            let day = 2 + i;
            let token_hash = auth::hash_token(&format!("guest-cancel-token-{i}"));
            let outcome = insert_booking(
                &pool,
                &format!("g{i}"),
                &page_row("p1", "cal-1"),
                "Guest",
                "Spam@Example.com",
                None,
                utc(&format!("2026-10-{day:02}T09:00:00Z")),
                utc(&format!("2026-10-{day:02}T09:30:00Z")),
                now,
                since,
                Some(&token_hash),
            )
            .await
            .unwrap();
            assert_eq!(outcome, InsertOutcome::Inserted, "guest {i}");
        }
        let stored: Option<String> =
            sqlx::query_scalar("SELECT guest_cancel_token_hash FROM bookings WHERE id = 'g0'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            stored.as_deref(),
            Some(auth::hash_token("guest-cancel-token-0").as_str())
        );
        // Sixth booking under the same address, different case
        // and a different page: refused by the email cap.
        assert_eq!(
            insert_booking(
                &pool,
                "g-over",
                &page_row("p3", "cal-2"),
                "Guest",
                "spam@example.com",
                None,
                utc("2026-10-20T09:00:00Z"),
                utc("2026-10-20T09:30:00Z"),
                now,
                since,
                None,
            )
            .await
            .unwrap(),
            InsertOutcome::GuestEmailCap
        );
        // Another address still books.
        assert_eq!(
            insert_booking(
                &pool,
                "g-other",
                &page_row("p3", "cal-2"),
                "Guest",
                "real@example.com",
                None,
                utc("2026-10-20T09:00:00Z"),
                utc("2026-10-20T09:30:00Z"),
                now,
                since,
                None,
            )
            .await
            .unwrap(),
            InsertOutcome::Inserted
        );
    }

    /// M1: the global rolling-24h cap refuses new bookings on
    /// any page once the install-wide ceiling is reached, even
    /// for a fresh page and a fresh guest address. Cancelled
    /// bookings count: a distributed book/cancel cycle already
    /// sent its mail and must not reset the ceiling.
    #[tokio::test]
    async fn global_daily_cap() {
        let pool = seeded_pool().await;
        for i in 0..MAX_BOOKINGS_GLOBAL_PER_DAY {
            let day = 1 + (i / 24);
            let hour = i % 24;
            sqlx::query(
                "INSERT INTO bookings (id,page_id,mailbox_id,calendar_id,guest_name,                 guest_email,start_utc,end_utc,status,created_at,updated_at) \
                 VALUES (?,'p1','mb1','cal-1','G',?,?,?,'cancelled',                         '2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')",
            )
            .bind(format!("seed{i}"))
            .bind(format!("seed{i}@x.id"))
            .bind(format!("2026-11-{day:02}T{hour:02}:00:00Z"))
            .bind(format!("2026-11-{day:02}T{hour:02}:30:00Z"))
            .execute(&pool)
            .await
            .unwrap();
        }
        assert_eq!(
            insert_booking(
                &pool,
                "over",
                &page_row("p3", "cal-2"),
                "Guest",
                "fresh@example.com",
                None,
                utc("2026-12-01T09:00:00Z"),
                utc("2026-12-01T09:30:00Z"),
                "2026-10-01T01:00:00Z",
                "2026-09-30T01:00:00Z",
                None,
            )
            .await
            .unwrap(),
            InsertOutcome::GlobalCap
        );
    }

    /// L4: the page insert statement itself enforces the
    /// per-user cap, so concurrent creates cannot pass it; a
    /// different user still inserts.
    #[tokio::test]
    async fn booking_page_cap_in_insert() {
        let pool = seeded_pool().await;
        sqlx::query("INSERT INTO app_users (id,email,display_name,created_at,updated_at) VALUES ('u2','b@x.id','B','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        // seeded_pool gives u1 three pages; add the rest of the cap.
        for i in 3..MAX_BOOKING_PAGES_PER_USER {
            sqlx::query("INSERT INTO booking_pages (id,mailbox_id,calendar_id,owner_user_id,slug,title,duration_minutes,timezone,working_hours,auth_email,account_id,credential_id,credential_sealed,created_at,updated_at) VALUES (?,'mb1','cal-1','u1',?,'Intro',30,'UTC','{}','a@x.id','acct-1','cred-1','sealed','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
                .bind(format!("px{i}"))
                .bind(format!("page-{i}"))
                .execute(&pool)
                .await
                .unwrap();
        }
        let insert = |id: &'static str, owner: &'static str, slug: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query(PAGE_INSERT_SQL)
                    .bind(id)
                    .bind("mb1")
                    .bind("cal-1")
                    .bind(owner)
                    .bind(slug)
                    .bind("Intro")
                    .bind(30i64)
                    .bind("UTC")
                    .bind(0i64)
                    .bind(0i64)
                    .bind(30i64)
                    .bind(1i64)
                    .bind("{}")
                    .bind("a@x.id")
                    .bind("acct-1")
                    .bind("cred-1")
                    .bind("sealed")
                    .bind("2026-01-01T00:00:00Z")
                    .bind("2026-01-01T00:00:00Z")
                    .bind(owner)
                    .bind(MAX_BOOKING_PAGES_PER_USER)
                    .execute(&pool)
                    .await
                    .unwrap()
                    .rows_affected()
            }
        };
        assert_eq!(insert("over", "u1", "one-too-many").await, 0);
        assert_eq!(insert("fine", "u2", "bobs-page").await, 1);
    }

    #[test]
    fn far_slot_is_out_of_horizon_not_taken() {
        let page = page_row("p1", "cal-1");
        let now = utc("2026-10-01T00:00:00Z");
        assert_eq!(
            slot_rejection(&page, utc("2027-06-01T09:00:00Z"), now).1,
            "out_of_horizon"
        );
        assert_eq!(
            slot_rejection(&page, utc("2026-10-02T09:00:00Z"), now).1,
            "slot_taken"
        );
    }
}
