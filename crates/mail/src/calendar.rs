//! Calendar over JMAP (RFC 9670 calendars capability, JSCalendar
//! events). Stalwart advertises `urn:ietf:params:jmap:calendars` and
//! answers `Calendar/get`, `CalendarEvent/get|query|set`.
//!
//! Wire shape notes (verified against Stalwart, see task brief):
//! an event is `{"@type":"Event","calendarIds":{"<id>":true},...}`,
//! recurrence is the singular `recurrenceRule`
//! (`{"@type":"RecurrenceRule","frequency":"daily|weekly|monthly"}`),
//! participants are a map id -> `{"@type":"Participant",
//! "sendTo":{"imip":"mailto:x@y"},"roles":{"attendee":true}}`,
//! locations a map id -> `{"@type":"Location","name":...}`, alerts a
//! map id -> `{"@type":"Alert","trigger":{"@type":"OffsetTrigger",
//! "offset":"-PT1H"},"action":"display"}`, and `showWithoutTime`
//! marks an all-day event. `start` is a local date-time and the end
//! is `start + duration` (ISO 8601 duration); there is no end field
//! on the wire.
//!
//! The typed structs here are the API contract shape: `start`/`end`
//! are local ISO strings (`2026-10-01T12:00:00`), `end` computed
//! from the wire duration. An all-day event keeps its midnight
//! start and its end is exclusive: end == start on write (or a
//! zero/absent duration on read) normalizes to start + 1 day, so
//! a one-day event is never stored as `P0D` and read back as
//! zero days by other clients.

use crate::{JmapClient, MailError};
use chrono::{Duration, NaiveDate, NaiveDateTime};
use serde::Serialize;
use serde_json::{json, Map, Value};

const USING_CALENDARS: [&str; 2] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:calendars",
];

/// Longest event duration the contract carries, on read and on
/// write alike: five years. A longer stored duration reads as
/// corrupt (the event is skipped), so writing one would create
/// an event that can never be read back or edited.
pub const MAX_EVENT_DURATION_DAYS: i64 = 366 * 5;

/// One calendar in one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalendarInfo {
    pub id: String,
    pub name: String,
    pub is_default: bool,
}

/// Recurrence frequency. `None` is a one-off event; the wire only
/// carries a `recurrenceRule` for the other three.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Recurrence {
    #[default]
    None,
    Daily,
    Weekly,
    Monthly,
}

impl Recurrence {
    /// Contract string: `none|daily|weekly|monthly`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Recurrence::None => "none",
            Recurrence::Daily => "daily",
            Recurrence::Weekly => "weekly",
            Recurrence::Monthly => "monthly",
        }
    }

    /// Parse the contract string; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Recurrence::None),
            "daily" => Some(Recurrence::Daily),
            "weekly" => Some(Recurrence::Weekly),
            "monthly" => Some(Recurrence::Monthly),
            _ => None,
        }
    }
}

/// The writable event fields, in contract shape. `start`/`end` are
/// local ISO strings; a date-only value (`2026-10-01`) is accepted
/// and read as midnight. Callers validate before constructing
/// (title, end after start, attendees, reminder range); the mail
/// crate only refuses what it cannot encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarEventInput {
    pub title: String,
    pub start: String,
    pub end: String,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    pub attendees: Vec<String>,
    pub recurrence: Recurrence,
    /// Opaque JSCalendar `recurrenceRule` carried verbatim when
    /// set, so a rule this contract cannot express (yearly,
    /// hourly, interval, count, until, byDay, ...) round-trips
    /// instead of being silently replaced by `recurrence`.
    pub recurrence_rule: Option<Value>,
    pub reminder_minutes: Option<i64>,
}

/// A stored event: the input fields plus the server id and the
/// calendar it lives in. Serializes to the contract Event JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalendarEvent {
    pub id: String,
    pub calendar_id: String,
    pub title: String,
    pub start: String,
    pub end: String,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    pub attendees: Vec<String>,
    pub recurrence: Recurrence,
    /// Raw stored `recurrenceRule`, when the server has one.
    /// `recurrence` above is only its frequency when that is
    /// expressible; a client editing the event must send this
    /// back as `recurrence_rule` or the update is refused
    /// (see `recurrence_rule_supported`).
    pub recurrence_rule: Option<Value>,
    pub reminder_minutes: Option<i64>,
}

/// True when a stored recurrence rule is exactly what the
/// contract enum expresses: a bare daily/weekly/monthly
/// frequency with no interval, count, until, byDay, or other
/// refinement. Anything else is foreign and must be carried
/// opaque or left untouched.
pub fn recurrence_rule_supported(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    obj.keys().all(|k| k == "@type" || k == "frequency")
        && obj
            .get("frequency")
            .and_then(Value::as_str)
            .and_then(Recurrence::parse)
            .is_some_and(|r| r != Recurrence::None)
}

/// A listed event plus series identity. Expanded occurrences
/// carry a synthetic id and an occurrence `start`; editing from
/// that start would move the series and drop earlier
/// occurrences, so the master start and the base (series) id
/// travel alongside. `master_start` is `None` only when the
/// base event could not be re-read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalendarEventDetail {
    #[serde(flatten)]
    pub event: CalendarEvent,
    pub master_start: Option<String>,
    pub series_id: String,
}

/// One window listing: the events plus how many stored events
/// in the window could not be mapped and were skipped, so a
/// partial list never looks complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarEventPage {
    pub events: Vec<CalendarEventDetail>,
    pub skipped: usize,
}

/// Grammar check for a carried JSCalendar `recurrenceRule`.
/// Only known fields, bounded counts, and sane ranges pass;
/// `secondly`/`minutely` are refused outright (expansion of a
/// sub-hourly series over a year window is a server DoS, and
/// the contract never creates one). This checks shape only:
/// binding a carried rule to the stored rule is the update
/// path's job, so a valid-but-foreign rule cannot be swapped
/// in through an edit.
pub fn validate_recurrence_rule(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    if rule.to_string().len() > 2000 {
        return false;
    }
    let int_in = |v: &Value, lo: i64, hi: i64| v.as_i64().is_some_and(|n| (lo..=hi).contains(&n));
    let int_list = |v: &Value, lo: i64, hi: i64, max: usize| {
        v.as_array().is_some_and(|a| {
            a.len() <= max && a.iter().all(|n| int_in(n, lo, hi) && n.as_i64() != Some(0))
        })
    };
    let day_name = |s: &str| matches!(s, "mo" | "tu" | "we" | "th" | "fr" | "sa" | "su");
    for (key, value) in obj {
        let ok = match key.as_str() {
            "@type" => value.as_str() == Some("RecurrenceRule"),
            "frequency" => matches!(
                value.as_str(),
                Some("hourly" | "daily" | "weekly" | "monthly" | "yearly")
            ),
            "interval" => int_in(value, 1, 1000),
            "count" => int_in(value, 1, 10_000),
            "until" => value.as_str().is_some_and(|s| parse_local(s).is_some()),
            "byDay" => value.as_array().is_some_and(|a| {
                a.len() <= 31
                    && a.iter().all(|d| match d {
                        Value::Object(day) => {
                            day.keys()
                                .all(|k| matches!(k.as_str(), "@type" | "day" | "nthOfPeriod"))
                                && day.get("day").and_then(Value::as_str).is_some_and(day_name)
                                && day
                                    .get("nthOfPeriod")
                                    .is_none_or(|n| int_in(n, -53, 53) && n.as_i64() != Some(0))
                        }
                        Value::String(s) => {
                            // iCalendar-style "1MO" / "-1FR" / "MO".
                            // Char-safe: a non-ASCII value must be
                            // rejected, never split mid-char (the
                            // old split_at(len - 2) panicked).
                            let Some(split) = s.len().checked_sub(2) else {
                                return false;
                            };
                            let (Some(digits), Some(name)) = (s.get(..split), s.get(split..))
                            else {
                                return false;
                            };
                            let ordinal = digits.strip_prefix('-').unwrap_or(digits);
                            day_name(&name.to_lowercase())
                                && (digits.is_empty()
                                    || (!ordinal.is_empty()
                                        && ordinal.bytes().all(|b| b.is_ascii_digit())
                                        && digits
                                            .parse::<i64>()
                                            .is_ok_and(|n| (-53..=53).contains(&n) && n != 0)))
                        }
                        _ => false,
                    })
            }),
            "byMonthDay" => int_list(value, -31, 31, 62),
            "byYearDay" => int_list(value, -366, 366, 366),
            "byWeekNo" => int_list(value, -53, 53, 53),
            "byHour" => value
                .as_array()
                .is_some_and(|a| a.len() <= 24 && a.iter().all(|n| int_in(n, 0, 23))),
            // Minute is 0-59; second keeps the leap second 60.
            "byMinute" => value
                .as_array()
                .is_some_and(|a| a.len() <= 60 && a.iter().all(|n| int_in(n, 0, 59))),
            "bySecond" => value
                .as_array()
                .is_some_and(|a| a.len() <= 61 && a.iter().all(|n| int_in(n, 0, 60))),
            "bySetPosition" => int_list(value, -366, 366, 366),
            "byMonth" => value.as_array().is_some_and(|a| {
                a.len() <= 12
                    && a.iter().all(|m| match m {
                        Value::Number(_) => int_in(m, 1, 12),
                        Value::String(s) => {
                            // "1".."12", optional leap-month "L".
                            let digits = s.strip_suffix('L').unwrap_or(s);
                            !digits.is_empty()
                                && digits.bytes().all(|b| b.is_ascii_digit())
                                && digits.parse::<i64>().is_ok_and(|n| (1..=12).contains(&n))
                        }
                        _ => false,
                    })
            }),
            "firstDayOfWeek" => value.as_str().is_some_and(day_name),
            "rscale" => value
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 16),
            "skip" => matches!(value.as_str(), Some("omit" | "backward" | "forward")),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    obj.contains_key("frequency")
}

impl CalendarEvent {
    fn from_input(id: String, calendar_id: &str, input: &CalendarEventInput) -> Self {
        Self {
            id,
            calendar_id: calendar_id.to_string(),
            title: input.title.clone(),
            start: normalize_local(&input.start).unwrap_or_else(|| input.start.clone()),
            end: normalize_local(&input.end).unwrap_or_else(|| input.end.clone()),
            all_day: input.all_day,
            timezone: input.timezone.clone(),
            location: input.location.clone(),
            description: input.description.clone(),
            attendees: input.attendees.clone(),
            recurrence: input.recurrence,
            recurrence_rule: input.recurrence_rule.clone(),
            reminder_minutes: input.reminder_minutes,
        }
    }
}

/// Parse a local ISO date-time (`2026-10-01T12:00:00`, seconds
/// optional) or a bare date (midnight). `None` when unparseable.
pub fn parse_local(s: &str) -> Option<NaiveDateTime> {
    let s = s.trim();
    for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(dt);
        }
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
}

/// Canonical local ISO form: `2026-10-01T12:00:00`.
pub fn format_local(dt: NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S").to_string()
}

fn normalize_local(s: &str) -> Option<String> {
    parse_local(s).map(format_local)
}

/// Parse an ISO 8601 duration (`P1W`, `P2D`, `PT1H30M`, `P1DT2H`,
/// optional leading `-`) into a chrono duration. Fractional values
/// and year/month parts are refused: JSCalendar durations for
/// events are day/time only, and a month has no fixed length.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, s.strip_prefix('+').unwrap_or(s)),
    };
    let rest = rest.strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    // Checked arithmetic with a hard magnitude cap: a hostile or
    // corrupt server duration (`P999999999999D`) must read as
    // unparseable, never panic on chrono overflow.
    const MAX_DURATION_DAYS: i64 = 36_600; // ~100 years
    let mut total = Duration::zero();
    let mut seen = false;
    let add = |total: &mut Duration, part: Option<Duration>| -> Option<()> {
        *total = total.checked_add(&part?)?;
        (total.num_days().abs() <= MAX_DURATION_DAYS).then_some(())
    };
    // Date part: weeks and days only.
    let mut num = String::new();
    for ch in date_part.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let n: i64 = num.parse().ok()?;
        num.clear();
        add(
            &mut total,
            match ch {
                'W' => Duration::try_weeks(n),
                'D' => Duration::try_days(n),
                _ => return None,
            },
        )?;
        seen = true;
    }
    if !num.is_empty() {
        return None;
    }
    if let Some(time) = time_part {
        if time.is_empty() {
            return None;
        }
        let mut num = String::new();
        for ch in time.chars() {
            if ch.is_ascii_digit() {
                num.push(ch);
                continue;
            }
            let n: i64 = num.parse().ok()?;
            num.clear();
            add(
                &mut total,
                match ch {
                    'H' => Duration::try_hours(n),
                    'M' => Duration::try_minutes(n),
                    'S' => Duration::try_seconds(n),
                    _ => return None,
                },
            )?;
            seen = true;
        }
        if !num.is_empty() {
            return None;
        }
    }
    if !seen {
        return None;
    }
    if sign < 0 {
        Duration::zero().checked_sub(&total)
    } else {
        Some(total)
    }
}

/// Format a duration the way JSCalendar writes it: whole days as
/// `P{n}D` (all-day events, and any exact-day length), otherwise
/// `PT{h}H{m}M{s}S` with zero parts omitted. Zero is `P0D` for
/// all-day and `PT0S` otherwise.
pub fn format_duration(d: Duration, all_day: bool) -> String {
    let secs = d.num_seconds();
    if secs == 0 {
        return if all_day { "P0D" } else { "PT0S" }.to_string();
    }
    let (sign, secs) = if secs < 0 {
        ("-", secs.unsigned_abs())
    } else {
        ("", secs as u64)
    };
    if secs % 86_400 == 0 {
        return format!("{sign}P{}D", secs / 86_400);
    }
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let mut out = format!("{sign}PT");
    if h > 0 {
        out += &format!("{h}H");
    }
    if m > 0 {
        out += &format!("{m}M");
    }
    if s > 0 {
        out += &format!("{s}S");
    }
    out
}

/// Reminder offset for `minutes` before the start: `-PT15M`,
/// `-PT1H30M`, and `PT0S` for "at start time".
fn format_reminder_offset(minutes: i64) -> String {
    if minutes == 0 {
        return "PT0S".to_string();
    }
    format_duration(Duration::minutes(-minutes), false)
}

/// Minutes before start from an alert offset; `None` when the
/// offset is unparseable or fires after the start (not a reminder
/// the contract can express).
fn reminder_minutes_from_offset(offset: &str) -> Option<i64> {
    let d = parse_duration(offset)?;
    let minutes = -d.num_minutes();
    (minutes >= 0 && d.num_seconds() % 60 == 0).then_some(minutes)
}

/// Percent-encode an attendee address for a `mailto:` URI.
/// Addresses are validated upstream, but a `?`, `&`, or `%` in
/// the local part must not become URI structure.
fn mailto_encode(email: &str) -> String {
    let mut out = String::with_capacity(email.len());
    for b in email.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'@' | b'.' | b'-' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out += &format!("%{b:02X}"),
        }
    }
    out
}

fn mailto_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Byte-level hex check: slicing value[i+1..i+3] can
        // split a multi-byte char after '%' and panic.
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            if let Ok(n) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or_default(),
                16,
            ) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decoded `sendTo.imip` address of one participant, lowercased
/// for matching; `None` when the participant has no mailto.
fn participant_email(p: &Value) -> Option<String> {
    let imip = p["sendTo"]["imip"].as_str()?;
    let email = mailto_decode(imip.strip_prefix("mailto:").unwrap_or(imip).trim())
        .trim()
        .to_lowercase();
    (!email.is_empty()).then_some(email)
}

/// True when a participant is an invitee the contract lists as
/// an attendee. Owner/chair/informational-only participants are
/// not attendees: listing them would invite the organizer to
/// their own event and, on edit, rewrite them as plain
/// attendees. No roles at all reads as attendee (legacy wire).
fn participant_is_attendee(p: &Value) -> bool {
    match p["roles"].as_object() {
        None => true,
        Some(roles) if roles.is_empty() => true,
        Some(roles) => {
            roles.get("attendee").and_then(Value::as_bool) == Some(true)
                || roles.get("optional").and_then(Value::as_bool) == Some(true)
        }
    }
}

/// Participants object for a write. On update, `preserved` is
/// the stored participants map: entries for attendees still on
/// the list keep their stored object verbatim (roles,
/// participationStatus, name), and non-attendee entries (the
/// owner above all) are kept even though they never appear in
/// the contract attendee list. A matched non-attendee who is
/// now listed as an attendee is promoted in place: the
/// attendee role is added and every other stored role/field
/// is preserved, so they are not silently matched away and
/// left a non-attendee. Only genuinely new attendees get a
/// fresh attendee entry; removed attendees drop out.
fn build_participants(
    attendees: &[String],
    preserved: Option<&Map<String, Value>>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let mut matched: Vec<String> = Vec::new();
    if let Some(stored) = preserved {
        for (key, participant) in stored {
            let email = participant_email(participant);
            let keep = !participant_is_attendee(participant)
                || email
                    .as_ref()
                    .is_some_and(|e| attendees.iter().any(|a| a.to_lowercase() == *e));
            if keep {
                let listed = email
                    .as_ref()
                    .is_some_and(|e| attendees.iter().any(|a| a.to_lowercase() == *e));
                if let Some(email) = email {
                    matched.push(email);
                }
                let mut participant = participant.clone();
                if listed && !participant_is_attendee(&participant) {
                    if let Some(roles) = participant.get_mut("roles").and_then(Value::as_object_mut)
                    {
                        roles.insert("attendee".into(), json!(true));
                    }
                }
                out.insert(key.clone(), participant);
            }
        }
    }
    let mut next = 1usize;
    for email in attendees {
        if matched.contains(&email.to_lowercase()) {
            continue;
        }
        while out.contains_key(&format!("p{next}")) {
            next += 1;
        }
        out.insert(
            format!("p{next}"),
            json!({
                "@type": "Participant",
                "sendTo": { "imip": format!("mailto:{}", mailto_encode(email)) },
                "roles": { "attendee": true },
            }),
        );
        next += 1;
    }
    out
}

/// Contract input -> JSCalendar event object. With `patch` set the
/// object is a JMAP update patch: every clearable field is present,
/// `null` where the input clears it, and the identity fields
/// (`@type`, `calendarIds`) are left out so an update can never
/// move the event to another calendar. Without it, absent fields
/// are omitted entirely (create).
fn event_to_jscalendar(
    calendar_id: &str,
    input: &CalendarEventInput,
    patch: bool,
) -> Result<Value, MailError> {
    event_to_jscalendar_preserving(calendar_id, input, patch, None)
}

fn event_to_jscalendar_preserving(
    calendar_id: &str,
    input: &CalendarEventInput,
    patch: bool,
    preserved_participants: Option<&Map<String, Value>>,
) -> Result<Value, MailError> {
    let start = parse_local(&input.start)
        .ok_or_else(|| MailError::Protocol(format!("bad event start: {}", input.start)))?;
    let end = parse_local(&input.end)
        .ok_or_else(|| MailError::Protocol(format!("bad event end: {}", input.end)))?;
    // All-day events are date-only on the wire: force midnight so
    // a stray time-of-day cannot shift the blocked day.
    let (start, end) = if input.all_day {
        let midnight = |t: NaiveDateTime| {
            t.date()
                .and_hms_opt(0, 0, 0)
                .ok_or_else(|| MailError::Protocol("bad all-day date".into()))
        };
        (midnight(start)?, midnight(end)?)
    } else {
        (start, end)
    };
    if end < start {
        return Err(MailError::Protocol("event end before start".into()));
    }
    // All-day end is exclusive; end == start is one day, never
    // a stored P0D other clients read as zero days.
    let end = if input.all_day && end == start {
        end + Duration::days(1)
    } else {
        end
    };
    if end - start > Duration::days(MAX_EVENT_DURATION_DAYS) {
        return Err(MailError::Protocol(
            "event duration over the five-year read cap".into(),
        ));
    }
    if let Some(minutes) = input.reminder_minutes {
        if !(0..=60 * 24 * 366).contains(&minutes) {
            return Err(MailError::Protocol("reminder out of range".into()));
        }
    }
    if let Some(rule) = &input.recurrence_rule {
        if !validate_recurrence_rule(rule) {
            return Err(MailError::Protocol("bad recurrence rule".into()));
        }
    }
    let mut obj = Map::new();
    if !patch {
        obj.insert("@type".into(), json!("Event"));
        obj.insert("calendarIds".into(), json!({ calendar_id: true }));
    }
    obj.insert("title".into(), json!(input.title));
    obj.insert("start".into(), json!(format_local(start)));
    obj.insert("timeZone".into(), json!(input.timezone));
    // JSCalendar duration is nominal: the server adds it to the
    // local start in the event timezone, so the wall-clock end
    // is preserved across a DST transition and the absolute
    // elapsed time is whatever the zone makes of it. The
    // contract start/end are wall times, so the naive
    // difference is the correct duration to store.
    obj.insert(
        "duration".into(),
        json!(format_duration(end - start, input.all_day)),
    );
    obj.insert("showWithoutTime".into(), json!(input.all_day));

    let description = input
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    let location = input
        .location
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty());
    let participants = build_participants(&input.attendees, preserved_participants);

    // (field, value when set) for every clearable field.
    let clearable: [(&str, Option<Value>); 5] = [
        ("description", description.map(|d| json!(d))),
        (
            "locations",
            location.map(|name| json!({ "loc1": { "@type": "Location", "name": name } })),
        ),
        (
            "participants",
            (!participants.is_empty()).then_some(Value::Object(participants)),
        ),
        (
            "recurrenceRule",
            // An opaque carried rule wins verbatim; only without
            // one does the enum synthesize the simple rule.
            input.recurrence_rule.clone().or_else(|| {
                (input.recurrence != Recurrence::None).then(
                    || json!({ "@type": "RecurrenceRule", "frequency": input.recurrence.as_str() }),
                )
            }),
        ),
        (
            "alerts",
            input.reminder_minutes.map(|minutes| {
                json!({ "a1": {
                    "@type": "Alert",
                    "trigger": {
                        "@type": "OffsetTrigger",
                        "offset": format_reminder_offset(minutes),
                    },
                    "action": "display",
                } })
            }),
        ),
    ];
    for (field, value) in clearable {
        match value {
            Some(v) => {
                obj.insert(field.into(), v);
            }
            None if patch => {
                obj.insert(field.into(), Value::Null);
            }
            None => {}
        }
    }
    Ok(Value::Object(obj))
}

/// JSCalendar event object -> contract event. `calendar_id` is the
/// calendar the caller asked about; it wins when the event lists
/// several, otherwise the first listed calendar is used. No
/// guessed values are invented: an absent duration is the
/// JSCalendar default `PT0S`, an absent/null time zone reads as
/// empty (unknown, so an edit must supply one instead of
/// writing back a guessed UTC), and a present but unparseable,
/// negative, or absurd duration skips the event entirely rather
/// than replacing it with a made-up length.
fn event_from_jscalendar(calendar_id: &str, v: &Value) -> Option<CalendarEvent> {
    let id = v["id"].as_str()?.to_string();
    let start_raw = v["start"].as_str()?;
    let start = parse_local(start_raw)?;
    let all_day = v["showWithoutTime"].as_bool().unwrap_or(false);
    let duration = match v.get("duration") {
        None | Some(Value::Null) => Duration::zero(),
        Some(raw) => {
            let parsed = raw.as_str().and_then(parse_duration)?;
            // Five years is beyond any real event; past that the
            // server value is corrupt and the event is skipped.
            // Writes are bound to the same cap, so a skipped
            // event is never one this contract created.
            if parsed < Duration::zero() || parsed > Duration::days(MAX_EVENT_DURATION_DAYS) {
                return None;
            }
            parsed
        }
    };
    // A zero-length all-day event is one day (exclusive end);
    // a zero-length timed event stays zero here and gets its
    // display hour in the web layer only, never written back.
    let duration = if all_day && duration == Duration::zero() {
        Duration::days(1)
    } else {
        duration
    };
    let end = start.checked_add_signed(duration)?;
    // Fail closed on calendar identity: an event with no
    // calendarIds gets an empty calendar, never the caller's
    // path calendar, so update/delete verification against the
    // named calendar cannot pass on a guess.
    let calendar = v["calendarIds"]
        .as_object()
        .and_then(|ids| {
            if ids.contains_key(calendar_id) {
                Some(calendar_id.to_string())
            } else {
                ids.keys().next().cloned()
            }
        })
        .unwrap_or_default();
    let location = v["locations"]
        .as_object()
        .and_then(|locs| locs.values().next())
        .and_then(|loc| loc["name"].as_str())
        .map(str::to_string);
    let mut attendees: Vec<String> = v["participants"]
        .as_object()
        .map(|parts| {
            parts
                .values()
                .filter(|p| participant_is_attendee(p))
                .filter_map(participant_email)
                .collect()
        })
        .unwrap_or_default();
    attendees.sort();
    attendees.dedup();
    // Stalwart writes the singular recurrenceRule; accept the
    // plural list form too so a foreign server still reads back.
    // The raw rule is carried opaque either way. Several plural
    // rules cannot be carried as one, so they read as a rule
    // that is present but unsupported (edits are refused).
    let recurrence_rule = match v.get("recurrenceRule") {
        Some(rule) if !rule.is_null() => Some(rule.clone()),
        _ => match v["recurrenceRules"].as_array() {
            Some(rules) if rules.len() == 1 => Some(rules[0].clone()),
            Some(rules) if !rules.is_empty() => {
                Some(json!({ "@type": "RecurrenceRule", "frequency": "multiple" }))
            }
            _ => None,
        },
    };
    let frequency = recurrence_rule
        .as_ref()
        .and_then(|rule| rule["frequency"].as_str());
    let reminder_minutes = v["alerts"]
        .as_object()
        .and_then(|alerts| alerts.values().next())
        .and_then(|alert| alert["trigger"]["offset"].as_str())
        .and_then(reminder_minutes_from_offset);
    Some(CalendarEvent {
        id,
        calendar_id: calendar,
        title: v["title"].as_str().unwrap_or_default().to_string(),
        start: format_local(start),
        end: format_local(end),
        all_day,
        timezone: v["timeZone"].as_str().unwrap_or_default().to_string(),
        location,
        description: v["description"].as_str().map(str::to_string),
        attendees,
        recurrence: frequency
            .and_then(Recurrence::parse)
            .unwrap_or(Recurrence::None),
        recurrence_rule,
        reminder_minutes,
    })
}

/// A `notCreated`/`notUpdated`/`notDestroyed` entry as an error:
/// `notFound` stays NotFound, anything else is a protocol refusal
/// carrying the server description.
fn set_error(entry: &Value, what: &str) -> MailError {
    if entry["type"].as_str() == Some("notFound") {
        return MailError::NotFound;
    }
    MailError::Protocol(format!("{what}: {entry}"))
}

impl JmapClient {
    /// Every calendar in the account. When the server marks none
    /// as default, the first calendar is reported as default so
    /// the caller always has one to preselect.
    pub async fn list_calendars(
        &self,
        user: &str,
        pass: &str,
        account: &str,
    ) -> Result<Vec<CalendarInfo>, MailError> {
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["Calendar/get", { "accountId": account, "ids": null }, "c"]]),
            )
            .await?;
        let mut calendars: Vec<CalendarInfo> = r[0]["list"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|c| {
                        Some(CalendarInfo {
                            id: c["id"].as_str()?.to_string(),
                            name: c["name"]
                                .as_str()
                                .filter(|n| !n.trim().is_empty())
                                .unwrap_or("Calendar")
                                .to_string(),
                            is_default: c["isDefault"].as_bool().unwrap_or(false),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !calendars.is_empty() && !calendars.iter().any(|c| c.is_default) {
            calendars[0].is_default = true;
        }
        Ok(calendars)
    }

    /// Events in one calendar overlapping the `after`/`before`
    /// window, recurrences expanded by the server. Both bounds
    /// are required: expanding recurrences over an unbounded
    /// window can materialize forever, so an unbounded or
    /// over-wide (>370 days) request is refused here even if a
    /// caller forgets to check. The filter always carries an
    /// explicit timeZone (the caller's, or UTC): without one
    /// the server reads the bounds in its own default zone and
    /// the window silently shifts. Results are sorted by start
    /// on the server, the total is counted, and a window with
    /// more events than the cap is an error, never a silently
    /// truncated list that looks complete. Events the mapping
    /// cannot read are counted in `skipped`, never fatal.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_events_detailed(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        after: Option<&str>,
        before: Option<&str>,
        timezone: Option<&str>,
    ) -> Result<CalendarEventPage, MailError> {
        const MAX_WINDOW_DAYS: i64 = 370;
        const QUERY_PAGE: usize = 1000;
        const GET_CHUNK: usize = 100;
        const MAX_EVENTS: usize = 10_000;
        let (after_raw, before_raw) = match (after, before) {
            (Some(a), Some(b)) => (a, b),
            _ => {
                return Err(MailError::Protocol(
                    "calendar window bounds required".into(),
                ))
            }
        };
        let after_dt = parse_local(after_raw)
            .ok_or_else(|| MailError::Protocol("bad calendar window bound".into()))?;
        let before_dt = parse_local(before_raw)
            .ok_or_else(|| MailError::Protocol("bad calendar window bound".into()))?;
        if before_dt <= after_dt || before_dt - after_dt > Duration::days(MAX_WINDOW_DAYS) {
            return Err(MailError::Protocol("calendar window too wide".into()));
        }
        let tz = timezone.filter(|tz| !tz.is_empty()).unwrap_or("UTC");
        let mut filter = Map::new();
        filter.insert("inCalendar".into(), json!(calendar_id));
        filter.insert("after".into(), json!(format_local(after_dt)));
        filter.insert("before".into(), json!(format_local(before_dt)));
        // timeZone is a CalendarEvent/query argument, not a
        // filter property. Inside the filter Stalwart answers
        // unsupportedFilter "timeZone" (proven live 22 Dec 2026,
        // calendar events 502 while Calendar/get worked).
        let mut ids: Vec<Value> = Vec::new();
        let mut total: Option<usize> = None;
        loop {
            let r = self
                .call_using(
                    user,
                    pass,
                    &USING_CALENDARS,
                    json!([["CalendarEvent/query", {
                        "accountId": account,
                        "filter": Value::Object(filter.clone()),
                        "sort": [{ "property": "start", "isAscending": true }],
                        "expandRecurrences": true,
                        "timeZone": tz,
                        "limit": QUERY_PAGE,
                        "position": ids.len(),
                        "calculateTotal": true,
                    }, "q"]]),
                )
                .await?;
            if let Some(t) = r[0]["total"].as_u64() {
                total = Some(t as usize);
            }
            let page: Vec<Value> = r[0]["ids"].as_array().cloned().unwrap_or_default();
            let page_len = page.len();
            ids.extend(page);
            if page_len < QUERY_PAGE || ids.len() >= MAX_EVENTS {
                break;
            }
        }
        check_query_complete(total, ids.len(), MAX_EVENTS)?;
        let mut raw_events: Vec<Value> = Vec::new();
        let mut skipped = 0usize;
        for chunk in ids.chunks(GET_CHUNK) {
            let r = self
                .call_using(
                    user,
                    pass,
                    &USING_CALENDARS,
                    json!([["CalendarEvent/get", { "accountId": account, "ids": chunk }, "g"]]),
                )
                .await?;
            let list = r[0]["list"].as_array().cloned().unwrap_or_default();
            skipped += chunk.len().saturating_sub(list.len());
            raw_events.extend(list);
        }
        // Expanded occurrences name their base event; fetch the
        // masters so an edit can start from the series start,
        // not the occurrence the user clicked.
        let mut base_ids: Vec<String> = Vec::new();
        for v in &raw_events {
            if let Some(base) = base_event_id(v) {
                if !base_ids.contains(&base) {
                    base_ids.push(base);
                }
            }
        }
        let mut master_starts: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for chunk in base_ids.chunks(GET_CHUNK) {
            let r = self
                .call_using(
                    user,
                    pass,
                    &USING_CALENDARS,
                    json!([["CalendarEvent/get", { "accountId": account, "ids": chunk }, "g"]]),
                )
                .await?;
            if let Some(list) = r[0]["list"].as_array() {
                for v in list {
                    if let (Some(id), Some(start)) = (v["id"].as_str(), v["start"].as_str()) {
                        if let Some(start) = normalize_local(start) {
                            master_starts.insert(id.to_string(), start);
                        }
                    }
                }
            }
        }
        let mut events: Vec<CalendarEventDetail> = Vec::new();
        for v in &raw_events {
            let Some(event) = event_from_jscalendar(calendar_id, v) else {
                skipped += 1;
                continue;
            };
            let (series_id, master_start) = match base_event_id(v) {
                Some(base) => {
                    let master = master_starts.get(&base).cloned();
                    (base, master)
                }
                None => (event.id.clone(), Some(event.start.clone())),
            };
            events.push(CalendarEventDetail {
                event,
                master_start,
                series_id,
            });
        }
        events.sort_by(|a, b| {
            a.event
                .start
                .cmp(&b.event.start)
                .then_with(|| a.event.id.cmp(&b.event.id))
        });
        Ok(CalendarEventPage { events, skipped })
    }

    /// Plain event list for callers that only need busy times.
    /// Truncation still errors (a partial busy list would
    /// double-book); skipped unreadable events are dropped as
    /// before, the detailed form surfaces their count.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_events(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        after: Option<&str>,
        before: Option<&str>,
        timezone: Option<&str>,
    ) -> Result<Vec<CalendarEvent>, MailError> {
        Ok(self
            .list_events_detailed(user, pass, account, calendar_id, after, before, timezone)
            .await?
            .events
            .into_iter()
            .map(|d| d.event)
            .collect())
    }

    /// Create one event. Returns the event as stored and
    /// whether the re-read succeeded: on re-read failure the
    /// input is echoed with the new id and the flag is false,
    /// so the caller can mark the response partial instead of
    /// presenting a guess as the stored event. A carried
    /// recurrence rule is refused on create: the enum is the
    /// only rule a new event may get, foreign rules only ever
    /// round-trip on update.
    pub async fn create_event_detailed(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        input: &CalendarEventInput,
    ) -> Result<(CalendarEvent, bool), MailError> {
        if input.recurrence_rule.is_some() {
            return Err(MailError::Protocol(
                "invalid_recurrence_rule: create takes the recurrence enum only".into(),
            ));
        }
        let event = event_to_jscalendar(calendar_id, input, false)?;
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/set", {
                    "accountId": account,
                    "create": { "n": event },
                }, "s"]]),
            )
            .await?;
        let id = match r[0]["created"]["n"]["id"].as_str() {
            Some(id) => id.to_string(),
            None => return Err(set_error(&r[0]["notCreated"]["n"], "event not created")),
        };
        match self.get_event(user, pass, account, calendar_id, &id).await {
            Ok(Some(stored)) => Ok((stored, true)),
            _ => Ok((CalendarEvent::from_input(id, calendar_id, input), false)),
        }
    }

    pub async fn create_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        input: &CalendarEventInput,
    ) -> Result<CalendarEvent, MailError> {
        Ok(self
            .create_event_detailed(user, pass, account, calendar_id, input)
            .await?
            .0)
    }

    /// Replace an event's writable fields (full-field patch:
    /// cleared fields are sent as null). A synthetic occurrence
    /// id resolves to its base event first, so an edit always
    /// edits the series, never one occurrence or a truncated
    /// series. A carried recurrence rule must be the stored
    /// rule verbatim; a foreign stored rule with no carried
    /// rule is refused unless `recurrence_changed` says the
    /// user deliberately picked a new repeat option. Stored
    /// participants are preserved (see `build_participants`).
    /// Returns the stored event plus the re-read flag, as
    /// create does.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_event_detailed(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        event_id: &str,
        input: &CalendarEventInput,
        recurrence_changed: bool,
    ) -> Result<(CalendarEvent, bool), MailError> {
        let (series_id, raw) = self
            .resolve_series(user, pass, account, event_id)
            .await?
            .ok_or(MailError::NotFound)?;
        let existing = event_from_jscalendar(calendar_id, &raw).ok_or(MailError::NotFound)?;
        if existing.calendar_id != calendar_id {
            return Err(MailError::NotFound);
        }
        check_rule_binding(
            existing.recurrence_rule.as_ref(),
            input.recurrence_rule.as_ref(),
            recurrence_changed,
        )?;
        let preserved = raw["participants"].as_object();
        let patch = event_to_jscalendar_preserving(calendar_id, input, true, preserved)?;
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/set", {
                    "accountId": account,
                    "update": { &series_id: patch },
                }, "s"]]),
            )
            .await?;
        if r[0]["updated"].get(&series_id).is_none() {
            return Err(set_error(
                &r[0]["notUpdated"][&series_id],
                "event not updated",
            ));
        }
        match self
            .get_event(user, pass, account, calendar_id, &series_id)
            .await
        {
            Ok(Some(stored)) => Ok((stored, true)),
            _ => Ok((
                CalendarEvent::from_input(series_id, calendar_id, input),
                false,
            )),
        }
    }

    pub async fn update_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        event_id: &str,
        input: &CalendarEventInput,
    ) -> Result<CalendarEvent, MailError> {
        Ok(self
            .update_event_detailed(user, pass, account, calendar_id, event_id, input, false)
            .await?
            .0)
    }

    /// Destroy one event in the named calendar. A synthetic
    /// occurrence id destroys its whole series, matching the
    /// contract. A missing event, or one that lives in another
    /// calendar (including one with no calendarIds at all), is
    /// NotFound: the calendar in the route is verified, never
    /// decorative.
    pub async fn delete_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        event_id: &str,
    ) -> Result<(), MailError> {
        let (series_id, raw) = self
            .resolve_series(user, pass, account, event_id)
            .await?
            .ok_or(MailError::NotFound)?;
        let existing = event_from_jscalendar(calendar_id, &raw).ok_or(MailError::NotFound)?;
        if existing.calendar_id != calendar_id {
            return Err(MailError::NotFound);
        }
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/set", {
                    "accountId": account,
                    "destroy": [&series_id],
                }, "s"]]),
            )
            .await?;
        let destroyed = r[0]["destroyed"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(series_id.as_str())));
        if destroyed {
            return Ok(());
        }
        Err(set_error(
            &r[0]["notDestroyed"][&series_id],
            "event not destroyed",
        ))
    }

    /// Raw stored event object by id, unmapped.
    async fn get_event_raw(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        event_id: &str,
    ) -> Result<Option<Value>, MailError> {
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/get", {
                    "accountId": account,
                    "ids": [event_id],
                }, "g"]]),
            )
            .await?;
        Ok(r[0]["list"]
            .as_array()
            .and_then(|list| list.first())
            .cloned())
    }

    /// Resolve an id to its series: a synthetic occurrence id
    /// (expanded instance) resolves through `baseEventId` to
    /// the stored master; any other id is its own series.
    /// Returns the series id and the master's raw object.
    async fn resolve_series(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        event_id: &str,
    ) -> Result<Option<(String, Value)>, MailError> {
        let Some(raw) = self.get_event_raw(user, pass, account, event_id).await? else {
            return Ok(None);
        };
        match base_event_id(&raw) {
            Some(base) if base != event_id => {
                let master = self.get_event_raw(user, pass, account, &base).await?;
                Ok(master.map(|m| (base, m)))
            }
            _ => Ok(Some((event_id.to_string(), raw))),
        }
    }

    /// One event by id, mapped to the contract shape. `None`
    /// when the server has no such event (or it cannot be read
    /// without guessing; see `event_from_jscalendar`).
    pub async fn get_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        event_id: &str,
    ) -> Result<Option<CalendarEvent>, MailError> {
        Ok(self
            .get_event_raw(user, pass, account, event_id)
            .await?
            .and_then(|v| event_from_jscalendar(calendar_id, &v)))
    }
}

/// Base (series) id of an expanded occurrence, when the server
/// marks it synthetic with `baseEventId`.
fn base_event_id(v: &Value) -> Option<String> {
    v["baseEventId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A query window is complete only when every counted id was
/// fetched and the cap was not hit with more behind it. Any
/// other shape is an error: a partial calendar must never
/// look complete (or, for booking, free).
fn check_query_complete(total: Option<usize>, fetched: usize, cap: usize) -> Result<(), MailError> {
    let truncated = match total {
        Some(total) => total > cap || fetched < total,
        None => fetched >= cap,
    };
    if truncated {
        return Err(MailError::Protocol(format!(
            "calendar_truncated: window has more than {cap} events or the query came back short"
        )));
    }
    Ok(())
}

/// Bind a carried recurrence rule to the stored one. Equal
/// rules round-trip; a different carried rule is a swap and
/// is refused; no carried rule over a foreign stored rule is
/// refused unless the user deliberately changed the repeat
/// option, in which case the contract enum replaces it.
fn check_rule_binding(
    stored: Option<&Value>,
    carried: Option<&Value>,
    recurrence_changed: bool,
) -> Result<(), MailError> {
    match (stored, carried) {
        (Some(stored), Some(carried)) if stored == carried => Ok(()),
        (_, Some(_)) => Err(MailError::Protocol(
            "invalid_recurrence_rule: carried rule is not the stored rule".into(),
        )),
        (Some(stored), None) if !recurrence_rule_supported(stored) && !recurrence_changed => {
            Err(MailError::Protocol(
                "unsupported_recurrence: stored rule cannot be expressed; \
                 carry recurrence_rule back or change the repeat option"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{timeout, Duration as TokioDuration},
    };

    fn input() -> CalendarEventInput {
        CalendarEventInput {
            title: "Standup".into(),
            start: "2026-10-01T12:00:00".into(),
            end: "2026-10-01T13:30:00".into(),
            all_day: false,
            timezone: "Europe/Rome".into(),
            location: Some("Room 1".into()),
            description: Some("Daily sync".into()),
            attendees: vec!["b@example.com".into(), "a@example.com".into()],
            recurrence: Recurrence::Weekly,
            recurrence_rule: None,
            reminder_minutes: Some(15),
        }
    }

    #[test]
    fn duration_parse_and_format() {
        let cases = [
            ("PT1H", 3600),
            ("PT1H30M", 5400),
            ("PT45M", 2700),
            ("PT30S", 30),
            ("P1D", 86_400),
            ("P2DT3H", 183_600),
            ("P1W", 604_800),
            ("-PT15M", -900),
            ("PT0S", 0),
            ("P0D", 0),
        ];
        for (text, secs) in cases {
            assert_eq!(
                parse_duration(text).map(|d| d.num_seconds()),
                Some(secs),
                "{text}"
            );
        }
        for bad in [
            "", "P", "PT", "1H", "P1Y", "P1M", "PT1.5H", "P1DT", "PT1X", "P1D2",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad:?}");
        }
        assert_eq!(format_duration(Duration::hours(1), false), "PT1H");
        assert_eq!(format_duration(Duration::minutes(90), false), "PT1H30M");
        assert_eq!(format_duration(Duration::days(2), false), "P2D");
        assert_eq!(
            format_duration(Duration::days(1) + Duration::hours(2), true),
            "PT26H"
        );
        assert_eq!(format_duration(Duration::zero(), false), "PT0S");
        assert_eq!(format_duration(Duration::zero(), true), "P0D");
        assert_eq!(format_duration(Duration::minutes(-15), false), "-PT15M");
        // Roundtrip through both directions.
        for secs in [0, 60, 900, 3600, 5400, 86_400, 183_600] {
            let d = Duration::seconds(secs);
            assert_eq!(parse_duration(&format_duration(d, false)), Some(d));
        }
    }

    #[test]
    fn reminder_offset_roundtrip() {
        assert_eq!(format_reminder_offset(0), "PT0S");
        assert_eq!(format_reminder_offset(15), "-PT15M");
        assert_eq!(format_reminder_offset(90), "-PT1H30M");
        assert_eq!(reminder_minutes_from_offset("-PT1H"), Some(60));
        assert_eq!(reminder_minutes_from_offset("PT0S"), Some(0));
        assert_eq!(reminder_minutes_from_offset("PT15M"), None);
        assert_eq!(reminder_minutes_from_offset("junk"), None);
    }

    #[test]
    fn jscalendar_create_shape() {
        let v = event_to_jscalendar("cal-1", &input(), false).unwrap();
        assert_eq!(v["@type"], "Event");
        assert_eq!(v["calendarIds"], json!({ "cal-1": true }));
        assert_eq!(v["title"], "Standup");
        assert_eq!(v["start"], "2026-10-01T12:00:00");
        assert_eq!(v["timeZone"], "Europe/Rome");
        assert_eq!(v["duration"], "PT1H30M");
        assert_eq!(v["showWithoutTime"], false);
        assert_eq!(v["description"], "Daily sync");
        assert_eq!(v["locations"]["loc1"]["name"], "Room 1");
        assert_eq!(
            v["participants"]["p1"]["sendTo"]["imip"],
            "mailto:b@example.com"
        );
        assert_eq!(v["participants"]["p2"]["roles"]["attendee"], true);
        assert_eq!(v["recurrenceRule"]["frequency"], "weekly");
        assert_eq!(v["alerts"]["a1"]["trigger"]["offset"], "-PT15M");
        assert_eq!(v["alerts"]["a1"]["action"], "display");
    }

    #[test]
    fn jscalendar_patch_clears_fields() {
        let mut bare = input();
        bare.location = None;
        bare.description = Some("  ".into());
        bare.attendees = vec![];
        bare.recurrence = Recurrence::None;
        bare.reminder_minutes = None;
        let v = event_to_jscalendar("cal-1", &bare, true).unwrap();
        assert!(v.get("@type").is_none());
        assert!(v.get("calendarIds").is_none());
        for field in [
            "description",
            "locations",
            "participants",
            "recurrenceRule",
            "alerts",
        ] {
            assert_eq!(v[field], Value::Null, "{field}");
        }
        // Create omits the same fields instead of nulling them.
        let v = event_to_jscalendar("cal-1", &bare, false).unwrap();
        for field in [
            "description",
            "locations",
            "participants",
            "recurrenceRule",
            "alerts",
        ] {
            assert!(v.get(field).is_none(), "{field}");
        }
    }

    #[test]
    fn jscalendar_mapping_roundtrip() {
        let wire = event_to_jscalendar("cal-1", &input(), false).unwrap();
        let mut stored = wire.clone();
        stored["id"] = json!("ev-1");
        let event = event_from_jscalendar("cal-1", &stored).unwrap();
        assert_eq!(event.id, "ev-1");
        assert_eq!(event.calendar_id, "cal-1");
        assert_eq!(event.title, "Standup");
        assert_eq!(event.start, "2026-10-01T12:00:00");
        assert_eq!(event.end, "2026-10-01T13:30:00");
        assert!(!event.all_day);
        assert_eq!(event.timezone, "Europe/Rome");
        assert_eq!(event.location.as_deref(), Some("Room 1"));
        assert_eq!(event.description.as_deref(), Some("Daily sync"));
        // Attendees come back sorted, mailto stripped.
        assert_eq!(event.attendees, vec!["a@example.com", "b@example.com"]);
        assert_eq!(event.recurrence, Recurrence::Weekly);
        assert_eq!(event.reminder_minutes, Some(15));
    }

    #[test]
    fn jscalendar_all_day_and_defaults() {
        let v = json!({
            "id": "ev-2",
            "calendarIds": { "cal-9": true },
            "title": "Holiday",
            "start": "2026-12-25T00:00:00",
            "duration": "P1D",
            "showWithoutTime": true,
        });
        let event = event_from_jscalendar("cal-1", &v).unwrap();
        assert_eq!(event.calendar_id, "cal-9");
        assert!(event.all_day);
        assert_eq!(event.end, "2026-12-26T00:00:00");
        // No timeZone on the wire reads as unknown, not a
        // guessed UTC that an edit would write back.
        assert_eq!(event.timezone, "");
        assert_eq!(event.recurrence, Recurrence::None);
        assert_eq!(event.reminder_minutes, None);
        // No duration at all: the JSCalendar default PT0S, not
        // an invented hour.
        let timed = json!({ "id": "e", "title": "T", "start": "2026-10-01T12:00:00" });
        assert_eq!(
            event_from_jscalendar("c", &timed).unwrap().end,
            "2026-10-01T12:00:00"
        );
        // Present but unparseable / negative / absurd durations
        // skip the event instead of guessing a length.
        for bad in ["junk", "-PT1H", "P99999D", "P999999999999D"] {
            let v = json!({ "id": "e", "title": "T",
                "start": "2026-10-01T12:00:00", "duration": bad });
            assert!(event_from_jscalendar("c", &v).is_none(), "{bad}");
        }
        // Unreadable events are skipped by the list mapping.
        assert!(event_from_jscalendar("c", &json!({ "title": "no id" })).is_none());
    }

    #[test]
    fn huge_duration_never_panics() {
        for bad in [
            "P999999999999D",
            "P999999999999W",
            "PT999999999999H",
            "-P999999999999D",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn foreign_recurrence_carried_opaque() {
        // Yearly with interval/count/byDay: frequency alone does
        // not express it, the raw rule must round-trip.
        let rule = json!({ "@type": "RecurrenceRule", "frequency": "yearly",
            "interval": 2, "count": 5, "byDay": [{ "@type": "NDay", "day": "mo" }] });
        assert!(!recurrence_rule_supported(&rule));
        assert!(recurrence_rule_supported(
            &json!({ "@type": "RecurrenceRule", "frequency": "weekly" })
        ));
        assert!(!recurrence_rule_supported(
            &json!({ "@type": "RecurrenceRule", "frequency": "weekly", "interval": 2 })
        ));
        let v = json!({ "id": "e", "calendarIds": { "cal-1": true }, "title": "T",
            "start": "2026-10-01T12:00:00", "duration": "PT1H",
            "timeZone": "UTC", "recurrenceRule": rule });
        let event = event_from_jscalendar("cal-1", &v).unwrap();
        assert_eq!(event.recurrence, Recurrence::None);
        assert_eq!(event.recurrence_rule, Some(rule.clone()));
        // Carried back through an update patch verbatim.
        let mut carried = input();
        carried.recurrence = Recurrence::None;
        carried.recurrence_rule = Some(rule.clone());
        let patch = event_to_jscalendar("cal-1", &carried, true).unwrap();
        assert_eq!(patch["recurrenceRule"], rule);
    }

    #[test]
    fn all_day_forced_midnight_and_mailto_encoded() {
        let mut ev = input();
        ev.all_day = true;
        ev.start = "2026-12-25T15:30:00".into();
        ev.end = "2026-12-26T09:00:00".into();
        ev.attendees = vec!["a?b&c@example.com".into()];
        let v = event_to_jscalendar("cal-1", &ev, false).unwrap();
        assert_eq!(v["start"], "2026-12-25T00:00:00");
        assert_eq!(v["duration"], "P1D");
        assert_eq!(
            v["participants"]["p1"]["sendTo"]["imip"],
            "mailto:a%3Fb%26c@example.com"
        );
        let mut stored = v.clone();
        stored["id"] = json!("ev-9");
        let back = event_from_jscalendar("cal-1", &stored).unwrap();
        assert_eq!(back.attendees, vec!["a?b&c@example.com"]);
    }

    #[test]
    fn all_day_zero_normalizes_and_duration_capped_on_write() {
        let mut ev = input();
        ev.all_day = true;
        ev.start = "2026-12-25T00:00:00".into();
        ev.end = "2026-12-25T00:00:00".into();
        let v = event_to_jscalendar("cal-1", &ev, false).unwrap();
        assert_eq!(v["duration"], "P1D");
        // Legacy stored P0D reads back as one day.
        let stored = json!({ "id": "e", "calendarIds": { "cal-1": true },
            "title": "T", "start": "2026-12-25T00:00:00",
            "duration": "P0D", "showWithoutTime": true });
        assert_eq!(
            event_from_jscalendar("cal-1", &stored).unwrap().end,
            "2026-12-26T00:00:00"
        );
        // Over the five-year read cap is refused on write.
        let mut long = input();
        long.start = "2026-01-01T09:00:00".into();
        long.end = "2032-01-02T09:00:00".into();
        assert!(event_to_jscalendar("cal-1", &long, false).is_err());
    }

    #[test]
    fn empty_calendar_ids_fail_closed() {
        for v in [
            json!({ "id": "e", "title": "T", "start": "2026-10-01T12:00:00" }),
            json!({ "id": "e", "calendarIds": {}, "title": "T",
                "start": "2026-10-01T12:00:00" }),
        ] {
            let event = event_from_jscalendar("cal-1", &v).unwrap();
            assert_eq!(event.calendar_id, "");
            assert_ne!(event.calendar_id, "cal-1");
        }
    }

    #[test]
    fn owner_not_attendee_and_participants_preserved() {
        let stored = json!({ "id": "e", "calendarIds": { "cal-1": true },
            "title": "T", "start": "2026-10-01T12:00:00", "duration": "PT1H",
            "participants": {
                "own": { "@type": "Participant", "name": "Alice",
                    "sendTo": { "imip": "mailto:alice@example.com" },
                    "roles": { "owner": true } },
                "p9": { "@type": "Participant", "name": "Bob",
                    "sendTo": { "imip": "mailto:bob@example.com" },
                    "roles": { "attendee": true },
                    "participationStatus": "accepted" },
                "p10": { "@type": "Participant",
                    "sendTo": { "imip": "mailto:gone@example.com" },
                    "roles": { "attendee": true } },
            } });
        let event = event_from_jscalendar("cal-1", &stored).unwrap();
        assert_eq!(event.attendees, vec!["bob@example.com", "gone@example.com"]);
        // Edit keeps bob's stored object and the owner entry,
        // drops the removed attendee, adds the new one fresh.
        let mut edit = input();
        edit.attendees = vec!["bob@example.com".into(), "new@example.com".into()];
        let preserved = stored["participants"].as_object().unwrap();
        let patch = event_to_jscalendar_preserving("cal-1", &edit, true, Some(preserved)).unwrap();
        let parts = patch["participants"].as_object().unwrap();
        assert_eq!(parts["own"]["roles"]["owner"], true);
        assert_eq!(parts["p9"]["participationStatus"], "accepted");
        assert_eq!(parts["p9"]["name"], "Bob");
        assert!(!parts.contains_key("p10"));
        assert!(parts
            .values()
            .any(|p| p["sendTo"]["imip"] == "mailto:new@example.com"));
    }

    #[test]
    fn non_attendee_listed_as_attendee_is_promoted() {
        // Owner/informational participants matched by email but
        // now listed as attendees gain the attendee role in
        // place; other roles and fields survive, no duplicate.
        let stored = json!({ "id": "e", "calendarIds": { "cal-1": true },
            "title": "T", "start": "2026-10-01T12:00:00", "duration": "PT1H",
            "participants": {
                "own": { "@type": "Participant", "name": "Alice",
                    "sendTo": { "imip": "mailto:alice@example.com" },
                    "roles": { "owner": true, "chair": true } },
                "info": { "@type": "Participant",
                    "sendTo": { "imip": "mailto:carol@example.com" },
                    "roles": { "informational": true } },
            } });
        let mut edit = input();
        edit.attendees = vec!["alice@example.com".into(), "carol@example.com".into()];
        let preserved = stored["participants"].as_object().unwrap();
        let patch = event_to_jscalendar_preserving("cal-1", &edit, true, Some(preserved)).unwrap();
        let parts = patch["participants"].as_object().unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts["own"]["roles"]["owner"], true);
        assert_eq!(parts["own"]["roles"]["chair"], true);
        assert_eq!(parts["own"]["roles"]["attendee"], true);
        assert_eq!(parts["own"]["name"], "Alice");
        assert_eq!(parts["info"]["roles"]["informational"], true);
        assert_eq!(parts["info"]["roles"]["attendee"], true);
        // Read back: both are attendees now.
        let mut back = patch.clone();
        back["id"] = json!("e");
        back["calendarIds"] = json!({ "cal-1": true });
        let event = event_from_jscalendar("cal-1", &back).unwrap();
        assert_eq!(event.attendees.len(), 2);
        // Not listed: owner stays a non-attendee, unpromoted.
        let mut edit = input();
        edit.attendees = vec![];
        let patch = event_to_jscalendar_preserving("cal-1", &edit, true, Some(preserved)).unwrap();
        let parts = patch["participants"].as_object().unwrap();
        assert_eq!(parts["own"]["roles"].get("attendee"), None);
    }

    #[test]
    fn mailto_decode_non_ascii_never_panics() {
        // '%' followed by a multi-byte char used to slice
        // mid-char. It now decodes literally.
        assert_eq!(
            mailto_decode("a%\u{e9}@example.com"),
            "a%\u{e9}@example.com"
        );
        assert_eq!(mailto_decode("a%3Fb@example.com"), "a?b@example.com");
        assert_eq!(mailto_decode("a%"), "a%");
    }

    #[test]
    fn recurrence_rule_grammar_and_binding() {
        for good in [
            json!({ "@type": "RecurrenceRule", "frequency": "yearly", "interval": 2,
                "count": 5, "byDay": [{ "@type": "NDay", "day": "mo", "nthOfPeriod": 1 }] }),
            json!({ "frequency": "monthly", "until": "2027-01-01T00:00:00",
                "byMonthDay": [1, -1], "byMonth": ["1", "12L", 12] }),
            json!({ "frequency": "weekly", "byDay": ["1MO", "-1FR", "FR"] }),
            // Range edges: hour 23, minute 59, leap second 60.
            json!({ "frequency": "daily", "byHour": [0, 23],
                "byMinute": [0, 59], "bySecond": [0, 60],
                "byMonthDay": [-31, 31], "bySetPosition": [-366, 366] }),
        ] {
            assert!(validate_recurrence_rule(&good), "{good}");
        }
        for bad in [
            json!({ "frequency": "secondly" }),
            json!({ "frequency": "minutely", "interval": 1 }),
            json!({ "frequency": "daily", "interval": 0 }),
            json!({ "frequency": "daily", "interval": -1 }),
            json!({ "frequency": "daily", "count": 0 }),
            json!({ "frequency": "daily", "count": 10001 }),
            json!({ "frequency": "daily", "until": "junk" }),
            json!({ "frequency": "weekly", "byDay": [{ "day": "xx" }] }),
            json!({ "frequency": "weekly", "byDay": ["99MO"] }),
            // Non-ASCII byDay: rejected, never a split_at panic.
            json!({ "frequency": "weekly", "byDay": ["\u{e9}"] }),
            json!({ "frequency": "weekly", "byDay": ["1\u{e9}"] }),
            json!({ "frequency": "weekly", "byDay": ["\u{e9}MO"] }),
            json!({ "frequency": "weekly", "byDay": ["M\u{f6}"] }),
            json!({ "frequency": "weekly", "byDay": ["+1MO"] }),
            json!({ "frequency": "weekly", "byDay": ["0MO"] }),
            json!({ "frequency": "weekly", "byDay": [""] }),
            json!({ "frequency": "monthly", "byMonthDay": [32] }),
            json!({ "frequency": "monthly", "byMonthDay": [0] }),
            json!({ "frequency": "daily", "byMinute": [60] }),
            json!({ "frequency": "daily", "byMinute": [-1] }),
            json!({ "frequency": "daily", "bySecond": [61] }),
            json!({ "frequency": "daily", "byHour": [24] }),
            json!({ "frequency": "monthly", "byMonth": [13] }),
            json!({ "frequency": "monthly", "byMonth": ["0"] }),
            json!({ "frequency": "monthly", "byMonth": ["1LL"] }),
            json!({ "frequency": "monthly", "bySetPosition": [0] }),
            json!({ "frequency": "monthly", "bySetPosition": [367] }),
            json!({ "frequency": "daily", "surprise": true }),
            json!({ "interval": 2 }),
            json!("daily"),
        ] {
            assert!(!validate_recurrence_rule(&bad), "{bad}");
        }
        let stored = json!({ "frequency": "yearly", "interval": 2 });
        assert!(check_rule_binding(Some(&stored), Some(&stored), false).is_ok());
        // Foreign swap and uncarried foreign rule are refused;
        // a deliberate repeat change may replace it.
        let other = json!({ "frequency": "daily", "interval": 3 });
        assert!(check_rule_binding(Some(&stored), Some(&other), false).is_err());
        assert!(check_rule_binding(None, Some(&other), false).is_err());
        assert!(check_rule_binding(Some(&stored), None, false).is_err());
        assert!(check_rule_binding(Some(&stored), None, true).is_ok());
        let bare = json!({ "frequency": "weekly" });
        assert!(check_rule_binding(Some(&bare), None, false).is_ok());
    }

    #[test]
    fn query_truncation_is_an_error() {
        assert!(check_query_complete(Some(5), 5, 10_000).is_ok());
        assert!(check_query_complete(Some(10_000), 10_000, 10_000).is_ok());
        assert!(check_query_complete(Some(10_001), 10_000, 10_000).is_err());
        assert!(check_query_complete(Some(50), 40, 10_000).is_err());
        assert!(check_query_complete(None, 10_000, 10_000).is_err());
        assert!(check_query_complete(None, 3, 10_000).is_ok());
    }

    /// Fake JMAP server for the calendar methods: records request
    /// bodies, answers each method call from a fixed script (the
    /// same loopback pattern as the lib.rs fake).
    struct FakeJmap {
        base_url: String,
        requests: Arc<Mutex<Vec<Value>>>,
    }

    async fn fake_jmap() -> FakeJmap {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let task_requests = requests.clone();
        drop(tokio::spawn(async move {
            loop {
                let Ok(Ok((mut stream, _))) =
                    timeout(TokioDuration::from_secs(5), listener.accept()).await
                else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut expected = None;
                while let Ok(n) = stream.read(&mut chunk).await {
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
                            break;
                        }
                    }
                }
                let Some(end) = header_end else { continue };
                let total = expected.unwrap();
                if bytes.len() < total {
                    continue;
                }
                let body: Value =
                    serde_json::from_slice(&bytes[end + 4..total]).unwrap_or(Value::Null);
                task_requests.lock().unwrap().push(body.clone());
                let payload = fake_response(&body);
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
        }));
        FakeJmap { base_url, requests }
    }

    fn fake_response(body: &Value) -> String {
        let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
        let mut responses = Vec::new();
        for call in &calls {
            let name = call[0].as_str().unwrap_or_default();
            let args = &call[1];
            let result = match name {
                "Calendar/get" => json!({
                    "accountId": "acct-1",
                    "list": [
                        { "id": "cal-1", "name": "Personal", "isDefault": true },
                        { "id": "cal-2", "name": "Team" },
                    ],
                }),
                "CalendarEvent/query" => json!({
                    "accountId": "acct-1",
                    "ids": ["ev-1"],
                    "total": 1,
                }),
                "CalendarEvent/get" => {
                    let ids = args["ids"].as_array().cloned().unwrap_or_default();
                    let list: Vec<Value> = ids
                        .iter()
                        .filter_map(|id| id.as_str())
                        .filter(|id| *id != "ev-missing")
                        .map(|id| {
                            json!({
                                "id": id,
                                "@type": "Event",
                                "calendarIds": { "cal-1": true },
                                "title": "Standup",
                                "start": "2026-10-01T12:00:00",
                                "timeZone": "Europe/Rome",
                                "duration": "PT1H",
                                "showWithoutTime": false,
                                "alerts": { "a1": {
                                    "@type": "Alert",
                                    "trigger": { "@type": "OffsetTrigger", "offset": "-PT1H" },
                                    "action": "display",
                                } },
                            })
                        })
                        .collect();
                    json!({ "accountId": "acct-1", "list": list })
                }
                "CalendarEvent/set" if args.get("create").is_some() => json!({
                    "accountId": "acct-1",
                    "created": { "n": { "id": "ev-new" } },
                    "notCreated": {},
                }),
                "CalendarEvent/set" if args.get("update").is_some() => {
                    let updated: Map<String, Value> = args["update"]
                        .as_object()
                        .map(|update| {
                            update
                                .keys()
                                .filter(|id| id.as_str() != "ev-missing")
                                .map(|id| (id.clone(), Value::Null))
                                .collect()
                        })
                        .unwrap_or_default();
                    let missing = args["update"].get("ev-missing").is_some();
                    json!({
                        "accountId": "acct-1",
                        "updated": updated,
                        "notUpdated": if missing {
                            json!({ "ev-missing": { "type": "notFound" } })
                        } else {
                            json!({})
                        },
                    })
                }
                "CalendarEvent/set" if args.get("destroy").is_some() => {
                    let ids: Vec<&str> = args["destroy"]
                        .as_array()
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let destroyed: Vec<&str> = ids
                        .iter()
                        .copied()
                        .filter(|id| *id != "ev-missing")
                        .collect();
                    json!({
                        "accountId": "acct-1",
                        "destroyed": destroyed,
                        "notDestroyed": if ids.contains(&"ev-missing") {
                            json!({ "ev-missing": { "type": "notFound" } })
                        } else {
                            json!({})
                        },
                    })
                }
                _ => json!({ "type": "unknownMethod" }),
            };
            let method = if result.get("type").is_some() && name != "CalendarEvent/set" {
                "error"
            } else {
                name
            };
            responses.push(json!([method, result, call[2]]));
        }
        serde_json::to_string(&json!({ "methodResponses": responses })).unwrap()
    }

    #[tokio::test]
    async fn calendar_methods_against_fake_jmap() {
        let fake = fake_jmap().await;
        let client = JmapClient::new(fake.base_url.clone());

        let calendars = client
            .list_calendars("alice@example.com", "secret", "acct-1")
            .await
            .unwrap();
        assert_eq!(calendars.len(), 2);
        assert_eq!(calendars[0].id, "cal-1");
        assert!(calendars[0].is_default);
        assert!(!calendars[1].is_default);

        let events = client
            .list_events(
                "alice@example.com",
                "secret",
                "acct-1",
                "cal-1",
                Some("2026-10-01T00:00:00"),
                Some("2026-10-31T23:59:59"),
                Some("Europe/Rome"),
            )
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].end, "2026-10-01T13:00:00");
        assert_eq!(events[0].reminder_minutes, Some(60));

        let created = client
            .create_event("alice@example.com", "secret", "acct-1", "cal-1", &input())
            .await
            .unwrap();
        assert_eq!(created.id, "ev-new");
        // Re-read from the server: the fake stores a 1h Standup.
        assert_eq!(created.title, "Standup");
        assert_eq!(created.end, "2026-10-01T13:00:00");

        let updated = client
            .update_event(
                "alice@example.com",
                "secret",
                "acct-1",
                "cal-1",
                "ev-1",
                &input(),
            )
            .await
            .unwrap();
        assert_eq!(updated.id, "ev-1");

        let missing = client
            .update_event(
                "alice@example.com",
                "secret",
                "acct-1",
                "cal-1",
                "ev-missing",
                &input(),
            )
            .await;
        assert!(matches!(missing, Err(MailError::NotFound)));

        client
            .delete_event("alice@example.com", "secret", "acct-1", "cal-1", "ev-1")
            .await
            .unwrap();
        let missing = client
            .delete_event(
                "alice@example.com",
                "secret",
                "acct-1",
                "cal-1",
                "ev-missing",
            )
            .await;
        assert!(matches!(missing, Err(MailError::NotFound)));

        // Every request carried the calendars capability, and the
        // query carried the contract filter plus expansion.
        let requests = fake.requests.lock().unwrap();
        for req in requests.iter() {
            assert_eq!(
                req["using"],
                json!([
                    "urn:ietf:params:jmap:core",
                    "urn:ietf:params:jmap:calendars"
                ])
            );
        }
        let query = requests
            .iter()
            .find(|r| r["methodCalls"][0][0] == "CalendarEvent/query")
            .expect("query was sent");
        assert_eq!(query["methodCalls"][0][1]["filter"]["inCalendar"], "cal-1");
        assert_eq!(
            query["methodCalls"][0][1]["filter"]["after"],
            "2026-10-01T00:00:00"
        );
        assert_eq!(query["methodCalls"][0][1]["expandRecurrences"], true);
        // Live Stalwart shape: timeZone is a query argument.
        // In the filter it is unsupportedFilter and every
        // event list 502s.
        assert_eq!(query["methodCalls"][0][1]["timeZone"], "Europe/Rome");
        assert!(query["methodCalls"][0][1]["filter"]
            .get("timeZone")
            .is_none());
        assert_eq!(query["methodCalls"][0][1]["calculateTotal"], true);
        assert_eq!(
            query["methodCalls"][0][1]["sort"],
            json!([{ "property": "start", "isAscending": true }])
        );
        let create = requests
            .iter()
            .find(|r| r["methodCalls"][0][1].get("create").is_some())
            .expect("create was sent");
        assert_eq!(
            create["methodCalls"][0][1]["create"]["n"]["calendarIds"],
            json!({ "cal-1": true })
        );
    }
}
