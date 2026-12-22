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
//! start; the end is whatever start + duration gives (a one-day
//! event created with end = start + 1 day lists back the same, and
//! a zero-length all-day event round-trips as end == start). The
//! mapping never invents or drops a day.

use crate::{JmapClient, MailError};
use chrono::{Duration, NaiveDate, NaiveDateTime};
use serde::Serialize;
use serde_json::{json, Map, Value};

const USING_CALENDARS: [&str; 2] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:calendars",
];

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
    pub reminder_minutes: Option<i64>,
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
    let mut total = Duration::zero();
    let mut seen = false;
    // Date part: weeks and days only.
    let mut num = String::new();
    for ch in date_part.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
            continue;
        }
        let n: i64 = num.parse().ok()?;
        num.clear();
        total += match ch {
            'W' => Duration::weeks(n),
            'D' => Duration::days(n),
            _ => return None,
        };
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
            total += match ch {
                'H' => Duration::hours(n),
                'M' => Duration::minutes(n),
                'S' => Duration::seconds(n),
                _ => return None,
            };
            seen = true;
        }
        if !num.is_empty() {
            return None;
        }
    }
    seen.then_some(total * sign as i32)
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
    let (sign, secs) = if secs < 0 { ("-", -secs) } else { ("", secs) };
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
    let start = parse_local(&input.start)
        .ok_or_else(|| MailError::Protocol(format!("bad event start: {}", input.start)))?;
    let end = parse_local(&input.end)
        .ok_or_else(|| MailError::Protocol(format!("bad event end: {}", input.end)))?;
    let mut obj = Map::new();
    if !patch {
        obj.insert("@type".into(), json!("Event"));
        obj.insert("calendarIds".into(), json!({ calendar_id: true }));
    }
    obj.insert("title".into(), json!(input.title));
    obj.insert("start".into(), json!(format_local(start)));
    obj.insert("timeZone".into(), json!(input.timezone));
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
    let participants: Map<String, Value> = input
        .attendees
        .iter()
        .enumerate()
        .map(|(i, email)| {
            (
                format!("p{}", i + 1),
                json!({
                    "@type": "Participant",
                    "sendTo": { "imip": format!("mailto:{email}") },
                    "roles": { "attendee": true },
                }),
            )
        })
        .collect();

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
            (input.recurrence != Recurrence::None).then(
                || json!({ "@type": "RecurrenceRule", "frequency": input.recurrence.as_str() }),
            ),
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
/// several, otherwise the first listed calendar is used. Fields
/// the server omits get contract defaults (no duration means one
/// hour, or one day all-day; no time zone means UTC).
fn event_from_jscalendar(calendar_id: &str, v: &Value) -> Option<CalendarEvent> {
    let id = v["id"].as_str()?.to_string();
    let start_raw = v["start"].as_str()?;
    let start = parse_local(start_raw)?;
    let all_day = v["showWithoutTime"].as_bool().unwrap_or(false);
    let duration = v["duration"]
        .as_str()
        .and_then(parse_duration)
        .unwrap_or_else(|| {
            if all_day {
                Duration::days(1)
            } else {
                Duration::hours(1)
            }
        });
    let calendar = v["calendarIds"]
        .as_object()
        .and_then(|ids| {
            if ids.contains_key(calendar_id) {
                Some(calendar_id.to_string())
            } else {
                ids.keys().next().cloned()
            }
        })
        .unwrap_or_else(|| calendar_id.to_string());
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
                .filter_map(|p| p["sendTo"]["imip"].as_str())
                .map(|imip| {
                    imip.strip_prefix("mailto:")
                        .unwrap_or(imip)
                        .trim()
                        .to_string()
                })
                .filter(|email| !email.is_empty())
                .collect()
        })
        .unwrap_or_default();
    attendees.sort();
    attendees.dedup();
    // Stalwart writes the singular recurrenceRule; accept the
    // plural list form too so a foreign server still reads back.
    let frequency = v["recurrenceRule"]["frequency"].as_str().or_else(|| {
        v["recurrenceRules"]
            .as_array()
            .and_then(|rules| rules.first())
            .and_then(|rule| rule["frequency"].as_str())
    });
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
        end: format_local(start + duration),
        all_day,
        timezone: v["timeZone"].as_str().unwrap_or("UTC").to_string(),
        location,
        description: v["description"].as_str().map(str::to_string),
        attendees,
        recurrence: frequency
            .and_then(Recurrence::parse)
            .unwrap_or(Recurrence::None),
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

    /// Events in one calendar overlapping the optional local
    /// `after`/`before` window, recurrences expanded by the
    /// server. Expanded instances carry the master event id (the
    /// contract has no occurrence id), so editing one edits the
    /// series. Events the mapping cannot read are skipped, never
    /// fatal to the whole list.
    pub async fn list_events(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        after: Option<&str>,
        before: Option<&str>,
    ) -> Result<Vec<CalendarEvent>, MailError> {
        let mut filter = Map::new();
        filter.insert("inCalendar".into(), json!(calendar_id));
        if let Some(after) = after {
            filter.insert("after".into(), json!(after));
        }
        if let Some(before) = before {
            filter.insert("before".into(), json!(before));
        }
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/query", {
                    "accountId": account,
                    "filter": Value::Object(filter),
                    "expandRecurrences": true,
                }, "q"]]),
            )
            .await?;
        let ids: Vec<Value> = r[0]["ids"].as_array().cloned().unwrap_or_default();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/get", { "accountId": account, "ids": ids }, "g"]]),
            )
            .await?;
        let mut events: Vec<CalendarEvent> = r[0]["list"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|v| event_from_jscalendar(calendar_id, v))
                    .collect()
            })
            .unwrap_or_default();
        events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.cmp(&b.id)));
        Ok(events)
    }

    /// Create one event; returns it as stored (re-read from the
    /// server, falling back to the input when the re-read fails).
    pub async fn create_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        input: &CalendarEventInput,
    ) -> Result<CalendarEvent, MailError> {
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
        Ok(self
            .get_event(user, pass, account, calendar_id, &id)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| CalendarEvent::from_input(id, calendar_id, input)))
    }

    /// Replace an event's writable fields (full-field patch:
    /// cleared fields are sent as null). Returns the event as
    /// stored, with the same re-read fallback as create.
    pub async fn update_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        event_id: &str,
        input: &CalendarEventInput,
    ) -> Result<CalendarEvent, MailError> {
        let patch = event_to_jscalendar(calendar_id, input, true)?;
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/set", {
                    "accountId": account,
                    "update": { event_id: patch },
                }, "s"]]),
            )
            .await?;
        if r[0]["updated"].get(event_id).is_none() {
            return Err(set_error(
                &r[0]["notUpdated"][event_id],
                "event not updated",
            ));
        }
        Ok(self
            .get_event(user, pass, account, calendar_id, event_id)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| CalendarEvent::from_input(event_id.to_string(), calendar_id, input)))
    }

    /// Destroy one event. A missing event is NotFound.
    pub async fn delete_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        event_id: &str,
    ) -> Result<(), MailError> {
        let r = self
            .call_using(
                user,
                pass,
                &USING_CALENDARS,
                json!([["CalendarEvent/set", {
                    "accountId": account,
                    "destroy": [event_id],
                }, "s"]]),
            )
            .await?;
        let destroyed = r[0]["destroyed"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(event_id)));
        if destroyed {
            return Ok(());
        }
        Err(set_error(
            &r[0]["notDestroyed"][event_id],
            "event not destroyed",
        ))
    }

    async fn get_event(
        &self,
        user: &str,
        pass: &str,
        account: &str,
        calendar_id: &str,
        event_id: &str,
    ) -> Result<Option<CalendarEvent>, MailError> {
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
            .and_then(|v| event_from_jscalendar(calendar_id, v)))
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
        assert_eq!(event.timezone, "UTC");
        assert_eq!(event.recurrence, Recurrence::None);
        assert_eq!(event.reminder_minutes, None);
        // No duration at all: one hour timed, one day all-day.
        let timed = json!({ "id": "e", "title": "T", "start": "2026-10-01T12:00:00" });
        assert_eq!(
            event_from_jscalendar("c", &timed).unwrap().end,
            "2026-10-01T13:00:00"
        );
        // Unreadable events are skipped by the list mapping.
        assert!(event_from_jscalendar("c", &json!({ "title": "no id" })).is_none());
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
            .delete_event("alice@example.com", "secret", "acct-1", "ev-1")
            .await
            .unwrap();
        let missing = client
            .delete_event("alice@example.com", "secret", "acct-1", "ev-missing")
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
