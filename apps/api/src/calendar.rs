//! Calendar endpoints: calendars and events across every mailbox
//! the user can open (own personal unlocked, plus shared grants).
//! Events live on the mail server (JMAP calendars, see
//! `iris_mail::calendar`); this module owns access, validation,
//! invite mail, and audit.
//!
//! Access is the same chokepoint as mail: `owned_mailbox` per
//! handler, nonmember 404. Credentials follow the mailbox kind: a
//! shared calendar is opened with the member's own login (the
//! group has no credential), a personal one with that mailbox's
//! session credential (locked linked mailbox -> 403
//! `mailbox_locked`).
use crate::email_address::valid_compose_address;
use crate::{
    check_read_limit, mailbox_creds, owned_mailbox, ApiError, ApiResult, AppState, Creds,
    CurrentUser, OwnedMailbox, S,
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_config::limits::SENDS_PER_HOUR;
use iris_mail::calendar::parse_local;
use iris_mail::{CalendarEventInput, Compose, Recurrence};
use serde::Deserialize;
use serde_json::json;

const MAX_TITLE_CHARS: usize = 200;
const MAX_TIMEZONE_CHARS: usize = 64;
const MAX_ATTENDEES: usize = 50;
const MAX_REMINDER_MINUTES: i64 = 40_320; // four weeks
const MAX_LOCATION_CHARS: usize = 500;
const MAX_DESCRIPTION_CHARS: usize = 10_000;

fn invalid() -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "invalid_event")
}

/// Resolve one mailbox for a calendar handler: access check plus
/// the credential that opens its calendars.
async fn resolve(
    s: &AppState,
    u: &CurrentUser,
    mailbox_id: &str,
) -> Result<(OwnedMailbox, Creds), ApiError> {
    let mb = owned_mailbox(s, u, mailbox_id).await?;
    let creds = if mb.is_shared() {
        u.creds.clone()
    } else {
        mailbox_creds(u, mailbox_id)?.clone()
    };
    Ok((mb, creds))
}

/// GET /api/v1/calendars — every calendar in every accessible
/// mailbox. A mailbox whose calendar fetch fails (or a locked
/// linked mailbox) is skipped and logged; the rest still list.
pub(crate) async fn list_calendars(State(s): S, Extension(u): Extension<CurrentUser>) -> ApiResult {
    check_read_limit(&s, &u).await?;
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id,email_address,kind,mail_server_account_id FROM permanent_mailboxes \
         WHERE status='active' \
           AND (user_id=? \
                OR (kind='shared' AND EXISTS (SELECT 1 FROM mailbox_access ma \
                                              WHERE ma.mailbox_id=permanent_mailboxes.id \
                                                AND ma.user_id=?))) \
         ORDER BY created_at",
    )
    .bind(&u.user_id)
    .bind(&u.user_id)
    .fetch_all(&s.pool)
    .await?;
    let mut calendars = Vec::new();
    for (mailbox_id, email, kind, account_id) in rows {
        let creds = if kind == "shared" {
            Some(u.creds.clone())
        } else {
            u.creds_for(&mailbox_id).cloned()
        };
        let Some(creds) = creds else {
            // Linked but not unlocked in this session: no calendar
            // to show until the user unlocks the mailbox.
            continue;
        };
        match s
            .jmap
            .list_calendars(&creds.user, &creds.pass, &account_id)
            .await
        {
            Ok(list) => {
                for cal in list {
                    calendars.push(json!({
                        "mailbox_id": mailbox_id,
                        "email": email,
                        "kind": kind,
                        "calendar_id": cal.id,
                        "name": cal.name,
                        "is_default": cal.is_default,
                    }));
                }
            }
            Err(e) => {
                tracing::warn!("calendars for mailbox {mailbox_id} skipped: {e}");
            }
        }
    }
    Ok(Json(json!({ "calendars": calendars })).into_response())
}

#[derive(Deserialize)]
pub(crate) struct EventsQuery {
    pub(crate) after: Option<String>,
    pub(crate) before: Option<String>,
}

/// GET .../events?after=&before= — local ISO window bounds.
pub(crate) async fn list_events(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id)): Path<(String, String)>,
    Query(q): Query<EventsQuery>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id).await?;
    for bound in [&q.after, &q.before].into_iter().flatten() {
        if parse_local(bound).is_none() {
            return Err(invalid());
        }
    }
    check_read_limit(&s, &u).await?;
    let events = s
        .jmap
        .list_events(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            q.after.as_deref(),
            q.before.as_deref(),
        )
        .await?;
    Ok(Json(json!({ "events": events })).into_response())
}

/// Event fields as the web sends them. Every field defaults so a
/// missing or empty one lands in `validate` and answers 400
/// `invalid_event`, not an extractor rejection.
#[derive(Deserialize, Default)]
pub(crate) struct EventBody {
    #[serde(default)]
    title: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
    #[serde(default)]
    all_day: bool,
    #[serde(default)]
    timezone: String,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    attendees: Vec<String>,
    #[serde(default = "default_recurrence")]
    recurrence: String,
    #[serde(default)]
    reminder_minutes: Option<i64>,
}

fn default_recurrence() -> String {
    "none".to_string()
}

/// Contract validation. Returns the typed input the mail crate
/// encodes; any failure is the one `invalid_event` error.
fn validate(b: EventBody) -> Result<CalendarEventInput, ApiError> {
    let title = b.title.trim().to_string();
    if title.is_empty() || title.chars().count() > MAX_TITLE_CHARS {
        return Err(invalid());
    }
    let start = parse_local(&b.start).ok_or_else(invalid)?;
    let end = parse_local(&b.end).ok_or_else(invalid)?;
    // Timed events need a positive length; an all-day event may
    // end on its start date (single day, end == start).
    if end < start || (!b.all_day && end == start) {
        return Err(invalid());
    }
    let timezone = b.timezone.trim().to_string();
    if timezone.is_empty() || timezone.chars().count() > MAX_TIMEZONE_CHARS {
        return Err(invalid());
    }
    if b.attendees.len() > MAX_ATTENDEES {
        return Err(invalid());
    }
    let mut attendees: Vec<String> = Vec::with_capacity(b.attendees.len());
    for raw in &b.attendees {
        let email = raw.trim().to_lowercase();
        if !valid_compose_address(&email) {
            return Err(invalid());
        }
        if !attendees.contains(&email) {
            attendees.push(email);
        }
    }
    let recurrence = Recurrence::parse(&b.recurrence).ok_or_else(invalid)?;
    if let Some(minutes) = b.reminder_minutes {
        if !(0..=MAX_REMINDER_MINUTES).contains(&minutes) {
            return Err(invalid());
        }
    }
    let clean = |v: Option<String>, max: usize| -> Result<Option<String>, ApiError> {
        match v {
            Some(text) if text.chars().count() > max => Err(invalid()),
            Some(text) => Ok(Some(text.trim().to_string()).filter(|t| !t.is_empty())),
            None => Ok(None),
        }
    };
    Ok(CalendarEventInput {
        title,
        start: b.start.trim().to_string(),
        end: b.end.trim().to_string(),
        all_day: b.all_day,
        timezone,
        location: clean(b.location, MAX_LOCATION_CHARS)?,
        description: clean(b.description, MAX_DESCRIPTION_CHARS)?,
        attendees,
        recurrence,
        reminder_minutes: b.reminder_minutes,
    })
}

/// Invite mail for a new event, through the same delivery decision
/// as a compose send (relay for external recipients when one is
/// configured, JMAP submission otherwise) but without the undo
/// queue: the event already exists, so the invite goes now. The
/// hourly send quota still applies, reserved the same way the
/// dispatcher reserves it. Any failure is `false`, never an error:
/// a failed invite must not fail event creation.
async fn send_invite(
    s: &AppState,
    u: &CurrentUser,
    mb: &OwnedMailbox,
    creds: &Creds,
    input: &CalendarEventInput,
) -> bool {
    let when = if input.all_day {
        format!(
            "{} (all day, {})",
            &input.start[..10.min(input.start.len())],
            input.timezone
        )
    } else {
        format!(
            "{} to {} ({})",
            input.start.replace('T', " "),
            input.end.replace('T', " "),
            input.timezone
        )
    };
    let mut text = format!(
        "You are invited to \"{}\".\n\nWhen: {}\n",
        input.title, when
    );
    if let Some(location) = &input.location {
        text += &format!("Where: {location}\n");
    }
    if let Some(description) = &input.description {
        text += &format!("\n{description}\n");
    }
    let compose = Compose {
        from: mb.email.clone(),
        to: input.attendees.clone(),
        subject: format!("Invitation: {}", input.title),
        text,
        ..Default::default()
    };
    let external = crate::compose::first_external(s, &compose).is_some();
    if external && s.relay.is_none() && !s.config.send_external {
        tracing::warn!("calendar invite not sent: external sending disabled");
        return false;
    }
    // Reserve one hourly send slot, exactly like dispatch does, so
    // invites cannot bypass the send quota. A refused or failed
    // reservation means no invite.
    let subject = iris_auth::hash_token(&format!("send:{}", u.user_id));
    let slot_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now();
    let reserved = iris_database::sending::reserve_send_slot(
        &s.pool,
        &slot_id,
        &subject,
        &crate::temp::ts(now),
        &crate::temp::ts(now - chrono::Duration::hours(1)),
        SENDS_PER_HOUR,
    )
    .await;
    if !matches!(reserved, Ok(true)) {
        tracing::warn!("calendar invite not sent: send quota reservation refused");
        return false;
    }
    let sent = match (&s.relay, external) {
        (Some(relay), true) => match relay.send(&compose).await {
            Ok(_) => {
                // Filed in Sent afterwards; a failed copy does not
                // undo a delivered invite.
                if let Err(e) = s
                    .jmap
                    .store_sent(&creds.user, &creds.pass, &mb.account_id, &compose, None)
                    .await
                {
                    tracing::error!("calendar invite Sent copy failed: {e}");
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        _ => {
            s.jmap
                .send(&creds.user, &creds.pass, &mb.account_id, &compose, None)
                .await
        }
    };
    if let Err(e) = sent {
        tracing::warn!("calendar invite send failed: {e}");
        let _ = iris_database::sending::refund_send_slot(&s.pool, &slot_id).await;
        return false;
    }
    true
}

async fn audit_event(
    s: &AppState,
    u: &CurrentUser,
    action: &str,
    mailbox_id: &str,
    calendar_id: &str,
    event_id: &str,
    attendees: usize,
) {
    // Ids and counts only: never the title, description, or
    // attendee addresses.
    crate::audit::record(
        &s.pool,
        Some(&u.user_id),
        &u.email,
        action,
        Some("calendar_event"),
        Some(event_id),
        json!({
            "mailbox_id": mailbox_id,
            "calendar_id": calendar_id,
            "event_id": event_id,
            "attendees": attendees,
        }),
        Some(&u.ip),
    )
    .await;
}

/// POST .../events — create, then invite attendees by mail.
pub(crate) async fn create_event(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id)): Path<(String, String)>,
    Json(b): Json<EventBody>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id).await?;
    let input = validate(b)?;
    let event = s
        .jmap
        .create_event(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &input,
        )
        .await?;
    audit_event(
        &s,
        &u,
        crate::audit::CALENDAR_EVENT_CREATE,
        &mailbox_id,
        &calendar_id,
        &event.id,
        input.attendees.len(),
    )
    .await;
    let invite_sent = if input.attendees.is_empty() {
        false
    } else {
        send_invite(&s, &u, &mb, &creds, &input).await
    };
    Ok((
        StatusCode::CREATED,
        Json(json!({ "event": event, "invite_sent": invite_sent })),
    )
        .into_response())
}

/// PATCH .../events/:event_id — full-field replace.
pub(crate) async fn update_event(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id, event_id)): Path<(String, String, String)>,
    Json(b): Json<EventBody>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id).await?;
    let input = validate(b)?;
    let event = s
        .jmap
        .update_event(
            &creds.user,
            &creds.pass,
            &mb.account_id,
            &calendar_id,
            &event_id,
            &input,
        )
        .await?;
    audit_event(
        &s,
        &u,
        crate::audit::CALENDAR_EVENT_UPDATE,
        &mailbox_id,
        &calendar_id,
        &event.id,
        input.attendees.len(),
    )
    .await;
    Ok(Json(json!({ "event": event })).into_response())
}

/// DELETE .../events/:event_id
pub(crate) async fn delete_event(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, calendar_id, event_id)): Path<(String, String, String)>,
) -> ApiResult {
    let (mb, creds) = resolve(&s, &u, &mailbox_id).await?;
    s.jmap
        .delete_event(&creds.user, &creds.pass, &mb.account_id, &event_id)
        .await?;
    audit_event(
        &s,
        &u,
        crate::audit::CALENDAR_EVENT_DELETE,
        &mailbox_id,
        &calendar_id,
        &event_id,
        0,
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> EventBody {
        EventBody {
            title: "Standup".into(),
            start: "2026-10-01T12:00:00".into(),
            end: "2026-10-01T13:00:00".into(),
            all_day: false,
            timezone: "Europe/Rome".into(),
            location: None,
            description: None,
            attendees: vec![],
            recurrence: "none".into(),
            reminder_minutes: None,
        }
    }

    fn assert_invalid(b: EventBody) {
        let err = validate(b).expect_err("must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(err.1, "invalid_event");
    }

    #[test]
    fn valid_event_passes_and_normalizes() {
        let mut b = body();
        b.title = "  Standup  ".into();
        b.attendees = vec![" B@Example.com ".into(), "b@example.com".into()];
        b.recurrence = "weekly".into();
        b.reminder_minutes = Some(15);
        let input = validate(b).unwrap();
        assert_eq!(input.title, "Standup");
        assert_eq!(input.attendees, vec!["b@example.com"]);
        assert_eq!(input.recurrence, Recurrence::Weekly);
        assert_eq!(input.reminder_minutes, Some(15));
    }

    #[test]
    fn validation_rejects_bad_fields() {
        let mut b = body();
        b.title = "   ".into();
        assert_invalid(b);
        let mut b = body();
        b.title = "x".repeat(MAX_TITLE_CHARS + 1);
        assert_invalid(b);
        let mut b = body();
        b.end = b.start.clone(); // timed, zero length
        assert_invalid(b);
        let mut b = body();
        b.end = "2026-10-01T11:00:00".into();
        assert_invalid(b);
        let mut b = body();
        b.start = "not-a-date".into();
        assert_invalid(b);
        let mut b = body();
        b.timezone = String::new();
        assert_invalid(b);
        let mut b = body();
        b.timezone = "x".repeat(MAX_TIMEZONE_CHARS + 1);
        assert_invalid(b);
        let mut b = body();
        b.attendees = vec!["not-an-email".into()];
        assert_invalid(b);
        let mut b = body();
        b.attendees = (0..=MAX_ATTENDEES)
            .map(|i| format!("u{i}@example.com"))
            .collect();
        assert_invalid(b);
        let mut b = body();
        b.recurrence = "yearly".into();
        assert_invalid(b);
        let mut b = body();
        b.reminder_minutes = Some(-1);
        assert_invalid(b);
        let mut b = body();
        b.reminder_minutes = Some(MAX_REMINDER_MINUTES + 1);
        assert_invalid(b);
    }

    #[test]
    fn all_day_same_day_is_valid() {
        let mut b = body();
        b.all_day = true;
        b.start = "2026-12-25".into();
        b.end = "2026-12-25".into();
        assert!(validate(b).is_ok());
        // Reminder bounds are inclusive.
        let mut b = body();
        b.reminder_minutes = Some(0);
        assert!(validate(b).is_ok());
        let mut b = body();
        b.reminder_minutes = Some(MAX_REMINDER_MINUTES);
        assert!(validate(b).is_ok());
    }
}
