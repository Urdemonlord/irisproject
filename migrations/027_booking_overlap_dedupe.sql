-- Booking overlap dedupe and cleanup records (review findings
-- 1, 2, 14). Migration 025 cancelled only exact-start
-- duplicates, so pre-025 double-books that merely overlap
-- (different durations, offset starts, two pages over one
-- calendar) stayed confirmed and kept blocking each other.
--
-- `cancel_reason` says why a booking reads cancelled when the
-- owner did not cancel it (`overlap_dedupe` here,
-- `event_id_store_failed` from the booking handler), and the
-- row keeps its `event_id`, so the owner list shows the
-- cancelled booking together with the calendar event id that
-- still needs removing; cancelling such a row again deletes
-- that event (the cancel handler no longer no-ops on a
-- cancelled row that still carries an event).
--
-- `cleanup_event_id` is the pending-cleanup record for a
-- calendar event whose id could not be stored on the booking
-- and whose immediate delete also failed: the booking is
-- cancelled (slot freed) and the event id survives here for
-- the cancel handler / owner to retry the delete.
--
-- `booking_credential_orphans` records a minted booking-page
-- app password that no live page row owns: recorded right
-- after minting (reason `pending_create`, removed once the
-- page row lands), and kept when destroying it fails on page
-- create/delete (`destroy_failed`) or the seal no longer
-- opens (`seal_unreadable`). The sealed secret is stored so
-- the opportunistic sweep can retry the destroy with the
-- credential itself; without this record a failed destroy
-- left a live credential for 365 days with no id anywhere.
ALTER TABLE bookings ADD COLUMN cancel_reason TEXT;
ALTER TABLE bookings ADD COLUMN cleanup_event_id TEXT;

CREATE TABLE booking_credential_orphans (
    id TEXT PRIMARY KEY,
    auth_email TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    credential_sealed TEXT NOT NULL,
    reason TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_attempt_at TEXT
);

CREATE UNIQUE INDEX idx_booking_credential_orphans_credential
    ON booking_credential_orphans(credential_id);
CREATE INDEX idx_booking_credential_orphans_created
    ON booking_credential_orphans(created_at);

-- Overlap dedupe: walk confirmed bookings in deterministic
-- order (calendar scope, then earliest created, then rowid)
-- and keep a booking only when it overlaps no already-kept
-- booking on the same calendar (mailbox + calendar, across
-- pages; page scope when the calendar identity is missing).
-- Later overlapping bookings are cancelled with
-- `cancel_reason = 'overlap_dedupe'` and keep their
-- `event_id` for owner cleanup. A booking that overlaps only
-- a cancelled duplicate (not a kept booking) stays confirmed:
-- the kept set is the greedy earliest-first maximal set, not
-- one survivor per connected overlap chain. Adjacent bookings
-- (end = start) do not overlap. The walk is O(n^2) in the
-- confirmed-booking count through the JSON kept list; booking
-- tables are owner-scale and this runs once.
-- dedupe-begin
WITH RECURSIVE ordered AS (
    SELECT
        rowid AS rid,
        CASE WHEN mailbox_id IS NOT NULL AND calendar_id IS NOT NULL
             THEN mailbox_id || '|' || calendar_id
             ELSE 'page|' || page_id END AS scope,
        start_utc,
        end_utc,
        ROW_NUMBER() OVER (
            ORDER BY
                CASE WHEN mailbox_id IS NOT NULL AND calendar_id IS NOT NULL
                     THEN mailbox_id || '|' || calendar_id
                     ELSE 'page|' || page_id END,
                created_at,
                rowid
        ) AS rn
    FROM bookings
    WHERE status = 'confirmed'
),
walk(rn, kept_json, cancelled_json) AS (
    SELECT 0, '[]', '[]'
    UNION ALL
    SELECT
        o.rn,
        CASE WHEN EXISTS (
            SELECT 1 FROM json_each(walk.kept_json) k
            WHERE json_extract(k.value, '$[0]') = o.scope
              AND json_extract(k.value, '$[1]') < o.end_utc
              AND o.start_utc < json_extract(k.value, '$[2]')
        ) THEN walk.kept_json
        ELSE json_insert(
            walk.kept_json, '$[#]',
            json_array(o.scope, o.start_utc, o.end_utc))
        END,
        CASE WHEN EXISTS (
            SELECT 1 FROM json_each(walk.kept_json) k
            WHERE json_extract(k.value, '$[0]') = o.scope
              AND json_extract(k.value, '$[1]') < o.end_utc
              AND o.start_utc < json_extract(k.value, '$[2]')
        ) THEN json_insert(walk.cancelled_json, '$[#]', o.rid)
        ELSE walk.cancelled_json
        END
    FROM walk
    JOIN ordered o ON o.rn = walk.rn + 1
)
UPDATE bookings
SET status = 'cancelled',
    cancel_reason = 'overlap_dedupe',
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE rowid IN (
    SELECT value FROM json_each(
        (SELECT cancelled_json FROM walk ORDER BY rn DESC LIMIT 1))
);
-- dedupe-end
