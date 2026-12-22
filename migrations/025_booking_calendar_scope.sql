-- Booking conflict scope (PR #107 review): two booking pages
-- over the same calendar could double-book the same instant,
-- because the unique index and the busy check were scoped to
-- page_id only. Bookings now carry the calendar identity
-- (mailbox + calendar) copied from their page at insert, and
-- a partial unique index guards one confirmed booking per
-- calendar per start instant across all pages. Overlap with
-- a different start (pages with different durations) is
-- checked inside the insert transaction in the handler.
--
-- Existing rows are backfilled from their page. If two pages
-- already double-booked one instant, the earliest booking
-- stays confirmed and later duplicates are cancelled so the
-- index can be created; their calendar events are left for
-- the owner to remove (the cancel handler deletes the event
-- of a confirmed booking, and these rows now read cancelled).
ALTER TABLE bookings ADD COLUMN mailbox_id TEXT;
ALTER TABLE bookings ADD COLUMN calendar_id TEXT;

UPDATE bookings
SET mailbox_id = (SELECT bp.mailbox_id FROM booking_pages bp WHERE bp.id = bookings.page_id),
    calendar_id = (SELECT bp.calendar_id FROM booking_pages bp WHERE bp.id = bookings.page_id);

UPDATE bookings SET status = 'cancelled'
WHERE status = 'confirmed'
  AND mailbox_id IS NOT NULL
  AND EXISTS (
      SELECT 1 FROM bookings earlier
      WHERE earlier.mailbox_id = bookings.mailbox_id
        AND earlier.calendar_id = bookings.calendar_id
        AND earlier.start_utc = bookings.start_utc
        AND earlier.status = 'confirmed'
        AND (earlier.created_at < bookings.created_at
             OR (earlier.created_at = bookings.created_at
                 AND earlier.rowid < bookings.rowid))
  );

CREATE UNIQUE INDEX idx_bookings_calendar_start_confirmed
    ON bookings(mailbox_id, calendar_id, start_utc)
    WHERE status = 'confirmed' AND calendar_id IS NOT NULL;
CREATE INDEX idx_bookings_calendar_start
    ON bookings(mailbox_id, calendar_id, start_utc);
