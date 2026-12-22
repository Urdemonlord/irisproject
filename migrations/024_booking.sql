-- Booking pages (Slice 3): a public page where a guest picks a
-- free slot on one calendar, plus the bookings made through it.
--
-- `booking_pages` holds one row per public page. The slug is the
-- public address (`/book/<slug>`), unique across the install.
-- Working hours are JSON in the page timezone:
-- `{"mon":["09:00","17:00"],...,"sun":null}` with all seven keys.
--
-- The page acts without a session (a guest has none), so creating
-- a page mints a dedicated Stalwart app password and stores it
-- sealed with the server secret alone (`credential_sealed`, the
-- pending-sends pattern). `auth_email` is whose credential it is:
-- the mailbox address for a personal mailbox, the creating
-- member's address for a shared mailbox (a group has no
-- password; `account_id` is then the group account the member
-- opens). `credential_id` is the Stalwart app-password id, kept
-- so deleting the page can destroy the credential. The app
-- password expires 365 days after creation; a page older than
-- that stops serving slots until it is recreated.
--
-- `bookings` holds one row per guest booking. The partial unique
-- index is the double-book guard: two confirmed bookings on one
-- page can never share a start instant, enforced by the database
-- inside the insert, not by a check-then-insert race in the
-- handler. A cancelled booking frees its slot for rebooking.
-- `event_id` is the calendar event created for the booking
-- (NULL until the event exists; the row is inserted first so the
-- unique index arbitrates races before any calendar write).
-- Guest name, email and note live here because the owner needs
-- them; they never enter the audit trail.
CREATE TABLE booking_pages (
    id TEXT PRIMARY KEY,
    mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE CASCADE,
    calendar_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    duration_minutes INTEGER NOT NULL CHECK (duration_minutes IN (15, 30, 45, 60)),
    timezone TEXT NOT NULL,
    buffer_minutes INTEGER NOT NULL DEFAULT 0
        CHECK (buffer_minutes BETWEEN 0 AND 120),
    min_notice_hours INTEGER NOT NULL DEFAULT 0
        CHECK (min_notice_hours BETWEEN 0 AND 720),
    max_days_ahead INTEGER NOT NULL DEFAULT 30
        CHECK (max_days_ahead BETWEEN 1 AND 90),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    working_hours TEXT NOT NULL,
    auth_email TEXT NOT NULL,
    account_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    credential_sealed TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_booking_pages_mailbox ON booking_pages(mailbox_id);

CREATE TABLE bookings (
    id TEXT PRIMARY KEY,
    page_id TEXT NOT NULL REFERENCES booking_pages(id) ON DELETE CASCADE,
    guest_name TEXT NOT NULL,
    guest_email TEXT NOT NULL,
    note TEXT,
    start_utc TEXT NOT NULL,
    end_utc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'confirmed'
        CHECK (status IN ('confirmed', 'cancelled')),
    event_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_bookings_page_start_confirmed
    ON bookings(page_id, start_utc) WHERE status = 'confirmed';
CREATE INDEX idx_bookings_page_start ON bookings(page_id, start_utc);
