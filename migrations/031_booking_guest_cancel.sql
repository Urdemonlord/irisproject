-- Guest cancel token and booking cap indexes (bug hunt M1, L4).
--
-- A guest booking now mints a cancel token. Only its SHA-256
-- hash is stored, in `guest_cancel_token_hash`; the plain
-- token is returned once in the booking response (and in the
-- confirmation mail to the guest address) and never read back
-- from the database. Rows written before this migration have
-- a NULL hash and can only be cancelled by the owner.
--
-- The indexes back the caps checked inside the booking
-- insert transaction (per guest email per rolling 24h, and
-- the global rolling 24h cap) and the per-user booking page
-- cap checked at page insert.
ALTER TABLE bookings ADD COLUMN guest_cancel_token_hash TEXT;

CREATE UNIQUE INDEX idx_bookings_guest_cancel_token_hash
    ON bookings(guest_cancel_token_hash)
    WHERE guest_cancel_token_hash IS NOT NULL;
CREATE INDEX idx_bookings_guest_email_created
    ON bookings(lower(guest_email), created_at);
CREATE INDEX idx_bookings_created ON bookings(created_at);
CREATE INDEX idx_booking_pages_owner ON booking_pages(owner_user_id);
