-- Compose idempotency hardening (review findings 25, 26, 28).
--
-- `payload_hash` binds a send idempotency key to the exact
-- payload (and mailbox) it first queued: the same key with a
-- different body is a 409, not a silent success that drops
-- the second mail. Rows written before this migration have a
-- NULL hash and cannot be verified; they are accepted as
-- before and age out with the existing 7-day prune.
--
-- The prune (`DELETE ... WHERE created_at < ?`) runs inside
-- the send write transaction on every keyed send; without an
-- index it scanned the whole key table under the write lock.
--
-- `compose_draft_keys` extends idempotency to draft create:
-- a draft save whose response was lost duplicates the draft
-- on replay. The key row is claimed before the mail-server
-- save (`draft_id` NULL while in flight) and filled with the
-- created draft id after; a replay answers the stored id.
-- Keys prune after 7 days, matching send keys.
ALTER TABLE compose_send_keys ADD COLUMN payload_hash TEXT;

CREATE INDEX idx_compose_send_keys_created
    ON compose_send_keys(created_at);

CREATE TABLE compose_draft_keys (
    user_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    mailbox_id TEXT NOT NULL,
    draft_id TEXT,
    payload_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, idempotency_key)
);

CREATE INDEX idx_compose_draft_keys_created
    ON compose_draft_keys(created_at);
