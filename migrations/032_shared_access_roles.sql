-- Shared mailbox access roles (bug-hunt L3): `access_role` now
-- distinguishes rights instead of storing a label nobody enforced.
--
--   viewer  read mail and calendar only
--   editor  viewer plus change mail (send, draft, move, seen,
--           star, labels, folders, filters, signature, calendar
--           events); cannot manage booking pages or grants
--   owner   editor plus manage booking pages (including guest
--           bookings) and grants for this mailbox
--
-- Legacy mapping, chosen so existing teams keep working: the old
-- default role 'member' becomes 'editor' (they could change mail
-- before, they still can; only booking-page and grant management
-- move to owner), and 'manager' becomes 'owner' (it was stored for
-- exactly this future gate). Any other legacy value also becomes
-- 'editor', the old default. New grants default to 'editor'.
--
-- SQLite cannot change a CHECK in place, so the table is rebuilt;
-- the migration runner runs with `PRAGMA foreign_keys=OFF` (see
-- `run_migrations`, same pattern as migration 020) and the
-- post-migration FK guard proves no orphan was introduced.
CREATE TABLE mailbox_access_new (
    mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    access_role TEXT NOT NULL DEFAULT 'editor'
        CHECK (access_role IN ('viewer', 'editor', 'owner')),
    created_at TEXT NOT NULL,
    created_by TEXT REFERENCES app_users(id) ON DELETE SET NULL,
    PRIMARY KEY (mailbox_id, user_id)
);

INSERT INTO mailbox_access_new
    (mailbox_id, user_id, access_role, created_at, created_by)
    SELECT mailbox_id, user_id,
           CASE access_role
               WHEN 'manager' THEN 'owner'
               WHEN 'viewer' THEN 'viewer'
               WHEN 'owner' THEN 'owner'
               ELSE 'editor'
           END,
           created_at, created_by
    FROM mailbox_access;

DROP TABLE mailbox_access;

ALTER TABLE mailbox_access_new RENAME TO mailbox_access;

CREATE INDEX idx_mailbox_access_user ON mailbox_access(user_id);
