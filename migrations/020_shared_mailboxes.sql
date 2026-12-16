-- Shared mailboxes (Slice 3): a mailbox a team opens together,
-- backed by a Stalwart Group account with no credential of its own.
--
-- `permanent_mailboxes` gains `kind` ('personal' | 'shared') and a
-- `display_name`, and `user_id` becomes nullable: a shared mailbox
-- belongs to no single user, access lives in `mailbox_access`. The
-- CHECK keeps the two shapes apart: personal always has an owner,
-- shared never does. SQLite cannot drop NOT NULL in place, so the
-- table is rebuilt; the migration runner already runs with
-- `PRAGMA foreign_keys=OFF` (see `run_migrations`), child tables
-- reference the table by name, and the post-migration FK guard
-- proves no orphan was introduced. Every row carries over verbatim
-- as 'personal' with an empty display name.
--
-- `mailbox_access` is the IRIS-side grant mirror. Stalwart truth is
-- `memberGroupIds` on each user account; this table is what IRIS
-- authorizes against on every request, so revoking here denies the
-- next request even if the Stalwart write is still catching up.
--
-- `pending_sends.auth_email` records whose credential dispatches a
-- queued send. For personal and linked mailboxes it equals `email`
-- (the From address); for a shared mailbox `email` is the shared
-- address while the credential is the sending member's own, so the
-- sweeper must authenticate as the member, never as the group
-- (a group has no password). NULL on old rows means `email`.
CREATE TABLE permanent_mailboxes_new (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES app_users(id) ON DELETE CASCADE,
    email_address TEXT NOT NULL UNIQUE,
    mail_server_account_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled', 'pending')),
    quota_bytes INTEGER NOT NULL DEFAULT 1073741824,
    kind TEXT NOT NULL DEFAULT 'personal'
        CHECK (kind IN ('personal', 'shared')),
    display_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        (kind = 'personal' AND user_id IS NOT NULL)
        OR (kind = 'shared' AND user_id IS NULL)
    )
);

INSERT INTO permanent_mailboxes_new
    (id, user_id, email_address, mail_server_account_id, status,
     quota_bytes, kind, display_name, created_at, updated_at)
    SELECT id, user_id, email_address, mail_server_account_id, status,
           quota_bytes, 'personal', '', created_at, updated_at
    FROM permanent_mailboxes;

DROP TABLE permanent_mailboxes;

ALTER TABLE permanent_mailboxes_new RENAME TO permanent_mailboxes;

CREATE INDEX idx_mailboxes_user ON permanent_mailboxes(user_id);
CREATE INDEX idx_mailboxes_kind ON permanent_mailboxes(kind);

CREATE TABLE mailbox_access (
    mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    access_role TEXT NOT NULL DEFAULT 'member'
        CHECK (access_role IN ('member', 'manager')),
    created_at TEXT NOT NULL,
    created_by TEXT REFERENCES app_users(id) ON DELETE SET NULL,
    PRIMARY KEY (mailbox_id, user_id)
);

CREATE INDEX idx_mailbox_access_user ON mailbox_access(user_id);

ALTER TABLE pending_sends ADD COLUMN auth_email TEXT;
