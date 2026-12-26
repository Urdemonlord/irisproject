-- Agent access keys (v1 backend): one key per agent, bound to
-- one personal mailbox of its owner. Only the token hash is
-- stored; the plaintext token is shown once at creation.
-- credential_sealed holds a dedicated mail app password minted
-- for this key (credential_id is its mail-server id, expiry is
-- the key expiry), sealed with a key derived from the server
-- secret and the agent token (auth::seal_agent). It is never
-- the owner's session credential, which dies at logout.
-- credential_destroyed_at marks the app password destroyed on
-- the mail server after revoke/rotate-kill/password-set/disable.
-- mailbox_email is a display snapshot; the mail-server account
-- id is resolved fresh from permanent_mailboxes at auth time.
-- Rotation keeps the old row revoked with a grace_until window;
-- a manual revoke, password set, or user disable clears it.
CREATE TABLE agent_keys (
    key_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    -- RESTRICT, not CASCADE: deleting the mailbox mirror must
    -- never silently drop a key row whose dedicated app
    -- password is still live on the mail server (orphan full
    -- credential). Unlink refuses while any key credential is
    -- undestroyed and removes destroyed-credential rows first.
    mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE RESTRICT,
    mailbox_email TEXT NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    last4 TEXT NOT NULL,
    credential_sealed TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    credential_destroyed_at TEXT,
    scopes_json TEXT NOT NULL,
    folder_allowlist_json TEXT,
    max_age_days INTEGER CHECK (max_age_days IS NULL OR (max_age_days >= 1 AND max_age_days <= 3650)),
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    last_used_ip TEXT,
    daily_limit INTEGER NOT NULL DEFAULT 1000
        CHECK (daily_limit >= 1 AND daily_limit <= 100000),
    rate_per_minute INTEGER NOT NULL DEFAULT 60
        CHECK (rate_per_minute >= 1 AND rate_per_minute <= 600),
    rotated_from TEXT,
    grace_until TEXT
);
CREATE INDEX idx_agent_keys_user ON agent_keys(user_id, created_at);
CREATE INDEX idx_agent_keys_mailbox ON agent_keys(mailbox_id);
CREATE TABLE agent_key_events (
    id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    user_id TEXT,
    event TEXT NOT NULL,
    endpoint TEXT,
    scope TEXT,
    result_count INTEGER,
    ip TEXT,
    status TEXT NOT NULL CHECK (status IN ('allowed', 'denied')),
    cost INTEGER NOT NULL DEFAULT 0,
    detail_json TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_agent_key_events_key_created
    ON agent_key_events(key_id, created_at);
CREATE TABLE agent_drafts (
    draft_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL REFERENCES agent_keys(key_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_agent_drafts_key ON agent_drafts(key_id);
