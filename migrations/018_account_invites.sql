-- Company user invites and password resets (Slice 2).
--
-- One row per issued token. Only the SHA-256 hash is stored; the raw
-- token exists in the admin's copy link and the user's browser, never
-- in this database or in logs. `purpose` separates the first-password
-- invite (72h) from an admin-issued password reset (1h). The partial
-- unique index enforces one live token per user and purpose: issuing
-- a new token marks the old unused one used in the same transaction,
-- so the old link dies at once. `used_at` covers both consumed and
-- superseded tokens; `expires_at` is checked at accept time.
CREATE TABLE account_invites (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL CHECK (purpose IN ('invite', 'password_reset')),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_by TEXT REFERENCES app_users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_account_invites_live
    ON account_invites(user_id, purpose)
    WHERE used_at IS NULL;

CREATE INDEX idx_account_invites_user ON account_invites(user_id);
