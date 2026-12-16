-- Two-factor authentication (Slice A): TOTP second factor for IRIS
-- sign-in, plus one-time recovery codes.
--
-- One row per user. `secret_sealed` is the TOTP shared secret sealed
-- with a key derived from the server secret (iris-auth
-- `seal_totp`), never plaintext: a database dump alone cannot mint
-- codes. `status` is `pending` between enroll and confirm and
-- `active` after the user proves the authenticator works; only
-- `active` rows gate sign-in. A pending row expires
-- (`pending_expires_at`, 10 minutes) and a fresh enroll replaces it,
-- so the secret shown once at enroll is the only live pending one.
-- `last_used_step` is the newest TOTP time step ever accepted for
-- this user: a code is accepted only for a step greater than it, so
-- the same code can never be replayed inside its validity window.
--
-- Recovery codes are stored only as SHA-256 hashes of the
-- normalized code (see iris-auth `totp`): the plaintext exists once,
-- in the confirm response. `used_at` makes each code single-use;
-- consuming one is one conditional update.
--
-- This is an IRIS-layer factor. It does not set Stalwart's
-- `otpUrl` credential field: Stalwart then refuses every password
-- sign-in over HTTP Basic, IMAP, POP3, SMTP and ManageSieve (the
-- code can only be entered on its OAuth sign-in page), which would
-- break IRIS sign-in itself, since IRIS verifies the password and
-- mints its per-session app password over Basic. The honest gap,
-- direct mail-protocol sign-in with the account password bypassing
-- this factor, is named in the README.
CREATE TABLE user_totp (
    user_id TEXT PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
    secret_sealed TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active')),
    pending_expires_at TEXT,
    last_used_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    confirmed_at TEXT
);

CREATE TABLE totp_recovery_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_totp_recovery_codes_user ON totp_recovery_codes(user_id);
