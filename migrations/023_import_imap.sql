-- IMAP import (Slice B): background jobs that copy mail from a
-- user-supplied IMAP server into the user's own personal mailbox.
--
-- The source app password is never stored. It lives only in the
-- worker task's memory for the length of the job, so a restart
-- cannot resume a job: startup marks queued/running rows
-- `interrupted` and the user starts again. Dedupe makes the rerun
-- skip everything already copied.
--
-- `import_jobs` holds one row per job: source host, port, TLS mode
-- and username (shown in the user's own import history; the
-- password is absent by design), status, live counters and the
-- last error code. Error codes are fixed strings from the API,
-- never raw server text. `cancel_requested` is the cancel flag the
-- worker polls between messages. `limit_reached` says the job
-- stopped on a size or count cap with mail still uncopied, so the
-- UI can say "run import again to continue" instead of "done".
--
-- `import_job_folders` is the per-folder progress the UI shows:
-- source folder name, the IRIS folder it mapped to, and counters.
--
-- `imported_messages` is the dedupe ledger. `message_key_hash` is
-- the SHA-256 of the normalized Message-ID, or of a source
-- identity (host, username hash, folder, UIDVALIDITY, UID) when a
-- message has no Message-ID. The raw Message-ID is not stored.
-- One row per (destination mailbox, key): re-running an import, or
-- importing the same source twice, skips what is already here. A
-- message that exists in the mailbox but was never imported
-- through IRIS is caught by a JMAP header lookup before import,
-- and recorded here when found.
CREATE TABLE import_jobs (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    tls_mode TEXT NOT NULL CHECK (tls_mode IN ('implicit', 'starttls')),
    username TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('queued', 'running', 'completed', 'failed', 'cancelled', 'interrupted')),
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    limit_reached INTEGER NOT NULL DEFAULT 0,
    total_messages INTEGER NOT NULL DEFAULT 0,
    imported INTEGER NOT NULL DEFAULT 0,
    skipped_duplicates INTEGER NOT NULL DEFAULT 0,
    skipped_too_large INTEGER NOT NULL DEFAULT 0,
    failed_messages INTEGER NOT NULL DEFAULT 0,
    bytes_imported INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

-- One active job per user, enforced by the database, not by a
-- check-then-insert race in the handler.
CREATE UNIQUE INDEX idx_import_jobs_one_active_per_user
    ON import_jobs(user_id) WHERE status IN ('queued', 'running');
CREATE INDEX idx_import_jobs_user_created
    ON import_jobs(user_id, created_at DESC);

CREATE TABLE import_job_folders (
    job_id TEXT NOT NULL REFERENCES import_jobs(id) ON DELETE CASCADE,
    source_name TEXT NOT NULL,
    target_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('pending', 'running', 'completed', 'failed', 'skipped')),
    total INTEGER NOT NULL DEFAULT 0,
    imported INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    PRIMARY KEY (job_id, source_name)
);

CREATE TABLE imported_messages (
    mailbox_id TEXT NOT NULL REFERENCES permanent_mailboxes(id) ON DELETE CASCADE,
    message_key_hash TEXT NOT NULL,
    job_id TEXT REFERENCES import_jobs(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (mailbox_id, message_key_hash)
);
