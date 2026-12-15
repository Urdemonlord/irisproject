-- Company roles replace the legacy user/admin pair.
--
-- SQLite cannot change a CHECK constraint in place, so app_users is
-- rebuilt. The migration runner (iris-database init_pool) turns
-- foreign_keys OFF on its dedicated migration connection before the
-- migrator opens this transaction and runs foreign_key_check after:
-- with FK enforcement on, DROP TABLE app_users would cascade-delete
-- every child row (sessions, mailboxes, contacts, ...). Legacy
-- 'user' rows become 'member'; 'admin' rows stay 'admin'. No owner
-- is created here: the first owner is bootstrapped at login from
-- IRIS_ADMIN_EMAILS (see README). Existing 'admin' rows stay
-- 'admin' and that role becomes effective at once, including on
-- an install whose IRIS_ADMIN_EMAILS list is empty: the old env
-- gate denied everyone there, the new role gate does not.
CREATE TABLE app_users_new (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member'
        CHECK (role IN ('owner', 'admin', 'member')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled', 'pending')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT INTO app_users_new (id, email, display_name, role, status, created_at, updated_at)
SELECT id, email, display_name,
       CASE role WHEN 'user' THEN 'member' ELSE role END,
       status, created_at, updated_at
FROM app_users;

DROP TABLE app_users;
ALTER TABLE app_users_new RENAME TO app_users;
