-- Company domains (Slice 4): domains an owner/admin added through
-- the Admin Domains wizard. Stalwart is truth for the domain and
-- its DKIM keys; this table mirrors the name and the Stalwart
-- domain id so IRIS can list domains without a management call,
-- and caches the last DNS check result for the Admin UI. The
-- expected DNS records themselves are never stored: they are read
-- fresh from the domain's server-set `dnsZoneFile` on Stalwart,
-- so a DKIM rotation is reflected without an IRIS write.
CREATE TABLE company_domains (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    stalwart_domain_id TEXT NOT NULL,
    created_by TEXT REFERENCES app_users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    last_checked_at TEXT,
    last_check_json TEXT
);
