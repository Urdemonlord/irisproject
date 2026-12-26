<p align="left">
  <img src="docs/assets/iris-logo.svg" alt="IRIS — self-hosted webmail" width="360">
</p>

# IRIS

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

A self-hosted email platform combining permanent mailboxes and temporary inboxes.

- **Permanent mailboxes** — sign in with your mail-server account; five fixed
  folders (Inbox, Sent, Drafts, Archive, Trash), server-side search,
  plain-text compose with autosave drafts, reply/forward, attachments,
  undo send (10 second window), raw view, and DMARC report previews.
  Rich-text compose (bold, italic, lists, links) sends
  multipart/alternative with a sanitized HTML part, and each mailbox
  can have its own signature, set on the Organize page. Link extra
  mail-server accounts to one login and switch between them from the
  account menu; each keeps its own folders, labels, filters and
  signature, and compose always sends from the active mailbox. Company
  roles (owner, admin, member) gate the Admin page: owner and admin
  see People, quotas, delivery status, and an audit trail of logins,
  sends, role changes, and admin actions; only the owner can change
  roles, and the last active owner cannot be demoted or disabled.
  Owner and admin create company users from Admin, People: the new
  mailbox starts pending with a random password nobody sees, and the
  person sets their own password through a one-time invite link
  (72 hours; reset links live 1 hour). Admins create and manage
  members only. Quota, disable, and enable live on the same page.
  Disable is an IRIS lockout with session revocation; Stalwart has
  no account suspend field, so direct IMAP/JMAP login still works
  while a user is disabled.
- **Temporary inboxes** — anonymous, receive-only addresses that live 1 hour,
  no sign-up. Web UI: `/#/temp`.
- **Transactional email API** — scoped API keys let your own apps send
  auth emails (verify, password reset, sign-in link) through IRIS
  (see [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md)).
- **Separate HTML-mail origin** — HTML bodies can render in an isolated
  origin behind one-time tokens instead of the app origin (see
  [`docs/separate-mail-origin.md`](docs/separate-mail-origin.md)).
- **Content-Security-Policy** — the app shell ships a strict CSP header
  (no inline script, handler or style; Turnstile and Google Fonts hosts
  allowlisted) from the fronting server, and the API stamps the same
  policy on its own responses.

## Documentation

- [PRD](docs/01-PRD.md) — Product Requirements
- [TRD](docs/02-TRD.md) — Technical Requirements
- [AFD](docs/03-AFD.md) — Application Flow
- [DBD](docs/04-DBD.md) — Design Brief
- [BSD](docs/05-BSD.md) — Backend Schema
- [IPD](docs/06-IPD.md) — Implementation Plan
- [Design System](docs/design.md) — UI/UX Design
- [Production Readiness](docs/07-PRODUCTION-READINESS.md) — launch checklist + DNS status
- [Integrations](docs/INTEGRATIONS.md): transactional email API: keys, sending, limits, troubleshooting
- [Roadmap](ROADMAP.md) — what is built and what is planned

## Prerequisites

- Rust stable toolchain (`cargo`)
- Node.js 22 (`npm`)
- A mail server with a JMAP API — IRIS is built against
  [Stalwart](https://stalw.art/) (JMAP on loopback, e.g.
  `http://127.0.0.1:8092`). One account per permanent mailbox, plus one
  catch-all account receiving `*@TEMP_INBOX_DOMAIN`.
- A TLS reverse proxy for production (examples in [`deploy/`](deploy/):
  nginx or Caddy).
- DNS for your domains: MX, SPF, DKIM, DMARC, PTR — see
  [`docs/07-PRODUCTION-READINESS.md`](docs/07-PRODUCTION-READINESS.md) §4.

## Install with your AI agent

The fastest path on a fresh server: paste this into your coding agent
(Claude Code, Codex, Cursor, or any agent with shell access):

```text
Install IRIS on this server. Repo: https://github.com/Urdemonlord/irisproject
Read README.md and docs/07-PRODUCTION-READINESS.md first — do not guess
setup steps from memory.
Ask me for: the public mail domain (e.g. mail.example.com), and whether
a mail server already exists.
If there is no mail server yet, install Stalwart from its official image
(Stalwart is the only mail server IRIS is built against) and create one
permanent account plus one catch-all account for the temp inbox.
Then run: git clone <repo> && ./scripts/install.sh
Follow README Deployment to wire systemd + nginx/Caddy + DNS (MX, SPF,
DKIM, DMARC, PTR). Verify with the README checklist and show me the URLs
plus the health output.
Never commit .env, never print secrets, never invent a domain or DNS
value — ask when unsure.
```

What the agent will ask you (it cannot invent these): the public mail
domain, and whether a mail server already exists.

What [`scripts/install.sh`](scripts/install.sh) does: checks for cargo,
Node.js 22+, npm, openssl and curl; creates `.env` (mode 600) with a
generated `SESSION_SECRET`; builds the release API binary and the web
bundle; warns when the mail server is unreachable.

What it does NOT do: install a mail server, touch DNS, enable systemd
units, issue TLS certificates, or send any mail. Those need your domain
and are covered in [Deployment](#deployment).

## One-package install (Debian/Ubuntu)

Prefer a single install step over the agent flow above? The official
`.deb` bundles IRIS, Stalwart and Caddy with automatic TLS: see
[`packaging/README.md`](packaging/README.md). Its version follows the
IRIS release, and the `.deb`, tarball and `install.sh` are attached
to each GitHub release.

## Quick start (local dev)

```bash
git clone https://github.com/Urdemonlord/irisproject.git
cd irisproject
cp .env.example .env   # then edit: SESSION_SECRET, STALWART_API_URL, TEMP_INBOX_* values
cargo run -p iris-api  # API on http://127.0.0.1:8000 (migrations run on start)
npm --prefix apps/web install
npm --prefix apps/web run dev   # web on http://127.0.0.1:5173, proxies /api + /auth to the API
```

Open http://127.0.0.1:5173, sign in with a mail-server account, or grab a
temporary inbox at `/#/temp`. No seed data and no demo accounts: everything
you see comes from your own mail server.

## Temporary inbox

Anonymous, receive-only, 1-hour addresses at `TEMP_INBOX_DOMAIN`.
Web UI: `/#/temp`. The mail server routes `*@TEMP_INBOX_DOMAIN` to one
catch-all mailbox (`TEMP_INBOX_MAIL_USER`); each inbox sees only messages
whose `To:` is its address and that arrived after creation.

```text
POST /api/v1/temp-inboxes                          -> 201 {id, address, access_token, expires_at, expires_in_seconds}
GET  /api/v1/temp-inboxes/:id                      -> status + countdown   (Authorization: Bearer <access_token>)
GET  /api/v1/temp-inboxes/:id/messages             -> message summaries
GET  /api/v1/temp-inboxes/:id/messages/:message_id -> message detail
```

Wrong/missing token: 404/401. Past `expires_at`: 410 `expired` (row flipped to `expired`).
Limits: 10 creates/hour per IP (`X-Real-IP` trusted only from loopback proxy), 3 active per browser (`iris_temp_client` cookie).
Expired inboxes are purged by the in-process cleanup job (see Deployment). Not yet: extend/delete endpoints, Bcc delivery in the UI (To: header only).

## Stars, labels, folders and filters

Signed-in mailboxes can star messages, tag them with labels, keep their
own folders next to the five standard ones, and run filters on new mail.
Web UI: the sidebar (Starred, your folders and labels) and `/#/organize`.

- **Stars** are the JMAP `$flagged` keyword; **labels** are plain JMAP
  keywords (`a-z 0-9 _ -`, up to 32 chars). Label names are listed in
  SQLite (`mailbox_labels`) so an unused label still exists.
- **Custom folders** are JMAP mailboxes without a role. Only empty folders
  can be deleted; mail is never deleted with a folder.
- **Filters** (`mail_filters`) are compiled into one Sieve script,
  `iris-filters`, installed through JMAP for Sieve (RFC 9661) and made the
  account's active script, so rules run at delivery even when IRIS is
  closed. Activating it deactivates any other active Sieve script on that
  account. Requires a mail server with `urn:ietf:params:jmap:sieve` and the
  `fileinto`, `mailboxid` and `imap4flags` extensions (Stalwart has them).

```text
GET    /api/v1/mailboxes/:mb/messages?view=starred | label=<name> | folder_id=<id> | folder=<role>
POST   /api/v1/mailboxes/:mb/messages/:id/star     {starred}
POST   /api/v1/mailboxes/:mb/messages/:id/labels   {label, on}
POST   /api/v1/mailboxes/:mb/messages/:id/move     {folder} | {folder_id}
GET    /api/v1/mailboxes/:mb/labels                -> {labels: [{name}]}
POST   /api/v1/mailboxes/:mb/labels                {name}
DELETE /api/v1/mailboxes/:mb/labels/:name          (409 if a filter uses it)
POST   /api/v1/mailboxes/:mb/folders               {name}
PATCH  /api/v1/mailboxes/:mb/folders/:id           {name}
DELETE /api/v1/mailboxes/:mb/folders/:id           (409 folder_not_empty / folder_in_use_by_filter)
GET    /api/v1/mailboxes/:mb/filters               -> {filters: [{id, field, value, action, target}]}
POST   /api/v1/mailboxes/:mb/filters               {field: from|to|subject, value, action: move|label|star|read, target}
DELETE /api/v1/mailboxes/:mb/filters/:id
```

Limits: 50 labels, 50 custom folders and 50 filters per mailbox.

## Company people

Owner and admin manage company users in Admin, People (`#/admin`).
Creating a person makes the Stalwart account with a random password
nobody sees, mirrors it as `pending`, and returns a one-time invite
token for the admin to copy as a link (`/#/invite?token=...`, 72
hours). The invitee sets their own password; only then can they sign
in. Reset links (`/#/reset-password?token=...`) live 1 hour, and
accepting one revokes every old session and removes app passwords.
Only token hashes are stored. Admins create and manage members only;
the owner manages everyone and is the only role changer.

```text
GET   /api/v1/company/people?q=&limit=&offset=   -> directory page (owner/admin)
POST  /api/v1/company/people                     {display_name, email, role, quota_bytes?}
                                                 -> 201 {..., invite_token, invite_expires_at}
                                                    409 address_taken, 422 unknown_domain
POST  /api/v1/company/people/:id/invite          -> reissue invite (pending only)
POST  /api/v1/company/people/:id/password-reset  -> reset link (active only)
PATCH /api/v1/company/people/:id/quota           {quota_bytes} -> read-back quota
PATCH /api/v1/company/people/:id/role            {role} (owner only)
POST  /api/v1/company/people/:id/disable         -> IRIS lockout + session revoke
POST  /api/v1/company/people/:id/enable
POST  /api/v1/auth/invite/accept                 {token, password} (public)
POST  /api/v1/auth/password-reset/accept         {token, password} (public)
```

Accept endpoints answer one generic 400 `invalid_token` for wrong,
expired, used, and wrong-purpose tokens, and cap failures at
5/minute/IP like login. A link dies if its issuer is no longer an
active owner or admin entitled to the target's current role. If
the password write succeeded but finishing in IRIS failed, the
same link may retry only that finish for 24 hours, under the same
issuer check; after that, or if the issuer was demoted, an owner
or admin reissues a fresh link. Creating a user, changing quota, and
accepting a link need the Stalwart admin credential below; without
it those endpoints answer 503 `company_unavailable`. Reissuing an
invite, issuing a reset link, disable, and enable only touch the
IRIS mirror, so they still work without the credential, but the
issued link cannot be accepted until it is configured.

## Two-factor authentication

Each person can turn on TOTP two-factor authentication for their
own account in Organize, Security. Setup needs the account
password, shows the secret once (base32 plus an `otpauth://`
setup link for an authenticator app), and turns on only after a
correct code confirms it. Confirming issues 10 recovery codes,
shown once and stored only as hashes; each works once, at
sign-in or to turn the factor off. Sign-in asks for the code
after the password verifies: `POST /auth/login` answers
401 `totp_required` with no code and 401 `totp_invalid` with a
wrong, replayed or used-up one, and no session or app password
is created before the code passes. Codes are single-use inside
their validity window, and failed checks are rate limited per
user. Turning the factor off needs the password and a current
code. The owner can reset another person's factor in Admin,
People (lost authenticator and recovery codes), after step-up
auth with the owner's own account password or code (an app
password or API key does not count); that revokes
their sessions and is audited (`security.totp_reset`), as are
enabling and disabling. The TOTP secret is stored sealed with a
key derived from the server secret, never in plaintext.

```text
GET  /api/v1/account/security                  -> {totp_enabled, totp_pending, recovery_codes_remaining, passkey_enabled}
POST /api/v1/account/security/totp/enroll      {password} -> {secret, otpauth_url, expires_at} (once)
POST /api/v1/account/security/totp/confirm     {code} -> {totp_enabled, recovery_codes} (once)
POST /api/v1/account/security/totp/disable     {password, code}
POST /api/v1/company/people/:id/totp-reset     {password} or {code} (owner only, never on oneself)
POST /auth/login                               {email, password, totp_code?}
```

Honest limits, read before relying on this. The factor gates
IRIS sign-in only. Direct IMAP, POP3, SMTP or JMAP sign-in with
the account password bypasses it, because IRIS does not set
Stalwart's own TOTP (`otpUrl` on the Password credential):
Stalwart then refuses every password sign-in over HTTP Basic and
the mail protocols, since the code can only be entered on its
OAuth sign-in page, and IRIS sign-in itself verifies the
password and mints its per-session app password over Basic.
Setting it would lock enrolled users out of IRIS. Closing this
gap means moving IRIS sign-in to Stalwart OAuth, which is not
done yet. Passkeys are not available yet for the same reason:
a Stalwart passkey signs in only on the OAuth page. A password
reset link does not remove the factor; the owner reset above is
the recovery path when both the authenticator and the recovery
codes are lost. Live behavior against a real Stalwart and a real
authenticator app is not yet verified; tests use a fake mail
server and RFC test vectors.

## Import mail (IMAP)

Each person can copy mail from Gmail or another IMAP server into
their own mailbox, in Organize, Import mail. The import runs as
a background job with per-folder progress and can be cancelled;
cancelling stops after the current message. The source password
is an app password (for Gmail: turn on 2-Step Verification, then
create one at myaccount.google.com/apppasswords; the Google
account password does not work). IRIS keeps that password only
in memory while the job runs. It is never stored in the
database, the audit trail or a log, and a server restart marks
an active job `interrupted` instead of resuming it. Running
import again continues where it stopped, because dedupe skips
mail that is already here.

Import is idempotent per destination mailbox. Messages dedupe
on Message-ID, with a source identity fallback (host, folder,
UIDVALIDITY, UID) for mail without one, and a JMAP header
lookup catches mail that reached the mailbox without IRIS
import. One copy wins: a message in several source folders
(Gmail labels) lands in the first folder walked, canonical
folders first (Inbox, Sent, Drafts, Archive, Trash), and later
copies count as skipped duplicates. Special-use flags map Sent,
Drafts, Archive and Trash; Junk lands in a custom Spam folder;
other folders become custom folders with flattened names. The
duplicate-everything views (All Mail, Starred) are skipped.
Flags carry over as keywords (`$seen`, `$flagged`, `$draft`,
`$answered`) and the original internal date becomes the
received date. EXAMINE plus `BODY.PEEK[]` means the source
mailbox is never marked read by being copied. Messages land
through JMAP `Email/import` with the user's own credentials.

Limits per job: 10,000 messages examined, 25 MB per message
(bigger ones are skipped and counted), 500 MB imported, 100
folders. A job that hits a limit stops with `limit_reached`
set; run import again to continue. One active job per user,
two across the install, five starts per user per hour.

The source host is user-supplied, so the connection is guarded
against SSRF: only ports 993 (implicit TLS) and 143 (STARTTLS),
LOGIN only inside TLS, the host is resolved once, every
resolved address must be public unicast (private, loopback,
link-local, CGNAT, documentation and reserved ranges are
refused, including IPv4-mapped and 6to4 forms), and TCP dials
the validated address directly so DNS rebinding cannot swap it.
TLS still verifies against the original host name.

Import goes to a personal mailbox only. Shared mailboxes are
refused (`import_shared_not_supported`): a shared mailbox is a
Stalwart Group with no credential of its own, member grants can
be revoked mid-job, and imported mail would land in a team
inbox under one member's source credentials. That needs its
own design and is not part of this slice.

```text
POST /api/v1/mailboxes/:mailbox_id/import/imap
     {host, port, tls: "implicit"|"starttls", username, password}
     -> 202 {job}, 400 import_host_blocked, 403 import_shared_not_supported,
        409 import_already_running, 429 import_busy / import_too_many_starts
GET  /api/v1/mailboxes/:mailbox_id/import/jobs        -> {jobs} with folder progress
GET  /api/v1/mailboxes/:mailbox_id/import/jobs/:id    -> {job}
POST /api/v1/mailboxes/:mailbox_id/import/jobs/:id/cancel
```

Job statuses: `queued`, `running`, `completed`, `failed`,
`cancelled`, `interrupted`. Starts, finishes and cancels are
audited (`import.start`, `import.finish`, `import.cancel`)
with host and counters only, never credentials. Live behavior
against Gmail, a real IMAP server and a real Stalwart
`Email/import` is not yet verified; tests use a fake IMAP
server over an in-memory pipe and a fake JMAP server, with no
real network.

## Calendar

The Calendar tab is a month view with an agenda for the selected
day. Events live on the mail server through JMAP Calendars
(`urn:ietf:params:jmap:calendars`), not in IRIS's database, so
CalDAV clients connected to the same Stalwart account see the
same events. Personal calendars and shared-group calendars both
appear; a shared calendar opens with the member's own login, the
same grant as the shared mailbox. Events carry title, time zone,
all-day, location, description, attendees, daily/weekly/monthly
recurrence, and a reminder. Creating an event with attendees
sends them an invite mail from the mailbox address.

Booking pages sit under the agenda: a mailbox owner creates a page (slug,
duration, time zone, buffer, minimum notice, working hours) on one
calendar and shares its `#/book/:slug` link. Guests book without an
account, see slots grouped by day in their own time zone, and get a
confirmation mail when the server sends one. Upcoming bookings are
listed on the page card and can be cancelled there.

## Shared mailboxes

Team addresses (`hello@`, `support@`, `billing@`) with no shared
password, managed in Admin, Shared mailboxes. A shared mailbox is a
Stalwart Group account: it has no credential and cannot sign in.
Members open it with their own login, send as the shared address,
and see the same inbox, drafts, and Sent; quota counts to the group.
Granting writes Stalwart membership (`memberGroupIds`) first, then
the IRIS grant. Revoking deletes the IRIS grant first, so access is
denied on the next request even if the Stalwart removal fails; that
failure is audited (`company.shared_sync_failed`) for the operator,
and direct IMAP/JMAP group access may linger until reconciled.
Both actions are idempotent and reconcile: re-granting a member
re-asserts the Stalwart membership, and revoking a non-member
re-attempts the Stalwart removal instead of answering 404, so
repeating the admin action repairs a divergence in either
direction. Renaming or changing quota writes the group account
first (name as its `description`, quota read back), then mirror
and audit in one transaction; a failure after the Stalwart write
is audited with `mirror_failed` and repeating the PATCH
reconciles. Rename needs the Stalwart admin credential too, so
the name cannot drift between IRIS and Stalwart.
Each grant carries a role. A viewer reads mail and calendar only.
An editor also changes mail (send, draft, move, seen, star, labels,
folders, filters, signature, calendar events). An owner also
manages booking pages, including guest bookings, and grants for
that mailbox. Grants default to editor; re-granting a member with
a new role changes it. Legacy grants migrate in place: the old
default member role becomes editor, so a working team keeps
changing mail, and manager becomes owner. Only booking-page and
grant management move to owner. Company admins and grant owners
add and remove member-role people; only the company owner manages
company owner/admin access. Send-as-shared is audited with the
member as actor, and a queued send re-checks the write role at
dispatch, so a sender demoted to viewer does not send as the
group. Aliases, unlock, and unlink stay personal-mailbox only.
Stalwart membership itself has no role split, so direct IMAP/JMAP
group access is not role-gated; the roles are enforced on every
IRIS API path.

```text
GET    /api/v1/company/shared-mailboxes                    -> list with members (owner/admin)
POST   /api/v1/company/shared-mailboxes                    {display_name, email, quota_bytes?}
                                                           -> 201, 409 address_taken, 422 unknown_domain
PATCH  /api/v1/company/shared-mailboxes/:id                {display_name?, quota_bytes?}
POST   /api/v1/company/shared-mailboxes/:id/members        {user_id, access_role?}
DELETE /api/v1/company/shared-mailboxes/:id/members/:user_id
```

Shared mailboxes appear in the member's mailbox picker and compose
From line. A queued send from a shared mailbox re-checks access at
dispatch, so a send queued before a revoke does not go out as the
group after it. The check fails closed: if it cannot be confirmed
(query error, missing mailbox row) the send is deferred or failed,
never sent.

## Domains and DNS health

Company domains are managed in Admin, Domains. Adding a domain
creates it in Stalwart with server defaults (automatic DKIM key
generation and rotation, manual DNS), or adopts the domain when
Stalwart already knows it, for example the first domain from
install time. IRIS then shows the records to publish, read fresh
from the domain's server-set `dnsZoneFile` on Stalwart: MX, SPF,
DKIM, and DMARC are required; MTA-STS, TLS-RPT, CAA, and the MX
host PTR are information only. The DKIM private key never leaves
Stalwart. Publish the DKIM records before people send mail from a
new domain: with automatic DKIM, Stalwart signs at once, and
receivers cannot verify until the records are in DNS.

IRIS never writes the company DNS. The DNS check only reads
public DNS through one fixed DNS-over-HTTPS resolver and reports
each record as correct, wrong value, not found, or check failed.
A resolver failure is reported as check failed, never as a wrong
record. Adding a domain and running a check are audited
(`company.domain_create`, `company.domain_dns_check`). There is
no delete-domain endpoint yet. Live Stalwart domain creation and
the exact `dnsZoneFile` rendering are not yet verified against a
real server; tests use a fake management server and a fake
resolver.

```text
GET  /api/v1/company/domains                       -> list with last DNS check (owner/admin)
POST /api/v1/company/domains                       {name} -> 201 with records to publish
                                                   (records_warning set instead when the
                                                   zone file cannot be read yet; the domain
                                                   exists, retry via dns-records),
                                                   400 invalid_domain, 409 domain_taken
GET  /api/v1/company/domains/:id/dns-records       -> records to publish, fresh from Stalwart
POST /api/v1/company/domains/:id/dns-check         -> per-record status, cached and audited
```

## Configuration

Every variable in [`.env.example`](.env.example) is read by the code
(`crates/config/src/lib.rs`, `apps/api/src/integration_apps.rs`). Copy it to
`.env` (git-ignored, mode 600) and edit.

| Variable | Default | Notes |
|---|---|---|
| `IRIS_ENV` | `development` | `production` enables Secure cookies and refuses a weak `SESSION_SECRET` |
| `IRIS_HOST` / `IRIS_PORT` | `127.0.0.1` / `8000` | API listen address (put a proxy in front) |
| `DATABASE_URL` | `sqlite:iris.db` | SQLite; use an absolute path on a persistent volume in production, e.g. `sqlite:/var/lib/iris/iris.db` |
| `SESSION_SECRET` | `dev-secret-change-in-prod` | `openssl rand -hex 32`. Also the key for sealed mail credentials: rotating it logs everyone out |
| `TURNSTILE_SECRET_KEY` | (empty) | Cloudflare Turnstile secret key for login verification; empty = logins skip the challenge. The public half is the web build-time variable `VITE_TURNSTILE_SITE_KEY` — see "Login CAPTCHA" below |
| `TURNSTILE_HOSTNAMES` | (empty) | Comma-separated frontend hostnames a Turnstile token must have been minted on (e.g. `mail.example.com`); while the secret is set, an empty list rejects every login. Loopback hostnames (`localhost`, `127.0.0.1`, `::1`) are rejected at startup in production (allowed outside production, for localhost testing) |
| `STALWART_API_URL` | `http://localhost:8092` | JMAP API, loopback only |
| `STALWART_MANAGEMENT_URL` | `http://127.0.0.1:8080` | Stalwart management (JMAP) API, loopback only — the alias and catch-all endpoints talk here, never to `STALWART_API_URL` |
| `STALWART_ADMIN_USER`, `STALWART_ADMIN_PASSWORD` | (empty) | Stalwart admin credential for the management API (alias and catch-all changes, company user provisioning). The account must hold `sysAccountGet`, `sysAccountCreate`, `sysAccountUpdate`, `sysAccountDestroy`, `sysDomainGet`, `sysDomainCreate`, `sysDomainDestroy` and `sysDomainUpdate`, and every permission of the accounts it changes (a System Administrator role account). While either is empty, alias and catch-all answer 503 `aliases_unavailable` and company create, quota, link accept, and domain add, records, and DNS check answer 503 `company_unavailable` |
| `TEMP_INBOX_DOMAIN` | `inbox.example.com` | Domain for temporary addresses; needs a catch-all mailbox |
| `TEMP_INBOX_DEFAULT_EXPIRY_HOURS` | `1` | Temp inbox lifetime |
| `TEMP_INBOX_MAIL_USER`, `TEMP_INBOX_MAIL_PASSWORD` | (empty) | Catch-all mailbox credentials |
| `SEND_LOCAL_DOMAINS` | `example.com` | Domains IRIS may send to while no outbound relay is configured (comma-separated) |
| `SEND_EXTERNAL` | `false` | Allow sending to any domain once the mail server has a working outbound relay |
| `IRIS_INTEGRATION_EMAIL_FROM` | (empty) | Fixed sender for the transactional email API; leave blank to disable |
| `IRIS_INTEGRATION_EMAIL_ENABLED` | `false` | Explicit opt-in for integration email delivery |
| `IRIS_INTEGRATION_APPS` | (unset) | JSON registry of apps allowed to send transactional email; when unset, a built-in example registry is used — see `apps/api/src/integration_apps.rs` |
| `RESEND_API_KEY` | (empty) | When set, mail to other domains is relayed through Resend (first in the failover chain) |
| `IRIS_RESEND_API_URL` | (empty) | Local fake relay override; accepted only outside `production` and only on localhost |
| `BREVO_API_KEY` | (empty) | When set, Brevo is the second provider in the failover chain, tried when Resend answers with an HTTP error |
| `IRIS_BREVO_API_URL` | (empty) | Local fake relay override; accepted only outside `production` and only on localhost |
| `IRIS_PASSWORD_RESET_SERVICE_TOKEN`, `IRIS_PASSWORD_RESET_EMAIL_FROM`, `IRIS_PASSWORD_RESET_EMAIL_TO`, `IRIS_PASSWORD_RESET_PUBLIC_ORIGIN` | (empty) | Optional password-reset webhook for a trusted companion app; all must be set (plus a relay key, `RESEND_API_KEY` or `BREVO_API_KEY`) for the endpoint to answer. Deprecated `IRIS_TIMELESS_*` / `TIMELESS_PUBLIC_ORIGIN` names still work as fallback — see "Password-reset webhook" below |
| `MAIL_CONTENT_ORIGIN` | (empty) | Separate origin serving HTML mail bodies (bare `https://host`, no path); empty = same-origin srcdoc frame |
| `IRIS_HEARTBEAT_MAILBOX_USER`, `IRIS_HEARTBEAT_MAILBOX_PASSWORD` | (empty) | Dedicated mailbox for the `/heartbeat?roundtrip=true` mail roundtrip; while either is empty the roundtrip reports `disabled`. Never the demo mailbox: the probe deletes what it sends |
| `IRIS_HEARTBEAT_TOKEN` | (empty) | Shared secret the monitor sends in the `x-heartbeat-token` header to authorize the heartbeat roundtrip; while empty the roundtrip never runs. The plain `/heartbeat` report stays public and is cached for 30 seconds; an authorized roundtrip runs at most once per five minutes |
| `IRIS_ADMIN_EMAILS` | (empty) | Bootstrap only: comma-separated emails. While no active owner exists, the first listed email to sign in, or to use an already-live pre-upgrade session, becomes the company owner once; no relogin is needed after upgrading. Other listed emails keep their database role (member unless already admin) until the owner promotes them in Admin, People. Existing `admin` rows keep Admin access even when this list is empty. After changing the list before bootstrap, restart the API so it reloads the list. After bootstrap the list is inert. Changing it later grants and removes nothing |

### Login CAPTCHA (Cloudflare Turnstile)

Optional bot gate on the sign-in form. When `TURNSTILE_SECRET_KEY` is
set, `POST /auth/login` accepts an optional `turnstile_token` and
verifies it server-side against Cloudflare's Siteverify API *before*
the mail server is contacted. The check requires `success === true`,
the `action` `"login"`, and a `hostname` inside `TURNSTILE_HOSTNAMES`;
a missing/invalid token is rejected with `turnstile_failed` (400). A
Siteverify outage — and a server-side error such as a wrong secret
(`invalid-input-secret`) — fails closed with `turnstile_unavailable`
(503). Failed verifications are capped per IP (20 per 15 minutes);
past the cap logins answer `too_many_attempts` (429) without calling
Siteverify. While the secret is set but `TURNSTILE_HOSTNAMES` is empty, every
login is rejected — set the allowlist to the same hostnames the
widget is registered for. Loopback hostnames (`localhost`,
`127.0.0.1`, `::1`) are rejected at startup in production (allowed
outside production, so localhost Turnstile testing works). When the secret is
unset, the API skips verification and logins are accepted without a
server-side Turnstile check (the API logs a startup warning) — but
that alone does not remove the challenge: if the web bundle was built
with `VITE_TURNSTILE_SITE_KEY`, the login form still renders the
widget and blocks submit until a token is minted, so users still see
(and must pass) the challenge even though the server never verifies
the token. To remove the challenge entirely, rebuild the web without
the site key.

The web widget needs the public site key at build time:
`VITE_TURNSTILE_SITE_KEY` (empty = no widget; see
`apps/web/vite.config.ts`). Keep the site key in `.env` as
`TURNSTILE_SITE_KEY` and pass it to the web build as
`VITE_TURNSTILE_SITE_KEY`. Create both keys in the Cloudflare
dashboard → Turnstile → Add site (hostname: your mail domain, e.g.
`mail.example.com`), then set the secret in `.env` and rebuild the web
with the site key. Tokens are single-use and expire after 5 minutes;
the form mints a fresh one after every login attempt.

IRIS sets no Content-Security-Policy on the app shell, so no CSP
change is needed for the Turnstile script
(`https://challenges.cloudflare.com/turnstile/v0/api.js`) and its
challenge iframe. The strict CSP in the mail-body renderer is
untouched — Turnstile never runs inside untrusted mail HTML.

### Password-reset webhook

An optional integration for a trusted companion app that needs to email a
password-reset link but has no mail-sending capability of its own:
`POST /internal/v1/password-reset-webhook` with
`Authorization: Bearer <IRIS_PASSWORD_RESET_SERVICE_TOKEN>` and JSON body
`{"token": "<43-char url-safe token>"}`. IRIS sends a fixed-template
message from `IRIS_PASSWORD_RESET_EMAIL_FROM` to the fixed recipient
`IRIS_PASSWORD_RESET_EMAIL_TO` (never taken from the request), containing
a link to `https://<IRIS_PASSWORD_RESET_PUBLIC_ORIGIN>/admin/reset#token=<token>`.
The endpoint answers `202 {"accepted": true}`; `401` for a wrong or
missing bearer token, `503` while any of the four variables (or a relay
key) is unset, `400` for a malformed token, `502` when
delivery fails. It is opt-in: with any variable unset the route still
exists but always answers `503`.

Deprecated names, kept as fallback when the generic name is unset or
empty: `IRIS_TIMELESS_SERVICE_TOKEN`, `IRIS_TIMELESS_EMAIL_FROM`,
`IRIS_TIMELESS_EMAIL_TO`, `TIMELESS_PUBLIC_ORIGIN`. The deprecated route
`POST /internal/v1/timeless-password-reset` serves the same handler.

The first companion app (Timeless) still calls the deprecated route, and
its client allow-lists that exact path — moving it to the generic route
is a coordinated change on the caller side: accept
`/internal/v1/password-reset-webhook` in its endpoint check (currently
`web/src/lib/server/password-recovery.js`, the `pathname !== ...` guard)
and point its reset URL at the new path. No IRIS-side change is needed
for that switch.

Public site settings (build-time, all optional — defaults in `apps/web/vite.config.ts`):

| Variable | Default | Used for |
|---|---|---|
| `VITE_SITE_URL` | `https://mail.example.com` | canonical URLs, Open Graph image, `robots.txt`, `sitemap.xml` |
| `VITE_CONTACT_EMAIL` | `admin@meowlabs.id` | footer + Privacy/Terms contact |
| `VITE_CONTACT_ADDRESS` | empty (hidden) | postal address on Privacy/Terms |
| `VITE_ANALYTICS_SRC` | empty (off) | Umami tracking script |
| `VITE_ANALYTICS_WEBSITE_ID` | empty (off) | Umami website ID. Analytics loads only when set **and** the visitor allows it in the cookie notice; only route names are sent. |
| `VITE_MAIL_CONTENT_ORIGIN` | empty (srcdoc) | separate HTML-mail origin for the web build |
| `VITE_TURNSTILE_SITE_KEY` | empty (no widget) | Cloudflare Turnstile site key for the login widget; must be set at build time whenever `TURNSTILE_SECRET_KEY` is set — otherwise the login form has no widget and every login fails. See "Login CAPTCHA" above |

Static pages: `/privacy/`, `/terms/`, `/404.html`. The build also emits `robots.txt` and `sitemap.xml`.

## Deployment

Single host: Stalwart (mail) + `iris-api` (Rust, SQLite) + static web build behind a TLS reverse proxy.

Or run the whole stack (API + web + Stalwart) with Docker Compose — the
fastest way to try IRIS on a server with Docker:

```bash
SESSION_SECRET=$(openssl rand -hex 32) docker compose -f deploy/compose/docker-compose.yaml up -d --build
# open http://127.0.0.1:8080
```

Then create Stalwart accounts (one permanent user per mailbox + the
catch-all `TEMP_INBOX_MAIL_USER`) and set a real `TEMP_INBOX_DOMAIN`
before real use. Known limitation: in the Compose stack, per-IP rate
limits see the proxy's IP, not the real client IP (the API trusts
`X-Real-IP` only from a loopback proxy) — the systemd + nginx deployment
below does not have this problem.

### 1. Mail server (Stalwart)

- Accounts: one permanent user per mailbox, plus the catch-all `TEMP_INBOX_MAIL_USER` receiving `*@TEMP_INBOX_DOMAIN`.
- Set max message size to 25 MiB (`x:MtaStageData` and `x:Email` `maxMessageSize: 26214400`), restart, confirm EHLO shows `SIZE 26214400`.
- Expose JMAP only on loopback (`STALWART_API_URL=http://127.0.0.1:8092`); public ports: 25 (+587/993 if users use IMAP/SMTP clients).
- DNS: MX, SPF, DKIM, DMARC, PTR. Current status and required changes: `docs/07-PRODUCTION-READINESS.md` §4.

### 2. API

```bash
cargo build --release -p iris-api
cp .env.example .env   # then edit
```

Migrations run automatically on start. Run under systemd (`Restart=always`) as an unprivileged user.
The cleanup job runs inside the API every 60 s (log line `cleanup marked=… purged=…`). As a safety net for when the API is down, `iris-api cleanup-once` runs one retention pass and exits; [`deploy/systemd/iris-cleanup.timer`](deploy/systemd/iris-cleanup.timer) runs it every 15 min. The timer is inert until activated — see [`deploy/systemd/README.md`](deploy/systemd/README.md) for the activation steps and rollback; overlapping runs with a live API are safe.

Login does not keep the user's password: it mints a Stalwart app password per session (expires with the
session, destroyed on logout) and stores it ChaCha20-Poly1305-sealed in SQLite.

### 3. Web + reverse proxy

The web build needs the Turnstile site key whenever the secret is set
(`TURNSTILE_SECRET_KEY` in `.env`): without it the bundle has no login
widget and every login fails. Read it from `.env` the same way below:

```bash
npm --prefix apps/web ci && VITE_TURNSTILE_SITE_KEY=$(grep '^TURNSTILE_SITE_KEY=' .env | cut -d= -f2- | tr -d ' ') npm --prefix apps/web run build   # -> apps/web/dist
```

Serve `apps/web/dist` and proxy `/api` and `/auth` to the API on the same origin (CSRF cookie + `SameSite`
rely on it). Proxy must set `X-Real-IP` (trusted only from loopback).

With nginx, use [`deploy/nginx/mail.example.com`](deploy/nginx/mail.example.com)
plus the [`iris-headers.conf`](deploy/nginx/iris-headers.conf) snippet:

```bash
VITE_SITE_URL=https://mail.example.com VITE_TURNSTILE_SITE_KEY=$(grep '^TURNSTILE_SITE_KEY=' .env | cut -d= -f2- | tr -d ' ') npm --prefix apps/web run build
rsync -a --delete apps/web/dist/ /srv/iris/dist/
sudo cp deploy/nginx/iris-headers.conf /etc/nginx/snippets/
sudo cp deploy/nginx/mail.example.com /etc/nginx/sites-available/
sudo nginx -t && sudo systemctl reload nginx
```

Alternatively, with Caddy, use [`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile) (Caddy ≥ 2.8). It proxies
`/api` + `/auth`, serves `dist` with long caching for hashed assets, shows `404.html` for unknown pages and sets
security headers. Install on the server:

```bash
rsync -a --delete apps/web/dist/ /srv/iris/dist/
sudo cp deploy/caddy/Caddyfile /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

### 4. Verify before go-live

```bash
cargo test --workspace
npm --prefix apps/web run build
python3 scripts/license_audit.py                       # no GPL/LGPL/AGPL/SSPL deps
IRIS_URL=https://mail.example.com IRIS_USER=... IRIS_PASS=... \
  SMTP_HOST=mx.example.com python3 scripts/security_smoke.py   # CSRF, rotation, creds, 25 MiB limit
```

Then work through `docs/07-PRODUCTION-READINESS.md` (TLS, backups, monitoring, policies).

## Backup and restore

Admin, Backup (below Domains) downloads one `.irisbak` file and
restores from one. Only the company owner can use it, and every
download, dry run, staged restore and cancel is audited.

Scope, plainly: the file holds the IRIS database only. That is
people, roles, mailbox links, shared mailbox access, domains,
aliases, sessions, two-factor state and the audit trail. It does
not hold mailbox content. Messages, folders and attachments live
in Stalwart, and IRIS has no Stalwart mailbox export to call. A
full recovery needs both:

1. The IRIS backup file from Admin, Backup.
2. A Stalwart data backup, taken with Stalwart's own tooling for
   its data and blob stores, on the same schedule.

Back up Stalwart first or at the same time, and test the pair in a
restore drill on a throwaway install before you need it. Restoring
only the IRIS database brings back accounts and access, but no
mail. Restoring only Stalwart brings back mail, but no IRIS roles
or links. Treat the `.irisbak` file like a password: it contains
session token hashes, sealed two-factor secrets, and the
`pending_sends` table, whose rows hold queued outgoing mail in
plaintext (subject, body and base64 attachments) while it waits
out the undo window. Anyone who can read the file can read that
mail.

The download is a consistent copy made with SQLite `VACUUM INTO`,
plus a manifest with the IRIS version, applied migrations, size
and SHA-256 checksum. Restore works in three steps:

1. Pick the file and run the dry run. IRIS validates the checksum,
   the SQLite integrity, the schema and the migration versions,
   and reports counts. The database must contain only the tables
   and indexes IRIS migrations create, with schema SQL matching
   those migrations exactly, and at least one active owner. A
   file with a trigger, a view, any other foreign object or a
   planted schema change under a legitimate name, a file from a
   newer IRIS version, and a file with no
   active owner are all refused. Nothing changes yet.
2. Type `RESTORE` and confirm. IRIS re-validates the file, writes
   an automatic backup of the current database next to it as
   `iris.db.pre-restore-<timestamp>.irisbak`, and stages the
   restore. A second confirm is refused while one restore is
   staged; cancel the staged restore in Admin first.
3. Restart IRIS. Before opening the database, the server
   re-verifies the staged file and swaps it in by rename. The
   replaced database and its WAL sidecars are kept beside it as
   `iris.db.replaced-<timestamp>` files, never deleted. Delete
   them yourself once the restored install looks right.

Warning: every change made in IRIS after you confirm a restore,
until the restart that applies it, is lost. People added, roles
changed, sessions started and audit rows written in that window
exist only in the replaced database. The Admin Backup section
shows this warning while a restore is staged. Confirm only when
you can restart soon after, and restart before people rely on new
changes.

The restore never swaps the database under the running process,
so there is no moment where the old pool writes into the new
file. If the staged file fails verification at startup, IRIS
refuses to start and names the staged files to remove to boot on
the current database. Uploads are capped at 256 MB; if a reverse
proxy in front of IRIS has a smaller body limit, raise it for the
restore endpoints or the upload fails before IRIS sees it.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Security issues: see [`SECURITY.md`](SECURITY.md) — do not open a public issue for a vulnerability.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or https://opensource.org/licenses/MIT)

at your option.


### Upgrading and foreign-key repair

Back up the IRIS database before upgrading. Before a startup applies
pending migrations, IRIS stores the current `PRAGMA foreign_key_check`
result as a baseline in the `iris_migration_fk_guard` table. After the
migrations, startup fails if the check shows violations beyond that
baseline. Orphan rows that already existed before the upgrade are part
of the baseline and do not block restarts.

The guard row stays until a startup check passes, so a migration that
created an orphan keeps failing every restart, including automatic
service restarts. Restarting alone never clears it. Do not delete the
guard row or table by hand to bypass the check.

If that check fails, stop every process that opens the database
first: the API and the cleanup job (`iris-cleanup.timer` and any
running `iris-cleanup.service`), or the repair copy can miss
committed WAL state and a writer can change the database under
you. Keep the failed database. Make the repair copy with a
SQLite-consistent backup, not a plain file copy of a live WAL
database:

The `sqlite3` CLI is not part of the package. Install it first
(`sudo apt install sqlite3`), then:

```sh
sqlite3 iris.db ".backup repair.db"
```

Restore the pre-upgrade backup, or repair the orphan rows named by
`PRAGMA foreign_key_check` in the repair copy. Verify the copy
shows no violations beyond the stored baseline. Then, with IRIS
still stopped, replace the database file and delete any stale
`iris.db-wal` and `iris.db-shm` beside it, so no WAL from the
failed copy is replayed into the replacement. Restart IRIS and
the cleanup timer. The guard clears itself only after that
passing check. Do not delete rows blindly: an orphan session is
usually safe to remove, but mailbox, alias, and audit rows need
inspection first.
