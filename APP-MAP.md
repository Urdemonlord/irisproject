# APP-MAP: IRIS

Dibuat: 19 Desember 2026
Basis: main `fa9f44d` (19 Desember 2026), sesudah pilot company mail live. Layar People, Shared mailboxes, Domains, invite, TOTP, import, dan backup sudah termasuk. Web adalah SPA hash-route satu file; semua layar di bawah pemiliknya sama, dibedakan nama fungsi render. Shell/nav: `mobileNav` dan `mailShell` di file yang sama.

| Layar/Route | Seksi/tombol utama | File pemilik |
|---|---|---|
| Login (401 / belum masuk) | Sign in, `renderLogin` | `apps/web/src/main.ts` |
| `#/` Inbox, `#/sent`, `#/drafts`, `#/archive`, `#/trash` | Daftar/thread pesan, cari, reader, toolbar (star/move/label), composer New message/reply/forward, `renderMailbox` | `apps/web/src/main.ts` |
| `#/starred`, `#/folder/:id`, `#/label/:name` | View starred/folder kustom/label, `renderMailbox` | `apps/web/src/main.ts` |
| `#/calendar` Calendar | Month grid, agenda hari terpilih, sheet buat/edit event, picker kalender personal/shared, `renderCalendar`; matematika tanggal `apps/web/src/calendar-dates.ts` | `apps/web/src/main.ts`, `apps/web/src/calendar-dates.ts` |
| `#/calendar` Booking pages | Seksi di bawah agenda: daftar halaman booking, form buat/edit (slug + pratinjau link, durasi, timezone, buffer, notice, working hours), copy link, daftar booking masuk + cancel, `bookingPagesSection` | `apps/web/src/main.ts`, `apps/web/src/booking-slots.ts` |
| `#/book/:slug` Booking publik | Tanpa login: slot dikelompokkan per hari di timezone tamu, form nama/email/note + Turnstile action `booking`, token cancel tampil sekali di layar sukses, form cancel tamu pakai token, `renderBook`; pengelompokan slot `apps/web/src/booking-slots.ts` | `apps/web/src/main.ts`, `apps/web/src/booking-slots.ts` |
| `#/organize` Organize | Aliases, Catch-all, Signature, Folders, Labels, Filters, Contacts, Appearance (theme), Privacy (remote images), Security (two-factor), Agent access (kunci agent: buat/rotasi/cabut/log, token sekali tampil, contoh config iris-mcp), Import IMAP/Gmail, `renderOrganize` | `apps/web/src/main.ts`, `apps/web/src/agent-access.ts` |
| `#/dmarc` DMARC reports | Totals, By domain, Worst offenders, `renderDmarc` | `apps/web/src/main.ts` |
| `#/temp` Temporary inbox | Get a disposable address, daftar/reader pesan temp, expired/deleted, `renderTempStart`/`renderTempInbox` | `apps/web/src/main.ts` |
| `#/admin` Admin | People (buat user, invite, reset, quota, disable), Shared mailboxes, Domains (records dan DNS check), Backup, Users, Quotas, Delivery, Temp inboxes, Audit trail, integration apps/keys, `renderAdmin` | `apps/web/src/main.ts` |
| `#/invite`, `#/reset-password` | Set password dari link undangan atau reset, meter kekuatan password, `renderAccept` | `apps/web/src/main.ts`, `apps/web/src/password-field.ts` |
| `#/docs/integrations` | Dokumen integrasi, `renderIntegrationDocs` | `apps/web/src/main.ts` |
| `#/signed-out` | You're signed out, `renderSignedOut` | `apps/web/src/main.ts` |
| Route tak dikenal | This message got lost, `renderNotFound` | `apps/web/src/main.ts` |
| `/privacy/` | Halaman privasi statis | `apps/web/privacy/index.html` |
| `/terms/` | Halaman syarat statis | `apps/web/terms/index.html` |

Gaya: `apps/web/src/styles.css`. Entrypoint web: `apps/web/index.html`. Offline/cepat-buka: service worker app-shell `apps/web/public/sw.js`, cache pesan persisten + antrean mutasi offline `apps/web/src/offline-cache.ts` (banner di `main.ts`, termasuk hitungan aksi blocked/parked dengan tombol Retry blocked dan Drop blocked; replay transient memakai timer backoff). CSP iframe body pesan + registry listener reader-gone: `apps/web/src/reader-helpers.ts`.

## Backend/API (ringkas; daftar route lengkap di `apps/api/src/main.rs`)

| Route API | File pemilik |
|---|---|
| `/health`, `/ready`, `/heartbeat`, `/auth/csrf`, `/auth/login`, `/auth/logout`, `/api/v1/session`, `/api/v1/mailboxes`, daftar/detail/thread pesan, events, raw, html-body-token, attachments | `apps/api/src/main.rs` |
| `/api/v1/mailboxes/:id/send`, drafts, seen, move, delete pesan, folders (list), signature, pending-sends | `apps/api/src/compose.rs` |
| Folders/labels/star/label pesan, `/api/v1/mailboxes/:id/folders*`, `labels*` | `apps/api/src/organize.rs` |
| `/api/v1/mailboxes/:id/filters*` | `apps/api/src/filters.rs` |
| `/api/v1/contacts*`, `/api/v1/directory` | `apps/api/src/contacts.rs` |
| `/api/v1/calendars*` (JMAP Calendars ke Stalwart, personal + shared group) | `apps/api/src/calendar.rs`, `crates/mail/src/calendar.rs` |
| `/api/v1/booking/pages*` (CRUD halaman booking owner + daftar/cancel booking), `/api/v1/book/:slug` (publik: slot + buat booking) | `apps/api/src/booking.rs` |
| `/api/v1/aliases*`, `/api/v1/domains*`, catch-all | `apps/api/src/aliases.rs` |
| `/api/v1/mailboxes/link`, unlock, unlink | `apps/api/src/linked_mailboxes.rs` |
| `/api/v1/mailboxes/:id/dmarc/*` | `apps/api/src/dmarc.rs` |
| `/api/v1/temp-inboxes*` | `apps/api/src/temp.rs` |
| `/api/v1/admin/*` | `apps/api/src/admin.rs` |
| `/api/v1/integrations/email*` | `apps/api/src/transactional_email.rs` |
| `/api/v1/company/people*`, invite dan reset accept, shared mailboxes | `apps/api/src/company.rs`, `apps/api/src/shared.rs` |
| `/api/v1/company/domains*`, DNS check | `apps/api/src/domains.rs` |
| Two-factor TOTP dan recovery codes | `apps/api/src/two_factor.rs` |
| Import IMAP/Gmail | `apps/api/src/import_imap.rs` |
| `/api/v1/company/backup*` | `apps/api/src/backup.rs` |
| `/api/v1/img-proxy` (proxy gambar remote mail, rewrite di web), `/api/v1/mailboxes/:id/messages/:id/html-body/img-proxy` (grant-bound, origin konten) | `apps/api/src/img_proxy.rs`, `apps/api/src/html_body.rs`, `apps/web/src/remote-images.ts` |
| `/api/v1/agent-keys*` (kunci agent milik owner: buat/cabut/rotasi/log, sesi+CSRF), `/api/v1/agent/*` (REST agent Bearer: me/list/search/read/draft/organize, tanpa send/delete) | `apps/api/src/agent.rs`, `apps/mcp/src/main.rs` (iris-mcp stdio: whoami/list/search/read/draft, organize hanya scope mail:organize, tanpa send), `crates/mail/src/lib.rs` (`list_agent`, `message_placement`, `folders_existing`), `crates/auth/src/lib.rs` (`iris_agent_` key, `seal_agent` atas app password khusus per key) |

Aturan: agent yang mengubah UI wajib memperbarui peta ini di perubahan yang sama.
