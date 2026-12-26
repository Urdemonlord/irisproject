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
