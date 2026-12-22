// Pure booking helpers: slot grouping in a guest time zone, working
// hours shape, and booking-page draft validation. No DOM, no fetch,
// so it unit tests directly. Slot instants are ISO strings in UTC
// ("2026-12-22T02:00:00Z") from the booking API; display conversion
// goes through Intl.DateTimeFormat with an explicit timeZone, never
// the host zone, so a guest in another zone sees their own wall time.

export type WeekdayKey = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun'
export const WEEKDAY_KEYS: WeekdayKey[] = [
  'mon',
  'tue',
  'wed',
  'thu',
  'fri',
  'sat',
  'sun',
]
export const WEEKDAY_LABELS: Record<WeekdayKey, string> = {
  mon: 'Monday',
  tue: 'Tuesday',
  wed: 'Wednesday',
  thu: 'Thursday',
  fri: 'Friday',
  sat: 'Saturday',
  sun: 'Sunday',
}

/** ["09:00", "17:00"] wall-clock window in the page zone, or null = off. */
export type WorkingHours = Record<WeekdayKey, [string, string] | null>

export type BookingPage = {
  id: string
  mailbox_id: string
  calendar_id: string
  slug: string
  title: string
  owner_name: string
  duration_minutes: number
  timezone: string
  buffer_minutes: number
  min_notice_hours: number
  max_days_ahead: number
  enabled: boolean
  working_hours: WorkingHours
  created_at: string
  updated_at: string
}

/** What the public #/book/:slug page may see of a booking page. */
export type PublicBookingPage = Pick<
  BookingPage,
  | 'slug'
  | 'title'
  | 'owner_name'
  | 'duration_minutes'
  | 'timezone'
  | 'buffer_minutes'
>

export type Booking = {
  id: string
  guest_name: string
  guest_email: string
  note: string
  start_utc: string
  end_utc: string
  status: string
  created_at: string
  event_id?: string | null
  cancel_reason?: string | null
  cleanup_event_id?: string | null
}

export const BOOKING_DURATIONS = [15, 30, 45, 60]
export const BOOKING_TIMEZONES = [
  'UTC',
  'Asia/Jakarta',
  'Asia/Makassar',
  'Asia/Jayapura',
]

export function defaultWorkingHours(): WorkingHours {
  return {
    mon: ['09:00', '17:00'],
    tue: ['09:00', '17:00'],
    wed: ['09:00', '17:00'],
    thu: ['09:00', '17:00'],
    fri: ['09:00', '17:00'],
    sat: null,
    sun: null,
  }
}

const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/
export const isTimeOfDay = (v: unknown): v is string =>
  typeof v === 'string' && TIME_RE.test(v)

/** Fill a possibly partial/foreign working_hours value out to all
 * seven weekdays, dropping windows that are not valid HH:MM pairs. */
export function normalizeWorkingHours(input: unknown): WorkingHours {
  const src = (input ?? {}) as Record<string, unknown>
  const out = {} as WorkingHours
  for (const day of WEEKDAY_KEYS) {
    const v = src[day]
    out[day] =
      Array.isArray(v) && isTimeOfDay(v[0]) && isTimeOfDay(v[1])
        ? [v[0], v[1]]
        : null
  }
  return out
}

export function isValidTimeZone(tz: string): boolean {
  if (!tz) return false
  try {
    Intl.DateTimeFormat('en-US', { timeZone: tz })
    return true
  } catch {
    return false
  }
}

/** Guest zone first (their wall time), then the page zone, then the
 * Indonesian zones and UTC. Duplicates and invalid zones dropped. */
export function guestTimeZoneOptions(
  pageTimeZone: string,
  guestTimeZone: string = Intl.DateTimeFormat().resolvedOptions().timeZone ??
    '',
): string[] {
  return [
    ...new Set([
      guestTimeZone,
      pageTimeZone,
      'Asia/Jakarta',
      'Asia/Makassar',
      'Asia/Jayapura',
      'UTC',
    ]),
  ].filter(isValidTimeZone)
}

export type Slot = { startUtc: string; timeLabel: string }
export type SlotDay = { key: string; heading: string; slots: Slot[] }

const dayKeyFmt = (timeZone: string) =>
  new Intl.DateTimeFormat('en-CA', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  })
const headingFmt = (timeZone: string) =>
  new Intl.DateTimeFormat('en-GB', {
    timeZone,
    weekday: 'long',
    day: 'numeric',
    month: 'long',
    year: 'numeric',
  })
const timeFmt = (timeZone: string) =>
  new Intl.DateTimeFormat('en-GB', {
    timeZone,
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  })

/** "09:30" wall time of an ISO instant in `timeZone`. */
export function formatSlotTime(iso: string, timeZone: string): string {
  return timeFmt(timeZone).format(new Date(iso))
}

/** "Tuesday, 22 December 2026, 09:30" in `timeZone` (plus end time
 * when `endIso` is given and differs: "09:30-10:00"). */
export function formatBookingWhen(
  startIso: string,
  endIso: string | null,
  timeZone: string,
): string {
  const start = new Date(startIso)
  const base = `${headingFmt(timeZone).format(start)}, ${timeFmt(timeZone).format(start)}`
  if (!endIso) return base
  const end = new Date(endIso)
  if (Number.isNaN(end.getTime()) || end.getTime() <= start.getTime())
    return base
  return `${base}-${timeFmt(timeZone).format(end)}`
}

/** Group UTC slot starts by calendar day in `timeZone`, ascending.
 * Invalid entries and duplicates are dropped. The day key is the
 * guest-zone date, so a late-UTC slot can land on the next day. */
export function groupSlotsByDay(slots: string[], timeZone: string): SlotDay[] {
  const zone = isValidTimeZone(timeZone) ? timeZone : 'UTC'
  const keyFmt = dayKeyFmt(zone)
  const headFmt = headingFmt(zone)
  const tFmt = timeFmt(zone)
  const instants = [
    ...new Set(
      (slots ?? [])
        .map((s) => new Date(s).getTime())
        .filter((ms) => Number.isFinite(ms)),
    ),
  ].sort((a, b) => a - b)
  const days: SlotDay[] = []
  for (const ms of instants) {
    const d = new Date(ms)
    const key = keyFmt.format(d)
    let day = days[days.length - 1]
    if (!day || day.key !== key) {
      day = { key, heading: headFmt.format(d), slots: [] }
      days.push(day)
    }
    day.slots.push({ startUtc: d.toISOString(), timeLabel: tFmt.format(d) })
  }
  return days
}

/** Upcoming, not-cancelled bookings, soonest first. */
export function upcomingBookings(
  bookings: Booking[],
  now: Date = new Date(),
): Booking[] {
  return (bookings ?? [])
    .filter(
      (b) =>
        b.status !== 'cancelled' &&
        new Date(b.end_utc).getTime() >= now.getTime(),
    )
    .sort(
      (a, b) =>
        new Date(a.start_utc).getTime() - new Date(b.start_utc).getTime(),
    )
}

export const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
/** Mirrors the backend validator's reserved words: these shadow app
 * routes and can never be a booking slug. */
export const RESERVED_SLUGS = [
  'admin',
  'api',
  'book',
  'calendar',
  'login',
  'mail',
  'organize',
  'temp',
  'invite',
]
export const isValidSlug = (slug: string) =>
  slug.length >= 3 &&
  slug.length <= 40 &&
  SLUG_RE.test(slug) &&
  !RESERVED_SLUGS.includes(slug)

/** Timezones the backend slot math supports: the named zones in
 * BOOKING_TIMEZONES plus fixed UTC offsets ("UTC+07:00", max
 * 14:00). A general IANA zone the picker cannot offer would pass
 * isValidTimeZone but fail server-side, so drafts check this. */
export function isSupportedBookingTimeZone(tz: string): boolean {
  const t = tz.trim()
  if (BOOKING_TIMEZONES.includes(t)) return true
  const m = /^UTC([+-])(\d{2}):(\d{2})$/.exec(t)
  if (!m) return false
  const hh = Number(m[2])
  const mm = Number(m[3])
  return hh <= 14 && mm <= 59 && (hh !== 14 || mm === 0)
}

/** "Konsultasi 30 Menit!" -> "konsultasi-30-menit". */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
    .replace(/-+$/g, '')
}

export type BookingPageDraft = {
  slug: string
  title: string
  duration_minutes: number
  timezone: string
  buffer_minutes: number
  min_notice_hours: number
  max_days_ahead: number
  enabled: boolean
  working_hours: WorkingHours
}

/** First problem with a booking-page draft, or null when it can save. */
export function validateBookingPageDraft(d: BookingPageDraft): string | null {
  if (!d.title.trim()) return 'Give the page a title.'
  const titleChars = [...d.title.trim()]
  if (
    titleChars.length > 120 ||
    titleChars.some((c) => {
      const code = c.codePointAt(0) ?? 0
      return code < 32 || code === 127
    })
  )
    return 'Title must be 120 characters or fewer.'
  if (!isValidSlug(d.slug))
    return 'Slug must be 3 to 40 lowercase letters, numbers, and single dashes, and not a reserved word.'
  if (!BOOKING_DURATIONS.includes(d.duration_minutes))
    return 'Pick a duration of 15, 30, 45, or 60 minutes.'
  if (!isSupportedBookingTimeZone(d.timezone)) return 'Pick a valid timezone.'
  if (
    !Number.isInteger(d.buffer_minutes) ||
    d.buffer_minutes < 0 ||
    d.buffer_minutes > 120
  )
    return 'Buffer must be between 0 and 120 minutes.'
  if (
    !Number.isInteger(d.min_notice_hours) ||
    d.min_notice_hours < 0 ||
    d.min_notice_hours > 720
  )
    return 'Minimum notice must be between 0 and 720 hours.'
  if (
    !Number.isInteger(d.max_days_ahead) ||
    d.max_days_ahead < 1 ||
    d.max_days_ahead > 90
  )
    return 'Bookable window must be between 1 and 90 days.'
  let openDays = 0
  for (const day of WEEKDAY_KEYS) {
    const win = d.working_hours[day]
    if (!win) continue
    if (!isTimeOfDay(win[0]) || !isTimeOfDay(win[1]) || win[1] <= win[0])
      return `${WEEKDAY_LABELS[day]} hours must end after they start.`
    openDays++
  }
  if (!openDays) return 'Open at least one weekday for bookings.'
  return null
}
