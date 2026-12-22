// Pure calendar date math: month grid, recurrence expansion, agenda
// grouping, and event-draft validation. No DOM, no fetch, so it unit
// tests directly. All instants are naive local ISO strings
// ("2026-12-22T09:00:00") in the event's own timezone; arithmetic
// treats them as wall-clock values (via UTC internally) and never
// converts between zones.

export type Recurrence = 'none' | 'daily' | 'weekly' | 'monthly'

export type CalendarInfo = {
  mailbox_id: string
  email: string
  kind: 'personal' | 'shared'
  calendar_id: string
  name: string
  is_default: boolean
}

export type CalendarEvent = {
  id: string
  calendar_id: string
  title: string
  start: string
  end: string
  all_day: boolean
  timezone: string
  location: string
  description: string
  attendees: string[]
  recurrence: Recurrence
  reminder_minutes: number | null
  /** Opaque server recurrenceRule, carried back verbatim on edit so
   * foreign rules (yearly, interval, byDay) are not destroyed. */
  recurrence_rule?: unknown
  /** Series master start when this row is an expanded occurrence;
   * editing starts from here, never from the occurrence. */
  master_start?: string | null
  /** Base event id of the series (PATCH/DELETE target). */
  series_id?: string
}

/** One concrete occurrence of an event inside a queried range. */
export type Occurrence = {
  event: CalendarEvent
  start: string
  end: string
}

export const WEEKDAYS_ID = ['Sen', 'Sel', 'Rab', 'Kam', 'Jum', 'Sab', 'Min']
const WEEKDAYS_ID_FULL = [
  'Senin',
  'Selasa',
  'Rabu',
  'Kamis',
  'Jumat',
  'Sabtu',
  'Minggu',
]
export const MONTHS_ID = [
  'Januari',
  'Februari',
  'Maret',
  'April',
  'Mei',
  'Juni',
  'Juli',
  'Agustus',
  'September',
  'Oktober',
  'November',
  'Desember',
]
export const REMINDER_OPTIONS: (number | null)[] = [null, 0, 10, 30, 60, 1440]

const pad = (n: number) => String(n).padStart(2, '0')
export const dateKey = (y: number, m: number, d: number) =>
  `${y}-${pad(m + 1)}-${pad(d)}`

const KEY_RE = /^(\d{4})-(\d{2})-(\d{2})$/
export function parseDateKey(
  key: string,
): { y: number; m: number; d: number } | null {
  const hit = KEY_RE.exec(key)
  if (!hit) return null
  const y = Number(hit[1])
  const m = Number(hit[2]) - 1
  const d = Number(hit[3])
  if (m < 0 || m > 11 || d < 1 || d > daysInMonth(y, m)) return null
  return { y, m, d }
}
export const isValidDateKey = (key: string) => parseDateKey(key) !== null
export const daysInMonth = (y: number, m: number) =>
  new Date(Date.UTC(y, m + 1, 0)).getUTCDate()

/** Local today as a date key. */
export function todayKey(now = new Date()): string {
  return dateKey(now.getFullYear(), now.getMonth(), now.getDate())
}

const keyToMs = (key: string) => {
  const p = parseDateKey(key)!
  return Date.UTC(p.y, p.m, p.d)
}
const msToKey = (ms: number) => {
  const d = new Date(ms)
  return dateKey(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())
}
const DAY_MS = 86_400_000

export const addDaysKey = (key: string, n: number) =>
  msToKey(keyToMs(key) + n * DAY_MS)

/** 0 = Monday .. 6 = Sunday. */
export function weekdayMon0(key: string): number {
  return (new Date(keyToMs(key)).getUTCDay() + 6) % 7
}

export function addMonths(
  year: number,
  month: number,
  delta: number,
): { year: number; month: number } {
  const total = year * 12 + month + delta
  return { year: Math.floor(total / 12), month: ((total % 12) + 12) % 12 }
}

export type GridCell = { key: string; day: number; inMonth: boolean }

/** Six Monday-first weeks covering the month, spill days included. */
export function monthGrid(year: number, month: number): GridCell[] {
  const first = dateKey(year, month, 1)
  const startKey = addDaysKey(first, -weekdayMon0(first))
  return Array.from({ length: 42 }, (_, i) => {
    const key = addDaysKey(startKey, i)
    const p = parseDateKey(key)!
    return { key, day: p.d, inMonth: p.y === year && p.m === month }
  })
}

/** Local-ISO [after, before) covering the whole grid, spill included. */
export function gridRange(
  year: number,
  month: number,
): { after: string; before: string } {
  const cells = monthGrid(year, month)
  return {
    after: `${cells[0].key}T00:00:00`,
    before: `${addDaysKey(cells[41].key, 1)}T00:00:00`,
  }
}

export const monthLabel = (year: number, month: number) =>
  `${MONTHS_ID[month]} ${year}`

/** "Senin, 22 Desember 2026" */
export function dayHeading(key: string): string {
  const p = parseDateKey(key)
  if (!p) return key
  return `${WEEKDAYS_ID_FULL[weekdayMon0(key)]}, ${p.d} ${MONTHS_ID[p.m]} ${p.y}`
}

const ISO_RE = /^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/
export function parseLocalISO(
  iso: string,
): { key: string; time: string; ms: number } | null {
  const hit = ISO_RE.exec(iso)
  if (!hit || !isValidDateKey(hit[1])) return null
  const hh = Number(hit[2])
  const mm = Number(hit[3])
  const ss = Number(hit[4] ?? 0)
  if (hh > 23 || mm > 59 || ss > 59) return null
  return {
    key: hit[1],
    time: `${hit[2]}:${hit[3]}`,
    ms: keyToMs(hit[1]) + ((hh * 60 + mm) * 60 + ss) * 1000,
  }
}
const msToISO = (ms: number) => {
  const d = new Date(ms)
  return `${msToKey(ms)}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
}

/**
 * Expand events into occurrences overlapping [after, before).
 * Works whether the server returns series masters only or already
 * expanded occurrences: expanding an expanded occurrence yields the
 * same later occurrences, and duplicates collapse on (id, start).
 * Monthly series keep their day of month and skip months without it
 * (a 31st series has no February occurrence).
 */
export function expandEvents(
  events: CalendarEvent[],
  after: string,
  before: string,
): Occurrence[] {
  const afterMs = parseLocalISO(after)?.ms
  const beforeMs = parseLocalISO(before)?.ms
  if (afterMs == null || beforeMs == null || beforeMs <= afterMs) return []
  const seen = new Set<string>()
  const out: Occurrence[] = []
  const push = (event: CalendarEvent, startMs: number, durMs: number) => {
    if (startMs >= beforeMs || startMs + durMs <= afterMs) return
    const start = msToISO(startMs)
    // Expanded occurrences may carry distinct synthetic ids;
    // the series id is the dedupe identity.
    const dedupe = `${event.series_id ?? event.id}|${start}`
    if (seen.has(dedupe)) return
    seen.add(dedupe)
    out.push({ event, start, end: msToISO(startMs + durMs) })
  }
  for (const event of events) {
    const s = parseLocalISO(event.start)
    const e = parseLocalISO(event.end)
    if (!s || !e) continue
    // All-day end is exclusive; a same-day end means one day.
    // A timed event with no duration (PT0S on the wire) shows
    // for one display hour so it does not vanish from the
    // grid; this is display only, the stored end is untouched
    // unless the user edits and saves the event.
    let durMs = e.ms - s.ms
    if (event.all_day && durMs <= 0) durMs = DAY_MS
    if (!event.all_day && durMs === 0) durMs = 3_600_000
    if (durMs <= 0) continue
    if (event.recurrence === 'daily' || event.recurrence === 'weekly') {
      const step = (event.recurrence === 'daily' ? 1 : 7) * DAY_MS
      const kMin = Math.max(0, Math.floor((afterMs - durMs - s.ms) / step) + 1)
      const kMax = Math.ceil((beforeMs - s.ms) / step) - 1
      for (let k = kMin; k <= kMax && k - kMin < 500; k++)
        push(event, s.ms + k * step, durMs)
    } else if (event.recurrence === 'monthly') {
      const sp = parseDateKey(s.key)!
      const ap = parseDateKey(msToKey(afterMs))!
      // Start early enough that an occurrence whose duration
      // reaches into the range is not missed, however long it
      // is, and cap iterations relative to that start so a
      // series whose master is more than 100 years before the
      // range still expands.
      const monthsBack = Math.ceil(durMs / (28 * DAY_MS)) + 1
      let k = Math.max(0, (ap.y - sp.y) * 12 + (ap.m - sp.m) - monthsBack)
      const kStart = k
      for (; k - kStart < 1400; k++) {
        const { year, month } = addMonths(sp.y, sp.m, k)
        if (sp.d > daysInMonth(year, month)) {
          if (Date.UTC(year, month, 1) >= beforeMs) break
          continue
        }
        const startMs = Date.UTC(year, month, sp.d) + (s.ms - keyToMs(s.key))
        if (startMs >= beforeMs) break
        push(event, startMs, durMs)
      }
    } else {
      push(event, s.ms, durMs)
    }
  }
  return out.sort(
    (a, b) =>
      a.start.localeCompare(b.start) ||
      a.event.title.localeCompare(b.event.title),
  )
}

/**
 * Group occurrences by every day they touch inside
 * [fromKey, toKeyExclusive). An end exactly at midnight does not
 * claim that day. Each day sorts all-day first, then by start.
 */
export function groupByDay(
  occurrences: Occurrence[],
  fromKey: string,
  toKeyExclusive: string,
): Map<string, Occurrence[]> {
  const byDay = new Map<string, Occurrence[]>()
  for (const occ of occurrences) {
    const s = parseLocalISO(occ.start)
    const e = parseLocalISO(occ.end)
    if (!s || !e) continue
    let lastKey =
      e.time === '00:00' && e.key > s.key ? addDaysKey(e.key, -1) : e.key
    if (lastKey < s.key) lastKey = s.key
    let key = s.key < fromKey ? fromKey : s.key
    const stop =
      lastKey >= toKeyExclusive ? addDaysKey(toKeyExclusive, -1) : lastKey
    for (let i = 0; key <= stop && i < 366; i++, key = addDaysKey(key, 1)) {
      const list = byDay.get(key) ?? []
      list.push(occ)
      byDay.set(key, list)
    }
  }
  for (const list of byDay.values())
    list.sort(
      (a, b) =>
        Number(b.event.all_day) - Number(a.event.all_day) ||
        a.start.localeCompare(b.start) ||
        a.event.title.localeCompare(b.event.title),
    )
  return byDay
}

/** Default calendar: explicit default, else personal, else first. */
export function pickDefaultCalendar(
  calendars: CalendarInfo[],
): CalendarInfo | null {
  return (
    calendars.find((c) => c.is_default) ??
    calendars.find((c) => c.kind === 'personal') ??
    calendars[0] ??
    null
  )
}

/**
 * True when the stored recurrence rule is not the bare
 * daily/weekly/monthly the repeat select can express (yearly,
 * interval, count, until, byDay, ...). Such an event must not
 * read as "does not repeat": the UI labels it a custom rule
 * and warns that editing preserves it only while the repeat
 * option stays untouched.
 */
export function hasForeignRecurrence(event: CalendarEvent): boolean {
  const rule = event.recurrence_rule
  if (rule == null) return false
  if (typeof rule !== 'object' || Array.isArray(rule)) return true
  const obj = rule as Record<string, unknown>
  const bare = Object.keys(obj).every((k) => k === '@type' || k === 'frequency')
  return !(
    bare && ['daily', 'weekly', 'monthly'].includes(String(obj.frequency))
  )
}

/**
 * Convert naive local window bounds to naive UTC bounds for
 * the events query. The API reads bounds as UTC and passes an
 * explicit timeZone to the mail server, so the window is the
 * exact local month instead of shifting with the server
 * default zone. `offsetMinutes` (east of UTC) is injectable
 * for tests; by default each bound uses the browser offset in
 * force at that wall time.
 */
export function localWindowToUtc(
  after: string,
  before: string,
  offsetMinutes?: number,
): { after: string; before: string } {
  const convert = (iso: string) => {
    const p = parseLocalISO(iso)
    if (!p) return iso
    let offset = offsetMinutes
    if (offset == null) {
      const [y, m, d] = p.key.split('-').map(Number)
      const [hh, mm] = p.time.split(':').map(Number)
      offset = -new Date(y, m - 1, d, hh, mm).getTimezoneOffset()
    }
    return msToISO(p.ms - offset * 60_000)
  }
  return { after: convert(after), before: convert(before) }
}

/**
 * Classify a wall time in a zone using the browser tz
 * database: 'gap' when clocks jump over it (spring forward),
 * 'ambiguous' when it happens twice (fall back). The wire
 * contract carries wall time plus zone and cannot encode
 * which of the two ambiguous instants was meant, so both are
 * rejected at validation instead of being resolved by
 * whichever default the server happens to pick.
 */
export function wallTimeStatus(
  key: string,
  time: string,
  timeZone: string,
): 'ok' | 'gap' | 'ambiguous' {
  const p = parseDateKey(key)
  if (!p || !TIME_RE.test(time)) return 'ok'
  const [hh, mm] = time.split(':').map(Number)
  const wallMs = Date.UTC(p.y, p.m, p.d, hh, mm)
  let fmt: Intl.DateTimeFormat
  try {
    fmt = new Intl.DateTimeFormat('en-US', {
      timeZone,
      hourCycle: 'h23',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return 'ok'
  }
  const offsetAt = (instantMs: number) => {
    const parts = Object.fromEntries(
      fmt.formatToParts(new Date(instantMs)).map((x) => [x.type, x.value]),
    )
    const shown = Date.UTC(
      Number(parts.year),
      Number(parts.month) - 1,
      Number(parts.day),
      Number(parts.hour) % 24,
      Number(parts.minute),
      Number(parts.second),
    )
    return shown - instantMs
  }
  const candidates = new Set<number>()
  for (const sample of [wallMs - DAY_MS, wallMs, wallMs + DAY_MS]) {
    const candidate = wallMs - offsetAt(sample)
    if (candidate + offsetAt(candidate) === wallMs) candidates.add(candidate)
  }
  if (candidates.size === 0) return 'gap'
  return candidates.size > 1 ? 'ambiguous' : 'ok'
}

// ---------- Event draft (create/edit sheet) ----------

export type EventDraft = {
  title: string
  /** Inclusive first day, YYYY-MM-DD. */
  startKey: string
  /** Inclusive last day, YYYY-MM-DD. */
  endKey: string
  startTime: string
  endTime: string
  allDay: boolean
  timezone: string
  location: string
  description: string
  attendees: string[]
  recurrence: Recurrence
  reminderMinutes: number | null
  recurrenceRule?: unknown
  originalRecurrence?: Recurrence
}

export function parseAttendees(input: string): string[] {
  const seen = new Set<string>()
  for (const part of input.split(/[,;\n]/)) {
    const email = part.trim().toLowerCase()
    if (email) seen.add(email)
  }
  return [...seen]
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/

/** Client-side mirror of the server rules. Returns an error or null. */
export function validateEventDraft(d: EventDraft): string | null {
  const title = d.title.trim()
  if (!title) return 'Give the event a title.'
  if (title.length > 200) return 'Title is too long (200 characters max).'
  if (!isValidDateKey(d.startKey) || !isValidDateKey(d.endKey))
    return 'Pick a valid date.'
  if (d.endKey < d.startKey) return 'End date is before the start date.'
  if (!d.allDay) {
    if (!TIME_RE.test(d.startTime) || !TIME_RE.test(d.endTime))
      return 'Pick a valid start and end time.'
    if (`${d.endKey}T${d.endTime}` <= `${d.startKey}T${d.startTime}`)
      return 'End must be after the start.'
  }
  if (d.location.trim().length > 200)
    return 'Location is too long (200 characters max).'
  if (d.description.trim().length > 5000)
    return 'Description is too long (5000 characters max).'
  if (d.attendees.length > 50) return 'At most 50 attendees.'
  const bad = d.attendees.find((a) => !EMAIL_RE.test(a))
  if (bad) return `“${bad}” is not a valid email address.`
  if (!['none', 'daily', 'weekly', 'monthly'].includes(d.recurrence))
    return 'Pick a valid repeat option.'
  if (!REMINDER_OPTIONS.includes(d.reminderMinutes))
    return 'Pick a valid reminder.'
  if (!d.timezone.trim()) return 'Pick a timezone.'
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: d.timezone.trim() })
  } catch {
    return `“${d.timezone.trim()}” is not a known timezone.`
  }
  if (!d.allDay) {
    for (const [key, time] of [
      [d.startKey, d.startTime],
      [d.endKey, d.endTime],
    ] as const) {
      const status = wallTimeStatus(key, time, d.timezone.trim())
      if (status === 'gap')
        return `${time} does not exist in ${d.timezone.trim()} that day (clocks jump over it). Pick another time.`
      if (status === 'ambiguous')
        return `${time} happens twice in ${d.timezone.trim()} that day (clocks go back). Pick a time outside the repeated hour.`
    }
  }
  return null
}

/** Wire payload for POST/PATCH. All-day end goes out exclusive. */
export function eventPayload(d: EventDraft) {
  return {
    title: d.title.trim(),
    start: d.allDay
      ? `${d.startKey}T00:00:00`
      : `${d.startKey}T${d.startTime}:00`,
    end: d.allDay
      ? `${addDaysKey(d.endKey, 1)}T00:00:00`
      : `${d.endKey}T${d.endTime}:00`,
    all_day: d.allDay,
    timezone: d.timezone.trim(),
    location: d.location.trim(),
    description: d.description.trim(),
    attendees: d.attendees,
    recurrence: d.recurrence,
    // Lets the server tell a deliberate repeat change (replace
    // a foreign stored rule) from an edit that must preserve it.
    recurrence_changed:
      d.originalRecurrence !== undefined &&
      d.recurrence !== d.originalRecurrence,
    reminder_minutes: d.reminderMinutes,
    // Carry the opaque rule back only when the user did not change
    // the repeat option; changing it means a new simple rule.
    ...(d.recurrenceRule !== undefined &&
    d.recurrence === d.originalRecurrence
      ? { recurrence_rule: d.recurrenceRule }
      : {}),
  }
}

/**
 * Draft for the edit sheet. An expanded occurrence edits its
 * series: the draft starts at the master start (same duration
 * and time of day), never at the clicked occurrence, so saving
 * cannot truncate earlier occurrences.
 */
export function draftFromEvent(event: CalendarEvent): EventDraft {
  const s = parseLocalISO(event.start)
  const e = parseLocalISO(event.end)
  const master = event.master_start
    ? parseLocalISO(event.master_start)
    : null
  const shifted =
    s && e && master && master.ms !== s.ms
      ? {
          start: master,
          end: parseLocalISO(
            msToISO(
              master.ms +
                Math.max(
                  e.ms - s.ms,
                  event.all_day ? DAY_MS : e.ms <= s.ms ? 3_600_000 : 0,
                ),
            ),
          ),
        }
      : null
  const start = shifted?.start ?? s
  const end = shifted?.end ?? e
  const startKey = start?.key ?? todayKey()
  let endKey = end?.key ?? startKey
  if (event.all_day)
    endKey = endKey > startKey ? addDaysKey(endKey, -1) : startKey
  // A timed event with no stored duration drafts as one hour,
  // matching its display length; the user sees and can change
  // it before anything is written back.
  const zeroEnd =
    !event.all_day && s && e && e.ms <= s.ms && !shifted
      ? parseLocalISO(msToISO(s.ms + 3_600_000))
      : null
  return {
    title: event.title,
    startKey,
    endKey: zeroEnd?.key ?? endKey,
    startTime: start?.time ?? '09:00',
    endTime: zeroEnd?.time ?? end?.time ?? '10:00',
    allDay: event.all_day,
    timezone: event.timezone,
    location: event.location ?? '',
    description: event.description ?? '',
    attendees: event.attendees ?? [],
    recurrence: event.recurrence ?? 'none',
    reminderMinutes: event.reminder_minutes ?? null,
    recurrenceRule: event.recurrence_rule,
    originalRecurrence: event.recurrence ?? 'none',
  }
}
