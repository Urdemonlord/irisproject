import { describe, expect, it } from 'vitest'
import {
  addMonths,
  dayHeading,
  draftFromEvent,
  eventPayload,
  expandEvents,
  gridRange,
  hasForeignRecurrence,
  localWindowToUtc,
  groupByDay,
  monthGrid,
  monthLabel,
  parseAttendees,
  pickDefaultCalendar,
  validateEventDraft,
  wallTimeStatus,
  weekdayMon0,
  type CalendarEvent,
  type CalendarInfo,
  type EventDraft,
} from './calendar-dates'

const ev = (over: Partial<CalendarEvent> = {}): CalendarEvent => ({
  id: 'e1',
  calendar_id: 'c1',
  title: 'Standup',
  start: '2026-12-22T09:00:00',
  end: '2026-12-22T10:00:00',
  all_day: false,
  timezone: 'Asia/Jakarta',
  location: '',
  description: '',
  attendees: [],
  recurrence: 'none',
  reminder_minutes: null,
  ...over,
})

describe('monthGrid', () => {
  it('starts on Monday and covers December 2026 in 42 cells', () => {
    // 1 Dec 2026 is a Tuesday, so the grid opens Mon 30 Nov.
    const cells = monthGrid(2026, 11)
    expect(cells).toHaveLength(42)
    expect(cells[0]).toEqual({ key: '2026-11-30', day: 30, inMonth: false })
    expect(cells[1]).toEqual({ key: '2026-12-01', day: 1, inMonth: true })
    expect(cells[41].key).toBe('2027-01-10')
    expect(weekdayMon0(cells[0].key)).toBe(0)
    expect(cells.filter((c) => c.inMonth)).toHaveLength(31)
  })

  it('handles February in a leap year', () => {
    const cells = monthGrid(2028, 1)
    expect(cells.filter((c) => c.inMonth)).toHaveLength(29)
    expect(cells[0].key).toBe('2028-01-31') // 1 Feb 2028 is a Tuesday
  })

  it('gridRange spans the whole grid, end exclusive', () => {
    expect(gridRange(2026, 11)).toEqual({
      after: '2026-11-30T00:00:00',
      before: '2027-01-11T00:00:00',
    })
  })

  it('addMonths wraps years both ways', () => {
    expect(addMonths(2026, 11, 1)).toEqual({ year: 2027, month: 0 })
    expect(addMonths(2026, 0, -1)).toEqual({ year: 2025, month: 11 })
    expect(addMonths(2026, 5, 14)).toEqual({ year: 2027, month: 7 })
  })

  it('labels months and days in Indonesian', () => {
    expect(monthLabel(2026, 11)).toBe('Desember 2026')
    expect(dayHeading('2026-12-22')).toBe('Selasa, 22 Desember 2026')
    expect(dayHeading('2026-12-27')).toBe('Minggu, 27 Desember 2026')
  })
})

describe('expandEvents', () => {
  const range: [string, string] = ['2026-12-01T00:00:00', '2027-01-01T00:00:00']

  it('keeps a single event inside the range, drops one outside', () => {
    expect(expandEvents([ev()], ...range)).toHaveLength(1)
    expect(
      expandEvents(
        [ev({ start: '2026-11-01T09:00:00', end: '2026-11-01T10:00:00' })],
        ...range,
      ),
    ).toHaveLength(0)
  })

  it('keeps an event that overlaps the range edge', () => {
    const occ = expandEvents(
      [ev({ start: '2026-11-30T23:00:00', end: '2026-12-01T01:00:00' })],
      ...range,
    )
    expect(occ).toHaveLength(1)
  })

  it('expands weekly from a master before the range', () => {
    const occ = expandEvents(
      [
        ev({
          recurrence: 'weekly',
          start: '2026-11-24T09:00:00',
          end: '2026-11-24T10:00:00',
        }),
      ],
      ...range,
    )
    expect(occ.map((o) => o.start)).toEqual([
      '2026-12-01T09:00:00',
      '2026-12-08T09:00:00',
      '2026-12-15T09:00:00',
      '2026-12-22T09:00:00',
      '2026-12-29T09:00:00',
    ])
    expect(occ[0].end).toBe('2026-12-01T10:00:00')
  })

  it('expands daily and preserves duration across midnight', () => {
    const occ = expandEvents(
      [
        ev({
          recurrence: 'daily',
          start: '2026-12-30T23:00:00',
          end: '2026-12-31T01:00:00',
        }),
      ],
      '2026-12-30T00:00:00',
      '2027-01-03T00:00:00',
    )
    expect(occ.map((o) => [o.start, o.end])).toEqual([
      ['2026-12-30T23:00:00', '2026-12-31T01:00:00'],
      ['2026-12-31T23:00:00', '2027-01-01T01:00:00'],
      ['2027-01-01T23:00:00', '2027-01-02T01:00:00'],
      ['2027-01-02T23:00:00', '2027-01-03T01:00:00'],
    ])
  })

  it('monthly keeps day of month and skips short months', () => {
    const occ = expandEvents(
      [
        ev({
          recurrence: 'monthly',
          start: '2026-01-31T09:00:00',
          end: '2026-01-31T10:00:00',
        }),
      ],
      '2026-01-01T00:00:00',
      '2026-06-01T00:00:00',
    )
    expect(occ.map((o) => o.start)).toEqual([
      '2026-01-31T09:00:00',
      '2026-03-31T09:00:00',
      '2026-05-31T09:00:00',
    ])
  })

  it('dedupes when the server already expanded the series', () => {
    const occ = expandEvents(
      [
        ev({
          recurrence: 'weekly',
          start: '2026-12-01T09:00:00',
          end: '2026-12-01T10:00:00',
        }),
        ev({
          recurrence: 'weekly',
          start: '2026-12-08T09:00:00',
          end: '2026-12-08T10:00:00',
        }),
        ev({
          recurrence: 'weekly',
          start: '2026-12-15T09:00:00',
          end: '2026-12-15T10:00:00',
        }),
      ],
      ...range,
    )
    expect(occ.map((o) => o.start)).toEqual([
      '2026-12-01T09:00:00',
      '2026-12-08T09:00:00',
      '2026-12-15T09:00:00',
      '2026-12-22T09:00:00',
      '2026-12-29T09:00:00',
    ])
  })

  it('treats a same-day all-day end as one day', () => {
    const occ = expandEvents(
      [
        ev({
          all_day: true,
          start: '2026-12-22T00:00:00',
          end: '2026-12-22T00:00:00',
        }),
      ],
      ...range,
    )
    expect(occ[0].end).toBe('2026-12-23T00:00:00')
  })

  it('ignores malformed events', () => {
    expect(expandEvents([ev({ start: 'junk' })], ...range)).toHaveLength(0)
    expect(expandEvents([ev()], 'junk', range[1])).toHaveLength(0)
  })
})

describe('groupByDay', () => {
  it('puts multi-day events on each touched day, end midnight excluded', () => {
    const occ = expandEvents(
      [
        ev({
          id: 'a',
          all_day: true,
          start: '2026-12-22T00:00:00',
          end: '2026-12-24T00:00:00',
        }),
        ev({
          id: 'b',
          start: '2026-12-22T23:00:00',
          end: '2026-12-23T01:00:00',
        }),
      ],
      '2026-12-01T00:00:00',
      '2027-01-01T00:00:00',
    )
    const byDay = groupByDay(occ, '2026-12-01', '2027-01-01')
    expect(byDay.get('2026-12-22')?.map((o) => o.event.id)).toEqual(['a', 'b'])
    expect(byDay.get('2026-12-23')?.map((o) => o.event.id)).toEqual(['a', 'b'])
    expect(byDay.get('2026-12-24')).toBeUndefined()
  })

  it('sorts all-day first, then by start, and clamps to the grid', () => {
    const occ = expandEvents(
      [
        ev({
          id: 'late',
          start: '2026-11-29T09:00:00',
          end: '2026-12-02T09:00:00',
        }),
        ev({
          id: 'timed',
          start: '2026-11-30T08:00:00',
          end: '2026-11-30T09:00:00',
        }),
        ev({
          id: 'allday',
          all_day: true,
          start: '2026-11-30T00:00:00',
          end: '2026-12-01T00:00:00',
        }),
      ],
      '2026-11-30T00:00:00',
      '2027-01-11T00:00:00',
    )
    const byDay = groupByDay(occ, '2026-11-30', '2027-01-11')
    expect(byDay.get('2026-11-30')?.map((o) => o.event.id)).toEqual([
      'allday',
      'late',
      'timed',
    ])
    expect(byDay.has('2026-11-29')).toBe(false)
  })
})

describe('pickDefaultCalendar', () => {
  const cal = (over: Partial<CalendarInfo>): CalendarInfo => ({
    mailbox_id: 'm1',
    email: 'a@example.com',
    kind: 'shared',
    calendar_id: 'c1',
    name: 'Team',
    is_default: false,
    ...over,
  })
  it('prefers is_default, then personal, then first', () => {
    const shared = cal({})
    const personal = cal({ kind: 'personal', calendar_id: 'c2' })
    const dflt = cal({ calendar_id: 'c3', is_default: true })
    expect(pickDefaultCalendar([shared, personal, dflt])).toBe(dflt)
    expect(pickDefaultCalendar([shared, personal])).toBe(personal)
    expect(pickDefaultCalendar([shared])).toBe(shared)
    expect(pickDefaultCalendar([])).toBeNull()
  })
})

describe('draft validation and payload', () => {
  const draft = (over: Partial<EventDraft> = {}): EventDraft => ({
    title: 'Rapat',
    startKey: '2026-12-22',
    endKey: '2026-12-22',
    startTime: '09:00',
    endTime: '10:00',
    allDay: false,
    timezone: 'Asia/Jakarta',
    location: '',
    description: '',
    attendees: [],
    recurrence: 'none',
    reminderMinutes: null,
    ...over,
  })

  it('accepts a plain timed draft and builds the payload', () => {
    expect(validateEventDraft(draft())).toBeNull()
    expect(eventPayload(draft({ title: ' Rapat ' }))).toMatchObject({
      title: 'Rapat',
      start: '2026-12-22T09:00:00',
      end: '2026-12-22T10:00:00',
      all_day: false,
      reminder_minutes: null,
    })
  })

  it('all-day payload sends an exclusive end', () => {
    const d = draft({ allDay: true, endKey: '2026-12-23' })
    expect(validateEventDraft(d)).toBeNull()
    expect(eventPayload(d)).toMatchObject({
      start: '2026-12-22T00:00:00',
      end: '2026-12-24T00:00:00',
    })
  })

  it('rejects empty title, inverted times, bad attendees, bad zone', () => {
    expect(validateEventDraft(draft({ title: ' ' }))).toMatch(/title/)
    expect(validateEventDraft(draft({ endTime: '09:00' }))).toMatch(/after/)
    expect(validateEventDraft(draft({ endKey: '2026-12-21' }))).toMatch(
      /before/,
    )
    expect(validateEventDraft(draft({ attendees: ['nope'] }))).toMatch(
      /valid email/,
    )
    expect(validateEventDraft(draft({ timezone: 'Mars/Olympus' }))).toMatch(
      /timezone/,
    )
    expect(validateEventDraft(draft({ startKey: '2026-02-30' }))).toMatch(
      /date/,
    )
  })

  it('parseAttendees splits, trims, lowercases, dedupes', () => {
    expect(parseAttendees(' A@x.com, b@y.com; a@x.com\n')).toEqual([
      'a@x.com',
      'b@y.com',
    ])
    expect(parseAttendees('')).toEqual([])
  })

  it('draftFromEvent round-trips an all-day event', () => {
    const d = draftFromEvent(
      ev({
        all_day: true,
        start: '2026-12-22T00:00:00',
        end: '2026-12-24T00:00:00',
      }),
    )
    expect(d.startKey).toBe('2026-12-22')
    expect(d.endKey).toBe('2026-12-23')
    expect(eventPayload(d).end).toBe('2026-12-24T00:00:00')
  })

  it('carries a foreign recurrence_rule back verbatim on edit', () => {
    const rule = { frequency: 'yearly', interval: 2, byDay: ['1MO'] }
    const d = draftFromEvent(ev({ recurrence_rule: rule }))
    expect(eventPayload(d)).toMatchObject({ recurrence_rule: rule })
    // Changing the repeat option drops the opaque rule.
    const changed = { ...d, recurrence: 'weekly' as const }
    expect(eventPayload(changed)).not.toHaveProperty('recurrence_rule')
  })
})

describe('review fixes', () => {
  it('monthly long event overlapping from months earlier is kept', () => {
    // 100-day monthly event starting 1 Jan: the January
    // occurrence runs into April.
    const occ = expandEvents(
      [
        ev({
          recurrence: 'monthly',
          start: '2026-01-01T09:00:00',
          end: '2026-04-11T09:00:00',
        }),
      ],
      '2026-04-01T00:00:00',
      '2026-05-01T00:00:00',
    )
    expect(occ.map((o) => o.start)).toContain('2026-01-01T09:00:00')
  })

  it('monthly series with a very old master still expands', () => {
    const occ = expandEvents(
      [
        ev({
          recurrence: 'monthly',
          start: '1900-01-15T09:00:00',
          end: '1900-01-15T10:00:00',
        }),
      ],
      '2026-12-01T00:00:00',
      '2027-01-01T00:00:00',
    )
    expect(occ.map((o) => o.start)).toEqual(['2026-12-15T09:00:00'])
  })

  it('timed zero-duration event displays for one hour', () => {
    const occ = expandEvents(
      [ev({ start: '2026-12-22T09:00:00', end: '2026-12-22T09:00:00' })],
      '2026-12-01T00:00:00',
      '2027-01-01T00:00:00',
    )
    expect(occ).toHaveLength(1)
    expect(occ[0].end).toBe('2026-12-22T10:00:00')
    // Draft shows the same hour, crossing midnight correctly.
    const d = draftFromEvent(
      ev({ start: '2026-12-22T23:30:00', end: '2026-12-22T23:30:00' }),
    )
    expect(d.endKey).toBe('2026-12-23')
    expect(d.endTime).toBe('00:30')
  })

  it('draftFromEvent edits the series from the master start', () => {
    const d = draftFromEvent(
      ev({
        recurrence: 'weekly',
        start: '2026-12-22T09:00:00',
        end: '2026-12-22T10:30:00',
        master_start: '2026-11-03T09:00:00',
        series_id: 'master-1',
      }),
    )
    expect(d.startKey).toBe('2026-11-03')
    expect(d.endKey).toBe('2026-11-03')
    expect(d.endTime).toBe('10:30')
  })

  it('dedupes expanded occurrences with distinct synthetic ids', () => {
    const occ = expandEvents(
      [
        ev({
          id: 'syn-1',
          series_id: 'master',
          recurrence: 'weekly',
          start: '2026-12-01T09:00:00',
          end: '2026-12-01T10:00:00',
        }),
        ev({
          id: 'syn-2',
          series_id: 'master',
          recurrence: 'weekly',
          start: '2026-12-08T09:00:00',
          end: '2026-12-08T10:00:00',
        }),
      ],
      '2026-12-01T00:00:00',
      '2027-01-01T00:00:00',
    )
    expect(occ.map((o) => o.start)).toEqual([
      '2026-12-01T09:00:00',
      '2026-12-08T09:00:00',
      '2026-12-15T09:00:00',
      '2026-12-22T09:00:00',
      '2026-12-29T09:00:00',
    ])
  })

  it('foreign recurrence is detected, bare rule is not', () => {
    expect(hasForeignRecurrence(ev())).toBe(false)
    expect(
      hasForeignRecurrence(
        ev({
          recurrence_rule: { '@type': 'RecurrenceRule', frequency: 'weekly' },
        }),
      ),
    ).toBe(false)
    expect(
      hasForeignRecurrence(
        ev({ recurrence_rule: { frequency: 'yearly', interval: 2 } }),
      ),
    ).toBe(true)
    expect(
      hasForeignRecurrence(
        ev({
          recurrence: 'weekly',
          recurrence_rule: { frequency: 'weekly', count: 3 },
        }),
      ),
    ).toBe(true)
  })

  it('local window converts to UTC bounds', () => {
    expect(
      localWindowToUtc('2026-12-01T00:00:00', '2027-01-01T00:00:00', 420),
    ).toEqual({
      after: '2026-11-30T17:00:00',
      before: '2026-12-31T17:00:00',
    })
    expect(
      localWindowToUtc('2026-12-01T00:00:00', '2027-01-01T00:00:00', -300),
    ).toEqual({
      after: '2026-12-01T05:00:00',
      before: '2027-01-01T05:00:00',
    })
  })

  it('DST gap and ambiguous wall times are rejected', () => {
    expect(wallTimeStatus('2026-03-08', '02:30', 'America/New_York')).toBe(
      'gap',
    )
    expect(wallTimeStatus('2026-11-01', '01:30', 'America/New_York')).toBe(
      'ambiguous',
    )
    expect(wallTimeStatus('2026-03-08', '02:30', 'Asia/Jakarta')).toBe('ok')
    expect(wallTimeStatus('2026-10-25', '02:30', 'Europe/Rome')).toBe(
      'ambiguous',
    )
    const base: EventDraft = {
      title: 'Rapat',
      startKey: '2026-03-08',
      endKey: '2026-03-08',
      startTime: '02:30',
      endTime: '03:30',
      allDay: false,
      timezone: 'America/New_York',
      location: '',
      description: '',
      attendees: [],
      recurrence: 'none',
      reminderMinutes: null,
    }
    expect(validateEventDraft(base)).toMatch(/does not exist/)
    expect(
      validateEventDraft({
        ...base,
        startKey: '2026-11-01',
        endKey: '2026-11-01',
        startTime: '01:30',
        endTime: '02:30',
      }),
    ).toMatch(/twice/)
  })

  it('payload flags a deliberate repeat change', () => {
    const d = draftFromEvent(
      ev({ recurrence: 'none', recurrence_rule: { frequency: 'yearly' } }),
    )
    expect(eventPayload(d)).toMatchObject({ recurrence_changed: false })
    expect(eventPayload({ ...d, recurrence: 'weekly' })).toMatchObject({
      recurrence_changed: true,
    })
    expect(eventPayload({ ...d, recurrence: 'weekly' })).not.toHaveProperty(
      'recurrence_rule',
    )
  })
})
