import { describe, expect, it } from 'vitest'
import {
  defaultWorkingHours,
  formatBookingWhen,
  formatSlotTime,
  groupSlotsByDay,
  guestTimeZoneOptions,
  isSupportedBookingTimeZone,
  isValidSlug,
  normalizeWorkingHours,
  slugify,
  upcomingBookings,
  validateBookingPageDraft,
  type Booking,
  type BookingPageDraft,
} from './booking-slots'

describe('groupSlotsByDay', () => {
  it('groups by guest-zone day, not UTC day', () => {
    // 17:30Z is 00:30 next day in Jakarta (UTC+7).
    const days = groupSlotsByDay(
      ['2026-12-22T17:30:00Z', '2026-12-22T02:00:00Z'],
      'Asia/Jakarta',
    )
    expect(days.map((d) => d.key)).toEqual(['2026-12-22', '2026-12-23'])
    expect(days[0].slots).toEqual([
      { startUtc: '2026-12-22T02:00:00.000Z', timeLabel: '09:00' },
    ])
    expect(days[1].slots[0].timeLabel).toBe('00:30')
    expect(days[0].heading).toContain('22 December 2026')
  })

  it('sorts, dedupes, and drops invalid entries', () => {
    const days = groupSlotsByDay(
      [
        '2026-12-22T03:00:00Z',
        'not-a-date',
        '2026-12-22T02:00:00Z',
        '2026-12-22T02:00:00.000Z',
      ],
      'UTC',
    )
    expect(days).toHaveLength(1)
    expect(days[0].slots.map((s) => s.timeLabel)).toEqual(['02:00', '03:00'])
  })

  it('falls back to UTC for an invalid zone and handles empty input', () => {
    expect(groupSlotsByDay([], 'Asia/Jakarta')).toEqual([])
    const days = groupSlotsByDay(['2026-12-22T02:00:00Z'], 'Nowhere/Special')
    expect(days[0].slots[0].timeLabel).toBe('02:00')
  })
})

describe('format helpers', () => {
  it('formats slot and booking times in the given zone', () => {
    expect(formatSlotTime('2026-12-22T02:00:00Z', 'Asia/Makassar')).toBe(
      '10:00',
    )
    expect(
      formatBookingWhen(
        '2026-12-22T02:00:00Z',
        '2026-12-22T02:30:00Z',
        'Asia/Jakarta',
      ),
    ).toBe('Tuesday, 22 December 2026, 09:00-09:30')
    expect(formatBookingWhen('2026-12-22T02:00:00Z', null, 'UTC')).toBe(
      'Tuesday, 22 December 2026, 02:00',
    )
  })
})

describe('guestTimeZoneOptions', () => {
  it('puts guest then page zone first and dedupes', () => {
    expect(guestTimeZoneOptions('Asia/Jakarta', 'Asia/Jakarta')).toEqual([
      'Asia/Jakarta',
      'Asia/Makassar',
      'Asia/Jayapura',
      'UTC',
    ])
    expect(guestTimeZoneOptions('Asia/Makassar', 'Europe/Berlin')[0]).toBe(
      'Europe/Berlin',
    )
    expect(guestTimeZoneOptions('Bogus/Zone', '')).not.toContain('Bogus/Zone')
  })
})

describe('working hours', () => {
  it('defaults to Mon-Fri 09:00-17:00', () => {
    const wh = defaultWorkingHours()
    expect(wh.mon).toEqual(['09:00', '17:00'])
    expect(wh.fri).toEqual(['09:00', '17:00'])
    expect(wh.sat).toBeNull()
    expect(wh.sun).toBeNull()
  })

  it('normalizes partial or malformed server values', () => {
    const wh = normalizeWorkingHours({
      mon: ['08:00', '12:00'],
      tue: ['8am', '12:00'],
      wed: '09:00-17:00',
    })
    expect(wh.mon).toEqual(['08:00', '12:00'])
    expect(wh.tue).toBeNull()
    expect(wh.wed).toBeNull()
    expect(wh.sun).toBeNull()
    expect(normalizeWorkingHours(null).mon).toBeNull()
  })
})

describe('slug', () => {
  it('validates and slugifies', () => {
    expect(isValidSlug('konsultasi-30')).toBe(true)
    expect(isValidSlug('Konsultasi')).toBe(false)
    expect(isValidSlug('-lead')).toBe(false)
    expect(isValidSlug('double--dash')).toBe(false)
    expect(isValidSlug('')).toBe(false)
    expect(isValidSlug('admin')).toBe(false)
    expect(isValidSlug('book')).toBe(false)
    expect(isValidSlug('ab')).toBe(false)
    expect(isValidSlug('a'.repeat(41))).toBe(false)
    expect(slugify('Konsultasi 30 Menit!')).toBe('konsultasi-30-menit')
    expect(slugify('  Café — pagi  ')).toBe('cafe-pagi')
  })
})

const draft = (over: Partial<BookingPageDraft> = {}): BookingPageDraft => ({
  slug: 'konsultasi',
  title: 'Konsultasi',
  duration_minutes: 30,
  timezone: 'Asia/Jakarta',
  buffer_minutes: 0,
  min_notice_hours: 4,
  max_days_ahead: 30,
  enabled: true,
  working_hours: defaultWorkingHours(),
  ...over,
})

describe('validateBookingPageDraft', () => {
  it('accepts the default draft', () => {
    expect(validateBookingPageDraft(draft())).toBeNull()
  })

  it('rejects bad slug, duration, numbers, and hours', () => {
    expect(validateBookingPageDraft(draft({ title: ' ' }))).toMatch(/title/)
    expect(validateBookingPageDraft(draft({ slug: 'Bad Slug' }))).toMatch(
      /Slug/,
    )
    expect(validateBookingPageDraft(draft({ duration_minutes: 20 }))).toMatch(
      /duration/,
    )
    expect(validateBookingPageDraft(draft({ buffer_minutes: -1 }))).toMatch(
      /Buffer/,
    )
    expect(validateBookingPageDraft(draft({ max_days_ahead: 0 }))).toMatch(
      /window/,
    )
    const backwards = defaultWorkingHours()
    backwards.mon = ['17:00', '09:00']
    expect(
      validateBookingPageDraft(draft({ working_hours: backwards })),
    ).toMatch(/Monday/)
    const closed = normalizeWorkingHours({})
    expect(validateBookingPageDraft(draft({ working_hours: closed }))).toMatch(
      /weekday/,
    )
  })

  it('matches backend bounds for title, buffer, notice, window, zone', () => {
    expect(validateBookingPageDraft(draft({ title: 'x'.repeat(121) }))).toMatch(
      /120/,
    )
    expect(validateBookingPageDraft(draft({ slug: 'organize' }))).toMatch(
      /Slug/,
    )
    expect(validateBookingPageDraft(draft({ buffer_minutes: 121 }))).toMatch(
      /Buffer/,
    )
    expect(validateBookingPageDraft(draft({ min_notice_hours: 721 }))).toMatch(
      /notice/,
    )
    expect(validateBookingPageDraft(draft({ max_days_ahead: 91 }))).toMatch(
      /window/,
    )
    // A real IANA zone the backend slot math does not support.
    expect(
      validateBookingPageDraft(draft({ timezone: 'Europe/Berlin' })),
    ).toMatch(/timezone/)
    expect(
      validateBookingPageDraft(draft({ timezone: 'UTC+07:00' })),
    ).toBeNull()
    expect(isSupportedBookingTimeZone('UTC+14:00')).toBe(true)
    expect(isSupportedBookingTimeZone('UTC+14:30')).toBe(false)
    expect(isSupportedBookingTimeZone('UTC+15:00')).toBe(false)
    expect(isSupportedBookingTimeZone('Asia/Jakarta')).toBe(true)
  })
})

describe('upcomingBookings', () => {
  const booking = (over: Partial<Booking>): Booking => ({
    id: 'b1',
    guest_name: 'Guest',
    guest_email: 'guest@example.com',
    note: '',
    start_utc: '2026-12-23T02:00:00Z',
    end_utc: '2026-12-23T02:30:00Z',
    status: 'confirmed',
    created_at: '2026-12-22T00:00:00Z',
    ...over,
  })

  it('keeps future confirmed bookings soonest first', () => {
    const now = new Date('2026-12-22T12:00:00Z')
    const list = upcomingBookings(
      [
        booking({
          id: 'later',
          start_utc: '2026-12-24T02:00:00Z',
          end_utc: '2026-12-24T02:30:00Z',
        }),
        booking({
          id: 'past',
          start_utc: '2026-12-21T02:00:00Z',
          end_utc: '2026-12-21T02:30:00Z',
        }),
        booking({ id: 'cancelled', status: 'cancelled' }),
        booking({ id: 'soon' }),
      ],
      now,
    )
    expect(list.map((b) => b.id)).toEqual(['soon', 'later'])
  })
})
