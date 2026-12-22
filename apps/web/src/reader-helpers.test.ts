import { describe, expect, it, vi } from 'vitest'
import {
  MessageGoneRegistry,
  mailDarkStyle,
  mailFrameCsp,
  mailFrameImgSrc,
} from './reader-helpers'

const ORIGIN = 'https://mail.example.com'
const BASE = '/api/v1/mailboxes/m1/messages/abc'

describe('mail frame CSP img-src (review 13)', () => {
  it('restricts same-origin images to this message attachments', () => {
    expect(mailFrameImgSrc(ORIGIN, BASE, false)).toBe(
      `data: cid: ${ORIGIN}${BASE}/attachments/`,
    )
    const csp = mailFrameCsp(ORIGIN, BASE, false)
    expect(csp).not.toContain("'self'")
    // No bare https: source (the origin prefix is not one).
    expect(csp).not.toMatch(/(^|\s)https:(\s|;|$)/)
    expect(csp).toContain(`img-src data: cid: ${ORIGIN}${BASE}/attachments/`)
  })

  it('adds only the proxy path when remote images are allowed', () => {
    expect(mailFrameImgSrc(ORIGIN, BASE, true)).toBe(
      `data: cid: ${ORIGIN}${BASE}/attachments/ ${ORIGIN}/api/v1/img-proxy`,
    )
  })

  it('contributes no same-origin source without a valid base', () => {
    for (const base of [
      undefined,
      '',
      '/api/v1/mailboxes/m1/messages',
      '/api/v1/session',
      'https://evil.example/api/v1/mailboxes/m1/messages/abc',
      // CSP injection shapes must never reach the policy string.
      '/api/v1/mailboxes/m1/messages/abc; img-src *',
      '/api/v1/mailboxes/m1/messages/a"b',
      "/api/v1/mailboxes/m1/messages/a'b",
      '/api/v1/mailboxes/m1/messages/a b',
      '/api/v1/mailboxes/m1/messages/abc/attachments/1',
    ])
      expect(mailFrameImgSrc(ORIGIN, base, false)).toBe('data: cid:')
    for (const origin of ['null', 'javascript://x', 'https://a b', ''])
      expect(mailFrameImgSrc(origin, BASE, false)).toBe('data: cid:')
  })

  it('keeps the rest of the policy denied', () => {
    const csp = mailFrameCsp(ORIGIN, BASE, true)
    for (const directive of [
      "default-src 'none'",
      "script-src 'none'",
      "object-src 'none'",
      "connect-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "style-src 'unsafe-inline'",
    ])
      expect(csp).toContain(directive)
  })
})

describe('gone listener registry (review 27)', () => {
  const reader = (connected = true) => {
    const el = document.createElement('div')
    if (connected) document.body.append(el)
    return el
  }

  it('cleanup removes the entry and the empty per-url set', () => {
    const reg = new MessageGoneRegistry()
    const cleanup = reg.register('/m/1', reader(), () => {})
    expect(reg.size).toBe(1)
    cleanup()
    cleanup() // idempotent
    expect(reg.size).toBe(0)
  })

  it('a stale cleanup does not delete a newer registration', () => {
    const reg = new MessageGoneRegistry()
    const stale = reg.register('/m/1', reader(), () => {})
    reg.clear('/m/1') // revalidate settled
    const fn = vi.fn()
    reg.register('/m/1', reader(), fn)
    stale()
    expect(reg.size).toBe(1)
    reg.fire('/m/1')
    expect(fn).toHaveBeenCalledOnce()
    expect(reg.size).toBe(0)
  })

  it('prunes readers that left the document on next register', () => {
    const reg = new MessageGoneRegistry()
    const readers = Array.from({ length: 50 }, () => reader())
    readers.forEach((r, i) => reg.register(`/m/${i}`, r, () => {}))
    expect(reg.size).toBe(50)
    readers.forEach((r) => r.remove()) // route changes
    reg.register('/m/new', reader(), () => {})
    expect(reg.size).toBe(1)
  })

  it('fire notifies only live readers and drops the set', () => {
    const reg = new MessageGoneRegistry()
    const live = vi.fn()
    const gone = vi.fn()
    reg.register('/m/1', reader(), live)
    const detached = reader()
    reg.register('/m/1', detached, gone)
    detached.remove()
    reg.fire('/m/1')
    expect(live).toHaveBeenCalledOnce()
    expect(gone).not.toHaveBeenCalled()
    expect(reg.size).toBe(0)
  })

  it('keeps a reader registered before insertion until fire', () => {
    const reg = new MessageGoneRegistry()
    const fn = vi.fn()
    reg.register('/m/1', reader(false), fn)
    reg.register('/m/2', reader(), () => {}) // prune pass
    expect(reg.size).toBe(2)
    reg.fire('/m/1')
    expect(fn).toHaveBeenCalledOnce()
  })

  it('clearAll drops every registration (logout)', () => {
    const reg = new MessageGoneRegistry()
    reg.register('/m/1', reader(), () => {})
    reg.register('/m/2', reader(), () => {})
    reg.clearAll()
    expect(reg.size).toBe(0)
  })
})

describe('mail dark style', () => {
  it('injects nothing in light theme', () => {
    expect(mailDarkStyle(false)).toBe('')
  })
  it('forces dark surface and light text in dark theme', () => {
    const css = mailDarkStyle(true)
    expect(css).toContain('background:#171310!important')
    expect(css).toContain('color:#f2ede4!important')
    expect(css).toContain('background-color:transparent!important')
    expect(css).toContain('a,a *{color:#e8786d!important}')
    // Images are never inverted or filtered.
    expect(css).not.toContain('img')
    expect(css).not.toContain('filter')
  })
})
