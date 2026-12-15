import { describe, expect, it } from 'vitest'
import { applySession, applySessionIfCurrent } from './account-session'

describe('applySession', () => {
  it('takes the fresh role and preserves the selected mailbox', () => {
    const account = {
      email: 'a@example.test',
      lifetime: 1,
      mb: 'box-secondary',
      role: 'admin',
      is_admin: true,
      boxes: [{ id: 'box-primary' }, { id: 'box-secondary' }],
    }
    const next = applySession(account, {
      email: 'a@example.test',
      role: 'owner',
      is_admin: true,
    })
    expect(next.role).toBe('owner')
    expect(next.mb).toBe('box-secondary')
    expect(next.boxes).toBe(account.boxes)
  })

  it('falls back to is_admin when the server sends no role', () => {
    const account = {
      email: 'a@example.test',
      lifetime: 1,
      mb: 'b1',
      role: 'owner',
      is_admin: true,
    }
    expect(
      applySession(account, { email: 'a@example.test', is_admin: false }).role,
    ).toBe('member')
    expect(
      applySession(account, { email: 'a@example.test', is_admin: true }).role,
    ).toBe('admin')
  })
})

describe('applySessionIfCurrent', () => {
  const captured = {
    email: 'a@example.test',
    lifetime: 1,
    mb: 'box-primary',
    role: 'admin',
    is_admin: true,
    boxes: [{ id: 'box-primary' }],
  }
  const session = { email: 'a@example.test', role: 'owner', is_admin: true }

  it('discards the response after logout cleared the account', () => {
    expect(applySessionIfCurrent(captured, null, session)).toBeNull()
  })

  it('discards the response when a different account signed in', () => {
    const other = { ...captured, email: 'b@example.test' }
    expect(applySessionIfCurrent(captured, other, session)).toBe(other)
  })

  it('discards the response when the same account signed in again', () => {
    const relogin = {
      ...captured,
      lifetime: 2,
      role: 'member',
      is_admin: false,
    }
    expect(applySessionIfCurrent(captured, relogin, session)).toBe(relogin)
  })

  it('applies to the current account, keeping a mailbox switch made in flight', () => {
    const current = { ...captured, mb: 'box-secondary' }
    const next = applySessionIfCurrent(captured, current, session)
    expect(next?.role).toBe('owner')
    expect(next?.mb).toBe('box-secondary')
  })
})
