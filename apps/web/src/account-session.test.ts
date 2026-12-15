import { describe, expect, it } from 'vitest'
import { applySession } from './account-session'

describe('applySession', () => {
  it('takes the fresh role and preserves the selected mailbox', () => {
    const account = {
      email: 'a@example.test',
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
