import { describe, expect, it } from 'vitest'
import {
  createPasswordToggle,
  passwordLengthState,
  passwordMatchState,
  passwordStrength,
} from './password-field'

describe('password length state', () => {
  it('counts characters and says how many are missing', () => {
    expect(passwordLengthState('')).toEqual({
      count: 0,
      ok: false,
      text: '0 of 12 characters. Add 12 more.',
    })
    expect(passwordLengthState('abc')).toEqual({
      count: 3,
      ok: false,
      text: '3 of 12 characters. Add 9 more.',
    })
  })

  it('marks 12 or more as long enough', () => {
    expect(passwordLengthState('0123456789ab').ok).toBe(true)
    expect(passwordLengthState('0123456789ab').text).toBe(
      '12 characters. Long enough.',
    )
    expect(passwordLengthState('0123456789').ok).toBe(false)
  })
})

describe('password match state', () => {
  it('covers empty, match, and mismatch', () => {
    expect(passwordMatchState('secret1234', '').state).toBe('empty')
    expect(passwordMatchState('secret1234', 'secret1234')).toEqual({
      state: 'match',
      text: 'Passwords match.',
    })
    expect(passwordMatchState('secret1234', 'secret123').state).toBe('mismatch')
  })
})

describe('show/hide toggle', () => {
  it('switches type, label, and pressed state without submitting', () => {
    const form = document.createElement('form')
    const input = document.createElement('input')
    input.type = 'password'
    input.id = 'pw'
    input.value = 'secret1234'
    const toggle = createPasswordToggle(input)
    form.append(input, toggle)
    document.body.append(form)
    let submitted = false
    form.addEventListener('submit', () => {
      submitted = true
    })

    expect(toggle.type).toBe('button')
    expect(toggle.getAttribute('aria-label')).toBe('Show password')
    expect(toggle.getAttribute('aria-pressed')).toBe('false')
    expect(toggle.getAttribute('aria-controls')).toBe('pw')
    expect(toggle.querySelector('svg')?.getAttribute('viewBox')).toBe(
      '0 0 48 28',
    )
    expect(
      toggle.querySelector('svg')?.classList.contains('iris-eye-icon'),
    ).toBe(true)

    toggle.click()
    expect(input.type).toBe('text')
    expect(toggle.getAttribute('aria-label')).toBe('Hide password')
    expect(toggle.getAttribute('aria-pressed')).toBe('true')
    expect(submitted).toBe(false)

    toggle.click()
    expect(input.type).toBe('password')
    expect(toggle.getAttribute('aria-label')).toBe('Show password')
    expect(toggle.getAttribute('aria-pressed')).toBe('false')
    form.remove()
  })
})

describe('password strength standard', () => {
  it('rejects the live pilot repeat as weak', () => {
    const s = passwordStrength('pilotpilot')
    expect(s.label).toBe('Weak')
    expect(s.acceptable).toBe(false)
    expect(s.checks.find((c) => c.id === 'repeat')?.ok).toBe(false)
    expect(s.checks.find((c) => c.id === 'length')?.ok).toBe(false)
  })

  it('blocks common passwords even when long', () => {
    const s = passwordStrength('password123456')
    expect(s.acceptable).toBe(false)
    expect(s.checks.find((c) => c.id === 'common')?.ok).toBe(false)
    expect(s.label).toBe('Weak')
  })

  it('accepts a passphrase with a number as strong', () => {
    const s = passwordStrength('kuda coklat terbang 7')
    expect(s.acceptable).toBe(true)
    expect(s.label).toBe('Strong')
    expect(s.score).toBe(4)
  })

  it('penalizes sequences and email names', () => {
    expect(passwordStrength('abcd1234efgh').acceptable).toBe(false)
    expect(passwordStrength('abcd1234efgh').score).toBeLessThan(4)
    const named = passwordStrength('pilot-terbang-99', ['pilot@meowlabs.id'])
    expect(named.acceptable).toBe(false)
  })

  it('blocks long sequences the mail server would reject', () => {
    for (const pw of [
      'abcdefghijkl',
      '123456789012',
      'abcdefghijk1',
      '12345678901a',
      'qwertyuiop12',
      'lkjihgfedcba1',
    ]) {
      const s = passwordStrength(pw)
      expect(s.acceptable, pw).toBe(false)
      expect(s.checks.find((c) => c.id === 'sequence')?.ok, pw).toBe(false)
      expect(s.label, pw).toBe('Weak')
      expect(s.feedback, pw).toContain('Sequences like')
    }
  })

  it('blocks sequence-dominated passwords, spares lone short runs', () => {
    for (const pw of ['abcd1234efgh', 'abcde12345xy', 'qwer1234asdf']) {
      const s = passwordStrength(pw)
      expect(s.acceptable, pw).toBe(false)
      expect(s.checks.find((c) => c.id === 'sequence')?.ok, pw).toBe(false)
    }
    // One short run inside a long passphrase: score penalty only.
    const legit = passwordStrength('kuda coklat abcd terbang 7')
    expect(legit.checks.find((c) => c.id === 'sequence')?.ok).toBe(true)
    expect(legit.acceptable).toBe(true)
  })

  it('empty is score 0 and not acceptable', () => {
    const s = passwordStrength('')
    expect(s.score).toBe(0)
    expect(s.acceptable).toBe(false)
  })
})
