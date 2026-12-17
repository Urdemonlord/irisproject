import { describe, expect, it } from 'vitest'
import {
  createPasswordToggle,
  passwordLengthState,
  passwordMatchState,
} from './password-field'

describe('password length state', () => {
  it('counts characters and says how many are missing', () => {
    expect(passwordLengthState('')).toEqual({
      count: 0,
      ok: false,
      text: '0 of 10 characters. Add 10 more.',
    })
    expect(passwordLengthState('abc')).toEqual({
      count: 3,
      ok: false,
      text: '3 of 10 characters. Add 7 more.',
    })
  })

  it('marks 10 or more as long enough', () => {
    expect(passwordLengthState('0123456789').ok).toBe(true)
    expect(passwordLengthState('0123456789').text).toBe(
      '10 characters. Long enough.',
    )
    expect(passwordLengthState('0123456789x').count).toBe(11)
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
