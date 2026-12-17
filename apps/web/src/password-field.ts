/** Shared password field pieces: show/hide toggle and live
 * requirement state for the login and invite/reset accept pages.
 * Requirement text always carries the state in words, never color
 * alone. */

export const MIN_PASSWORD_LENGTH = 10

export type PasswordLengthState = { count: number; ok: boolean; text: string }

export function passwordLengthState(value: string): PasswordLengthState {
  const count = [...value].length
  if (count >= MIN_PASSWORD_LENGTH) {
    return { count, ok: true, text: `${count} characters. Long enough.` }
  }
  const missing = MIN_PASSWORD_LENGTH - count
  return {
    count,
    ok: false,
    text: `${count} of ${MIN_PASSWORD_LENGTH} characters. Add ${missing} more.`,
  }
}

export type PasswordMatchState = {
  state: 'empty' | 'match' | 'mismatch'
  text: string
}

export function passwordMatchState(
  password: string,
  confirm: string,
): PasswordMatchState {
  if (!confirm) return { state: 'empty', text: 'Type the same password again.' }
  if (password === confirm) return { state: 'match', text: 'Passwords match.' }
  return { state: 'mismatch', text: 'Passwords do not match yet.' }
}

const EYE =
  '<path d="M2 12c2.5-4.5 6-7 10-7s7.5 2.5 10 7c-2.5 4.5-6 7-10 7S4.5 16.5 2 12Z"/><circle cx="12" cy="12" r="3"/>'
const EYE_OFF =
  '<path d="M4 4l16 16"/><path d="M9.9 5.2A9.6 9.6 0 0 1 12 5c4 0 7.5 2.5 10 7a17.6 17.6 0 0 1-3.1 3.9M6.1 6.6A17.3 17.3 0 0 0 2 12c2.5 4.5 6 7 10 7 1.2 0 2.4-.2 3.5-.7"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>'

function eyeIcon(off: boolean): SVGSVGElement {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('class', 'icon')
  svg.setAttribute('aria-hidden', 'true')
  svg.setAttribute('focusable', 'false')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '1.8')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')
  svg.innerHTML = off ? EYE_OFF : EYE
  return svg
}

/** Eye toggle inside a password field. Type button, so it never
 * submits. Focus returns to the input with the caret kept, so
 * typing continues where it stopped. */
export function createPasswordToggle(input: HTMLInputElement): HTMLButtonElement {
  const button = document.createElement('button')
  button.type = 'button'
  button.className = 'show-pw'
  button.setAttribute('aria-label', 'Show password')
  button.setAttribute('aria-pressed', 'false')
  if (input.id) button.setAttribute('aria-controls', input.id)
  button.append(eyeIcon(false))
  button.addEventListener('click', () => {
    const start = input.selectionStart
    const end = input.selectionEnd
    const show = input.type === 'password'
    input.type = show ? 'text' : 'password'
    button.setAttribute('aria-label', show ? 'Hide password' : 'Show password')
    button.setAttribute('aria-pressed', String(show))
    button.replaceChildren(eyeIcon(show))
    input.focus()
    if (start != null && end != null) {
      try {
        input.setSelectionRange(start, end)
      } catch {
        // Some browsers refuse selection on password inputs.
      }
    }
  })
  return button
}
