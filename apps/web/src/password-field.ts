/** Shared password field pieces: show/hide toggle, live
 * requirement state, and a local strength scorer for the login
 * and invite/reset accept pages. Requirement text always carries
 * the state in words, never color alone.
 *
 * Standard (Arya, 18 Dec 2026): minimum 12 characters, and the
 * mail server enforces zxcvbn-style strength on top. The scorer
 * mirrors that gate: length, character classes, repeated
 * patterns, sequences, and common passwords all count. */

export const MIN_PASSWORD_LENGTH = 12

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

/** Small embedded common-password list. Normalized comparison
 * strips trailing digits and symbols, so password123456 and
 * Password! both hit "password". */
const COMMON_PASSWORDS = new Set([
  'password',
  'passwd',
  'letmein',
  'welcome',
  'admin',
  'login',
  'qwerty',
  'abc123',
  'iloveyou',
  'monkey',
  'dragon',
  'football',
  'baseball',
  'sunshine',
  'master',
  'shadow',
  'superman',
  'batman',
  'princess',
  'starwars',
  'whatever',
  'freedom',
  'trustno1',
  'kucing',
  'sayang',
  'indonesia',
  'jakarta',
  'bismillah',
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  '111111',
  '123123',
  '654321',
  '7777777',
  'qwerty123',
  '1q2w3e4r',
])

function isCommon(value: string): boolean {
  const lower = value.toLowerCase()
  if (COMMON_PASSWORDS.has(lower)) return true
  const stripped = lower.replace(/[^a-z]+$/g, '').replace(/^[^a-z]+/g, '')
  return COMMON_PASSWORDS.has(stripped)
}

/** Repeated pattern: whole value is one block repeated
 * (pilotpilot, abcabcabc), a word repeats, or one character
 * runs 3 or more times (aaaa). */
function hasRepeat(value: string): boolean {
  const lower = value.toLowerCase()
  if (/(.)\1{2,}/.test(lower)) return true
  for (let size = 2; size <= lower.length / 2; size++) {
    const block = lower.slice(0, size)
    if (block.repeat(Math.ceil(lower.length / size)).startsWith(lower)) {
      return true
    }
  }
  const words = lower.split(/[^a-z0-9]+/).filter((w) => w.length >= 3)
  return new Set(words).size !== words.length
}

const SEQUENCE_ROWS = [
  'abcdefghijklmnopqrstuvwxyz',
  '0123456789',
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
]

/** Longest sequential run: abcd, 1234, dcba, keyboard row.
 * Checklist failure rule: a run of 6 or more always fails, and
 * shorter runs fail when sequences dominate the password, meaning
 * run segments of 4 or more cover at least 40 percent of its
 * non-space characters (abcd1234efgh is all sequence, abcde12345
 * mostly). A lone short run inside a long passphrase only costs
 * score, so a legit passphrase is not false-blocked. zxcvbn on
 * the mail server rejects sequence-dominated passwords, so the
 * client gate must too. */
function longestSequenceRun(value: string): number {
  const lower = value.toLowerCase()
  let longest = 0
  for (const row of SEQUENCE_ROWS) {
    for (const direction of [row, [...row].reverse().join('')]) {
      for (let i = 0; i < direction.length; i++) {
        for (let len = 4; i + len <= direction.length; len++) {
          if (lower.includes(direction.slice(i, i + len))) {
            longest = Math.max(longest, len)
          } else {
            break
          }
        }
      }
    }
  }
  return longest
}

function hasSequence(value: string): boolean {
  return longestSequenceRun(value) >= 4
}

/** Characters covered by sequential segments of 4 or more,
 * greedy longest first, non-overlapping. */
function sequenceCoverage(value: string): number {
  const lower = value.toLowerCase()
  const covered = new Array<boolean>(lower.length).fill(false)
  const segments: { start: number; len: number }[] = []
  for (const row of SEQUENCE_ROWS) {
    for (const direction of [row, [...row].reverse().join('')]) {
      for (let i = 0; i < direction.length; i++) {
        for (let len = 4; i + len <= direction.length; len++) {
          const at = lower.indexOf(direction.slice(i, i + len))
          if (at >= 0) segments.push({ start: at, len })
          else break
        }
      }
    }
  }
  segments.sort((a, b) => b.len - a.len)
  let total = 0
  for (const seg of segments) {
    let free = true
    for (let k = seg.start; k < seg.start + seg.len; k++) {
      if (covered[k]) free = false
    }
    if (!free) continue
    for (let k = seg.start; k < seg.start + seg.len; k++) covered[k] = true
    total += seg.len
  }
  return total
}

function sequenceDominates(value: string): boolean {
  if (longestSequenceRun(value) >= 6) return true
  const nonSpace = value.replace(/\s/g, '').length
  if (nonSpace === 0) return false
  return sequenceCoverage(value) / nonSpace >= 0.4
}

export type PasswordCheck = { id: string; label: string; ok: boolean }
export type PasswordStrength = {
  score: 0 | 1 | 2 | 3 | 4
  label: 'Weak' | 'Fair' | 'Good' | 'Strong'
  checks: PasswordCheck[]
  acceptable: boolean
  feedback: string
}

export function passwordStrength(
  value: string,
  userInputs: string[] = [],
): PasswordStrength {
  const count = [...value].length
  const hasLetter = /[a-zA-Z]/.test(value)
  const hasDigit = /[0-9]/.test(value)
  const hasSymbol = /[^a-zA-Z0-9\s]/.test(value)
  const hasUpper = /[A-Z]/.test(value)
  const hasLower = /[a-z]/.test(value)
  const words = value.trim().split(/\s+/).filter(Boolean)
  const passphrase = count >= 20 || words.length >= 3
  const repeat = count > 0 && hasRepeat(value)
  const sequence = count > 0 && hasSequence(value)
  const longSequence = count > 0 && sequenceDominates(value)
  const common = count > 0 && isCommon(value)
  const containsInput = userInputs.some((input) => {
    const local = input.split('@')[0].toLowerCase()
    const parts = [local, ...local.split(/[^a-z0-9]+/)]
    return parts.some(
      (part) => part.length >= 3 && value.toLowerCase().includes(part),
    )
  })

  const checks: PasswordCheck[] = [
    {
      id: 'length',
      label: `At least ${MIN_PASSWORD_LENGTH} characters`,
      ok: count >= MIN_PASSWORD_LENGTH,
    },
    {
      id: 'mix',
      label: 'Letters and numbers, or a long passphrase',
      ok: (hasLetter && hasDigit) || passphrase,
    },
    {
      id: 'repeat',
      label: 'No repeated word or pattern',
      ok: count > 0 && !repeat && !containsInput,
    },
    {
      id: 'common',
      label: 'Not a common password',
      ok: count > 0 && !common,
    },
    {
      id: 'sequence',
      label: 'No sequence like abcdef or abcd1234',
      ok: count > 0 && !longSequence,
    },
  ]
  const acceptable = checks.every((c) => c.ok)

  let points = 0
  if (count >= MIN_PASSWORD_LENGTH) points += 1
  if (count >= 16) points += 1
  if (count >= 20) points += 1
  if (hasLetter && hasDigit) points += 1
  if (hasSymbol) points += 1
  if (hasUpper && hasLower) points += 1
  if (words.length >= 3) points += 1
  if (repeat) points -= 3
  if (sequence) points -= 2
  if (common) points -= 4
  if (containsInput) points -= 3

  let score: PasswordStrength['score']
  if (count === 0) score = 0
  else if (points <= 1) score = 1
  else if (points <= 3) score = 2
  else if (points <= 4) score = 3
  else score = 4
  if (!acceptable && score > 2) score = 2
  if ((common || repeat || longSequence) && count > 0) score = 1

  const label = (['Weak', 'Weak', 'Fair', 'Good', 'Strong'] as const)[score]
  const feedback = common
    ? 'That is a common password. Pick something only you would think of.'
    : repeat
      ? 'Repeated words are easy to guess. Use a few different uncommon words.'
      : containsInput
        ? 'Do not use your email name in the password.'
        : longSequence
          ? 'Sequences like abcdef or abcd1234 are easy to guess. Break it up with uncommon words.'
          : sequence
            ? 'Avoid sequences like abcd or 1234.'
            : acceptable
              ? 'Good. This meets the standard.'
              : 'Use a passphrase of a few uncommon words plus a number.'
  return { score, label, checks, acceptable, feedback }
}

/** IRIS eye mark, same paths as eye-open / eye-closed in
 * mascot-sprite.svg. Closed while hidden, open while shown. */
const IRIS_EYE_OPEN =
  '<path d="M2 14C10 3 38 3 46 14C38 25 10 25 2 14Z" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round"/>' +
  '<circle cx="24" cy="14" r="8.5" fill="#B83232"/>' +
  '<path d="M24 6.5C22 10 22 18 24 21.5C26 18 26 10 24 6.5Z" fill="#16130F"/>'
const IRIS_EYE_CLOSED =
  '<path d="M2 14C10 23 38 23 46 14" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"/>' +
  '<path d="M12 19.5l-2 4M24 21.5v4.5M36 19.5l2 4" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" fill="none"/>'

function irisEyeIcon(shown: boolean): SVGSVGElement {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 48 28')
  svg.setAttribute('class', 'icon iris-eye-icon')
  svg.setAttribute('aria-hidden', 'true')
  svg.setAttribute('focusable', 'false')
  svg.innerHTML = shown ? IRIS_EYE_OPEN : IRIS_EYE_CLOSED
  return svg
}

/** Eye toggle inside a password field. Type button, so it never
 * submits. Focus returns to the input with the caret kept. */
export function createPasswordToggle(
  input: HTMLInputElement,
): HTMLButtonElement {
  const button = document.createElement('button')
  button.type = 'button'
  button.className = 'show-pw'
  button.setAttribute('aria-label', 'Show password')
  button.setAttribute('aria-pressed', 'false')
  if (input.id) button.setAttribute('aria-controls', input.id)
  button.append(irisEyeIcon(false))
  button.addEventListener('click', () => {
    const start = input.selectionStart
    const end = input.selectionEnd
    const show = input.type === 'password'
    input.type = show ? 'text' : 'password'
    button.setAttribute('aria-label', show ? 'Hide password' : 'Show password')
    button.setAttribute('aria-pressed', String(show))
    button.replaceChildren(irisEyeIcon(show))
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
