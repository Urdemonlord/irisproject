// People search controls for the Admin dashboard. Kept apart from
// main.ts so the length cap and the error-state escape stay
// unit-testable without booting the whole app.

/** Server limit for `GET /api/v1/company/people?q=` (characters). */
export const PEOPLE_SEARCH_MAX = 100

/** Trim and cap a query at the server limit, counting characters
 * the way the server does, so a pasted or restored over-long value
 * can never send a query the API rejects with 400. */
export function normalizePeopleSearch(value: string): string {
  return [...value.trim()].slice(0, PEOPLE_SEARCH_MAX).join('')
}

function button(className: string, label: string, onclick: () => void) {
  const el = document.createElement('button')
  el.type = 'button'
  el.className = className
  el.textContent = label
  el.onclick = onclick
  return el
}

/** Search form: capped input, Search submit, and Clear while a
 * search is active. */
export function createPeopleSearchControls(
  search: string,
  onSearch: (query: string) => void,
  onClear: () => void,
): HTMLFormElement {
  const form = document.createElement('form')
  form.className = 'org-form'
  const field = document.createElement('div')
  field.className = 'field'
  const label = document.createElement('label')
  label.htmlFor = 'people-search'
  label.textContent = 'Search people'
  const input = document.createElement('input')
  input.id = 'people-search'
  input.type = 'search'
  input.autocomplete = 'off'
  input.spellcheck = false
  input.placeholder = 'Search name or email'
  input.value = search
  input.maxLength = PEOPLE_SEARCH_MAX
  input.setAttribute('aria-label', 'Search people')
  field.append(label, input)
  const submit = button('btn btn-secondary btn-sm', 'Search', () => {})
  submit.type = 'submit'
  form.append(field, submit)
  if (search) {
    form.append(button('btn btn-ghost btn-sm', 'Clear', onClear))
  }
  form.onsubmit = (e) => {
    e.preventDefault()
    onSearch(normalizePeopleSearch(input.value))
  }
  return form
}

/** Dashboard error state while a People search is active. Clear
 * search is always offered, so a bad query can never lock the
 * dashboard into retrying the same failing request. */
export function peopleSearchError(
  onClear: () => void,
  onRetry?: () => void,
): HTMLElement {
  const el = document.createElement('div')
  el.className = 'error-state'
  el.setAttribute('role', 'alert')
  const text = document.createElement('p')
  text.className = 'form-error'
  text.textContent =
    'Could not load the dashboard. If the People search caused this, clear it and try again.'
  el.append(text)
  if (onRetry) {
    el.append(button('btn btn-secondary', 'Try again', onRetry))
  }
  el.append(button('btn btn-ghost', 'Clear search', onClear))
  return el
}
