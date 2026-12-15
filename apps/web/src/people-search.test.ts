import { describe, expect, it, vi } from 'vitest'
import {
  PEOPLE_SEARCH_MAX,
  createPeopleSearchControls,
  peopleSearchError,
} from './people-search'

describe('createPeopleSearchControls', () => {
  it('caps the input at the server limit and normalizes long queries', () => {
    const onSearch = vi.fn()
    const form = createPeopleSearchControls('', onSearch, vi.fn())
    document.body.replaceChildren(form)
    const input = form.querySelector<HTMLInputElement>(
      'input[aria-label="Search people"]',
    )
    expect(input).not.toBeNull()
    expect(input?.maxLength).toBe(PEOPLE_SEARCH_MAX)
    // A value set past maxlength (paste race, restored state) is
    // truncated on submit instead of sending a query the API rejects.
    if (input) input.value = `  ${'x'.repeat(PEOPLE_SEARCH_MAX + 50)}  `
    form.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onSearch).toHaveBeenCalledWith('x'.repeat(PEOPLE_SEARCH_MAX))
  })

  it('offers Clear while a search is active', () => {
    const onClear = vi.fn()
    const form = createPeopleSearchControls('alice', vi.fn(), onClear)
    document.body.replaceChildren(form)
    const clear = [...form.querySelectorAll('button')].find(
      (b) => b.textContent === 'Clear',
    )
    expect(clear).toBeDefined()
    clear?.click()
    expect(onClear).toHaveBeenCalledOnce()
  })
})

describe('peopleSearchError', () => {
  it('keeps a working Clear search escape from the error state', () => {
    const onClear = vi.fn()
    const el = peopleSearchError(onClear)
    document.body.replaceChildren(el)
    const clear = [...el.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Clear search'),
    )
    expect(clear).toBeDefined()
    clear?.click()
    expect(onClear).toHaveBeenCalledOnce()
  })
})
