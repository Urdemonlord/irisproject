import { describe, expect, it, vi } from 'vitest'
import { fetchAllPeoplePages } from './people-picker'

describe('fetchAllPeoplePages', () => {
  it('walks past the first 100 people', async () => {
    const fetchPage = vi.fn(async (offset: number) => {
      if (offset === 0) {
        return {
          people: Array.from({ length: 100 }, (_, i) => `p${i}`),
          next_offset: 100,
        }
      }
      return { people: ['p100', 'p101'], next_offset: null }
    })
    const all = await fetchAllPeoplePages(fetchPage)
    expect(all).toHaveLength(102)
    expect(all[101]).toBe('p101')
    expect(fetchPage).toHaveBeenCalledTimes(2)
    expect(fetchPage).toHaveBeenLastCalledWith(100)
  })

  it('stops on a single page and on an empty page', async () => {
    const single = vi.fn(async () => ({ people: ['a'], next_offset: null }))
    await expect(fetchAllPeoplePages(single)).resolves.toEqual(['a'])
    expect(single).toHaveBeenCalledTimes(1)

    const empty = vi.fn(async () => ({ people: [], next_offset: 100 }))
    await expect(fetchAllPeoplePages(empty)).resolves.toEqual([])
    expect(empty).toHaveBeenCalledTimes(1)
  })
})
