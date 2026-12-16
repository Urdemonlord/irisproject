// Member picker paging for the Admin dashboard. Kept apart from
// main.ts so the page walk stays unit-testable without booting
// the whole app. The people endpoint caps `limit` at 100, so a
// single first page would hide everyone past the first 100 from
// the shared-mailbox member picker.

/** One page of `GET /api/v1/company/people`, as far as paging
 * needs to know. */
export type PeoplePage<T> = {
  people: T[]
  next_offset: number | null
}

/** Server page cap for the people endpoint. */
export const PICKER_PAGE_SIZE = 100

/** Fetch every page, following `next_offset` until it is null.
 * A page that reports a next offset but returns nobody stops
 * the walk instead of looping on a broken response. */
export async function fetchAllPeoplePages<T>(
  fetchPage: (offset: number) => Promise<PeoplePage<T>>,
): Promise<T[]> {
  const all: T[] = []
  let offset: number | null = 0
  while (offset !== null) {
    const page = await fetchPage(offset)
    all.push(...page.people)
    offset = page.people.length === 0 ? null : page.next_offset
  }
  return all
}
