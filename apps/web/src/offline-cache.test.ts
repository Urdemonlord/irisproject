import { describe, expect, it } from 'vitest'
import {
  CACHE_MAX_ENTRIES,
  CACHE_TTL_MS,
  cacheGet,
  cachePut,
  isCacheablePath,
  isQueueableMutation,
  memoryBackend,
  queueAdd,
  queueAll,
  queueCount,
  queueRemove,
  wipeOfflineCache,
} from './offline-cache'

describe('cache boundary', () => {
  it('caches only mailbox message/list GET paths', () => {
    expect(isCacheablePath('/api/v1/mailboxes')).toBe(true)
    expect(isCacheablePath('/api/v1/mailboxes/m1/messages?folder=inbox')).toBe(
      true,
    )
    expect(isCacheablePath('/api/v1/mailboxes/m1/messages/abc')).toBe(true)
    expect(isCacheablePath('/api/v1/session')).toBe(false)
    expect(isCacheablePath('/auth/login')).toBe(false)
    expect(isCacheablePath('/api/v1/company/people')).toBe(false)
    expect(isCacheablePath('/api/v1/company/backup/status')).toBe(false)
    expect(
      isCacheablePath('/api/v1/mailboxes/m1/messages/abc/attachments/1'),
    ).toBe(false)
    expect(isCacheablePath('/api/v1/mailboxes/m1/messages/abc/raw')).toBe(false)
  })

  it('queues only mailbox mutations', () => {
    expect(isQueueableMutation('POST', '/api/v1/mailboxes/m1/send')).toBe(true)
    expect(
      isQueueableMutation('POST', '/api/v1/mailboxes/m1/messages/a/move'),
    ).toBe(true)
    expect(
      isQueueableMutation('DELETE', '/api/v1/mailboxes/m1/messages/a'),
    ).toBe(true)
    expect(isQueueableMutation('GET', '/api/v1/mailboxes/m1/messages')).toBe(
      false,
    )
    expect(isQueueableMutation('POST', '/auth/logout')).toBe(false)
    expect(isQueueableMutation('PATCH', '/api/v1/company/people/u/role')).toBe(
      false,
    )
    expect(
      isQueueableMutation(
        'POST',
        '/api/v1/mailboxes/m1/messages/a/html-body-token',
      ),
    ).toBe(false)
    expect(
      isQueueableMutation('DELETE', '/api/v1/mailboxes/m1/pending-sends/x'),
    ).toBe(false)
  })
})

describe('persistent cache', () => {
  it('round-trips, expires by TTL, and refuses non-cacheable paths', async () => {
    const b = memoryBackend()
    await cachePut('/api/v1/mailboxes/m1/messages/a', { message: 1 }, b, 1000)
    expect(await cacheGet('/api/v1/mailboxes/m1/messages/a', b, 2000)).toEqual({
      message: 1,
    })
    expect(
      await cacheGet(
        '/api/v1/mailboxes/m1/messages/a',
        b,
        2000 + CACHE_TTL_MS + 1,
      ),
    ).toBeNull()
    await cachePut('/api/v1/session', { user: 'x' }, b, 1000)
    expect(await cacheGet('/api/v1/session', b, 1000)).toBeNull()
  })

  it('evicts oldest past the entry cap', async () => {
    const b = memoryBackend()
    for (let i = 0; i < CACHE_MAX_ENTRIES + 5; i++)
      await cachePut(`/api/v1/mailboxes/m1/messages/${i}`, i, b, 1000 + i)
    expect((await b.cache.entries()).length).toBe(CACHE_MAX_ENTRIES)
    expect(
      await cacheGet('/api/v1/mailboxes/m1/messages/0', b, 5000),
    ).toBeNull()
    expect(
      await cacheGet(
        `/api/v1/mailboxes/m1/messages/${CACHE_MAX_ENTRIES + 4}`,
        b,
        5000,
      ),
    ).toBe(CACHE_MAX_ENTRIES + 4)
  })
})

describe('offline queue', () => {
  it('adds in order, removes, counts, and wipes', async () => {
    const b = memoryBackend()
    expect(
      await queueAdd('POST', '/api/v1/mailboxes/m1/send', '{}', b, 100),
    ).toBe(true)
    expect(
      await queueAdd(
        'POST',
        '/api/v1/mailboxes/m1/messages/a/star',
        '{}',
        b,
        200,
      ),
    ).toBe(true)
    expect(await queueAdd('POST', '/auth/login', '{}', b, 300)).toBe(false)
    expect(await queueCount(b)).toBe(2)
    const all = await queueAll(b)
    expect(all.map((q) => q.path)).toEqual([
      '/api/v1/mailboxes/m1/send',
      '/api/v1/mailboxes/m1/messages/a/star',
    ])
    await queueRemove(all[0].id, b)
    expect(await queueCount(b)).toBe(1)
    await cachePut('/api/v1/mailboxes/m1/messages/a', 1, b, 100)
    await wipeOfflineCache(b)
    expect(await queueCount(b)).toBe(0)
    expect(await cacheGet('/api/v1/mailboxes/m1/messages/a', b, 200)).toBeNull()
  })
})
