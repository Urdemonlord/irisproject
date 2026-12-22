import { describe, expect, it } from 'vitest'
import {
  CACHE_MAX_ENTRIES,
  CACHE_TTL_MS,
  QUEUE_TTL_MS,
  cacheDelete,
  cacheGet,
  cachePut,
  canReplayItem,
  isCacheablePath,
  isPublicRoute,
  isQueueableMutation,
  memoryBackend,
  queueAdd,
  queueAll,
  queueCount,
  queuePruneExpired,
  queueRemove,
  replayDecision,
  shouldEvictCachedResponse,
  wipeOfflineCache,
  type QueuedMutation,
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
      await queueAdd('POST', '/api/v1/mailboxes/m1/send', '{}', b, 100, {
        owner: 'a@example.com',
      }),
    ).toBe(true)
    expect(
      await queueAdd(
        'POST',
        '/api/v1/mailboxes/m1/messages/a/star',
        '{}',
        b,
        200,
        { owner: 'a@example.com' },
      ),
    ).toBe(true)
    expect(
      await queueAdd('POST', '/auth/login', '{}', b, 300, {
        owner: 'a@example.com',
      }),
    ).toBe(false)
    // No owner: refused, so the action is never silently held.
    expect(
      await queueAdd('POST', '/api/v1/mailboxes/m1/send', '{}', b, 400),
    ).toBe(false)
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

describe('cache retention (finding 12)', () => {
  it('TTL runs from storedAt: reads do not extend retention', async () => {
    const b = memoryBackend()
    const path = '/api/v1/mailboxes/m1/messages/a'
    await cachePut(path, { message: 1 }, b, 1000)
    // Read just before expiry, then past storedAt + TTL: gone even
    // though the last read was recent.
    expect(await cacheGet(path, b, 1000 + CACHE_TTL_MS - 1)).toEqual({
      message: 1,
    })
    expect(await cacheGet(path, b, 1000 + CACHE_TTL_MS + 1)).toBeNull()
  })

  it('LRU evicts by accessedAt, not storedAt', async () => {
    const b = memoryBackend()
    for (let i = 0; i < CACHE_MAX_ENTRIES; i++)
      await cachePut(`/api/v1/mailboxes/m1/messages/${i}`, i, b, 1000 + i)
    // Touch the oldest entry so it is most-recently accessed.
    expect(await cacheGet('/api/v1/mailboxes/m1/messages/0', b, 999_999)).toBe(
      0,
    )
    await cachePut('/api/v1/mailboxes/m1/messages/new', 'new', b, 1_000_000)
    expect(
      await cacheGet('/api/v1/mailboxes/m1/messages/0', b, 1_000_001),
    ).toBe(0)
    expect(
      await cacheGet('/api/v1/mailboxes/m1/messages/1', b, 1_000_001),
    ).toBeNull()
  })

  it('legacy single-timestamp entries still read and expire', async () => {
    const b = memoryBackend()
    const path = '/api/v1/mailboxes/m1/messages/legacy'
    await b.cache.put(path, { at: 1000, body: 'old' })
    expect(await cacheGet(path, b, 2000)).toBe('old')
    expect(await cacheGet(path, b, 1000 + CACHE_TTL_MS + 1)).toBeNull()
  })
})

describe('cache eviction on revalidate (finding 10)', () => {
  it('404/403 evict, other statuses do not', () => {
    expect(shouldEvictCachedResponse(404)).toBe(true)
    expect(shouldEvictCachedResponse(403)).toBe(true)
    expect(shouldEvictCachedResponse(200)).toBe(false)
    expect(shouldEvictCachedResponse(500)).toBe(false)
    expect(shouldEvictCachedResponse(401)).toBe(false)
  })

  it('cacheDelete removes the entry so it cannot reopen', async () => {
    const b = memoryBackend()
    const path = '/api/v1/mailboxes/m1/messages/gone'
    await cachePut(path, { message: 1 }, b, 1000)
    await cacheDelete(path, b)
    expect(await cacheGet(path, b, 2000)).toBeNull()
  })
})

describe('replay decision (finding 2)', () => {
  it('keeps transient/auth/conflict, drops only permanent 4xx', () => {
    for (const status of [200, 201, 204])
      expect(replayDecision(status)).toBe('done')
    for (const status of [400, 404, 410, 422])
      expect(replayDecision(status)).toBe('drop')
    // A queued send hitting any of these must stay queued.
    for (const status of [401, 403, 409, 408, 429, 500, 502, 503, 418, 413])
      expect(replayDecision(status)).toBe('keep')
  })
})

describe('queue owner and route guards (finding 3)', () => {
  const item = (over: Partial<QueuedMutation> = {}): QueuedMutation => ({
    id: 1,
    method: 'POST',
    path: '/api/v1/mailboxes/m1/send',
    body: '{}',
    at: 1000,
    owner: 'a@example.com',
    ...over,
  })

  it('replays only for the owning account', () => {
    expect(canReplayItem(item(), 'a@example.com', '#/', 2000)).toBe(true)
    expect(canReplayItem(item(), 'A@Example.com', '#/', 2000)).toBe(true)
    expect(canReplayItem(item(), 'b@example.com', '#/', 2000)).toBe(false)
    expect(canReplayItem(item(), null, '#/', 2000)).toBe(false)
    expect(canReplayItem(item(), undefined, '#/', 2000)).toBe(false)
  })

  it('never replays untagged legacy items under any account', () => {
    expect(
      canReplayItem(item({ owner: undefined }), 'a@example.com', '#/', 2000),
    ).toBe(false)
    expect(
      canReplayItem(item({ owner: null }), 'a@example.com', '#/', 2000),
    ).toBe(false)
  })

  it('never replays on public routes', () => {
    for (const hash of [
      '#/book/konsultasi',
      '#/invite?token=x',
      '#/reset-password?token=x',
      '#/signed-out',
      '#/login',
    ]) {
      expect(isPublicRoute(hash)).toBe(true)
      expect(canReplayItem(item(), 'a@example.com', hash, 2000)).toBe(false)
    }
    for (const hash of ['#/', '#/organize', '#/calendar', ''])
      expect(isPublicRoute(hash)).toBe(false)
  })

  it('expired items do not replay', () => {
    expect(
      canReplayItem(item(), 'a@example.com', '#/', 1000 + QUEUE_TTL_MS + 1),
    ).toBe(false)
  })
})

describe('queue expiry, idempotency, bodyless DELETE (finding 13)', () => {
  it('tags owner and idempotency key, queues bodyless DELETE', async () => {
    const b = memoryBackend()
    expect(
      await queueAdd(
        'DELETE',
        '/api/v1/mailboxes/m1/messages/a',
        null,
        b,
        100,
        {
          owner: 'A@Example.com',
          idempotencyKey: 'key-1',
        },
      ),
    ).toBe(true)
    const [q] = await queueAll(b)
    expect(q.body).toBeNull()
    expect(q.owner).toBe('a@example.com')
    expect(q.idempotencyKey).toBe('key-1')
  })

  it('generates an idempotency key when none is supplied', async () => {
    const b = memoryBackend()
    await queueAdd('POST', '/api/v1/mailboxes/m1/send', '{}', b, 100, {
      owner: 'a@example.com',
    })
    await queueAdd('POST', '/api/v1/mailboxes/m1/send', '{}', b, 200, {
      owner: 'a@example.com',
    })
    const keys = (await queueAll(b)).map((q) => q.idempotencyKey)
    expect(keys[0]).toBeTruthy()
    expect(keys[1]).toBeTruthy()
    expect(keys[0]).not.toBe(keys[1])
  })

  it('prunes expired items including held legacy items, with a count', async () => {
    const b = memoryBackend()
    await queueAdd('POST', '/api/v1/mailboxes/m1/send', '{}', b, 100, {
      owner: 'a@example.com',
    })
    // Legacy untagged item, written before owner tagging existed.
    await b.queue.put('legacy', {
      id: 50,
      method: 'POST',
      path: '/api/v1/mailboxes/m1/send',
      body: '{}',
      at: 100,
    })
    await queueAdd(
      'POST',
      '/api/v1/mailboxes/m1/send',
      '{}',
      b,
      100 + QUEUE_TTL_MS,
      {
        owner: 'a@example.com',
      },
    )
    expect(await queuePruneExpired(b, 100 + QUEUE_TTL_MS + 1)).toBe(2)
    expect(await queueCount(b)).toBe(1)
    expect(await queuePruneExpired(b, 100 + QUEUE_TTL_MS + 2)).toBe(0)
  })
})
