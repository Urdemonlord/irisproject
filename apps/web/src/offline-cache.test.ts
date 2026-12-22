import { describe, expect, it } from 'vitest'
import {
  CACHE_MAX_ENTRIES,
  CACHE_TTL_MS,
  QUEUE_MAX_ATTEMPTS,
  QUEUE_RETRY_MAX_MS,
  QUEUE_TTL_MS,
  cacheDelete,
  cacheGet,
  cachePut,
  canReplayItem,
  earliestActionableRetryAt,
  isCacheablePath,
  isDueForReplay,
  isParked,
  isPublicRoute,
  isQueueableMutation,
  memoryBackend,
  queueAdd,
  queueAll,
  queueCount,
  queueDropParked,
  queueFailurePatch,
  queueOrderingKey,
  queuePruneExpired,
  queueRemove,
  queueUnpark,
  queueUpdate,
  replayDecision,
  replayRetryDelayMs,
  retryAfterMs,
  retryDelayMs,
  runQueueReplay,
  sameAccountEmail,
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

describe('replay decision (finding 2, review 17)', () => {
  it('drops only permanent 4xx, parks refusal, retries transient', () => {
    for (const status of [200, 201, 204])
      expect(replayDecision(status)).toBe('done')
    for (const status of [400, 404, 410, 422])
      expect(replayDecision(status)).toBe('drop')
    // Refusals park the one item instead of blocking the queue.
    for (const status of [403, 409, 418, 413, 302])
      expect(replayDecision(status)).toBe('park')
    for (const status of [0, 408, 429, 500, 502, 503])
      expect(replayDecision(status)).toBe('retry')
    // Session failures stop the run rather than parking everything.
    expect(replayDecision(401)).toBe('stop')
    expect(replayDecision(403, 'csrf_failed')).toBe('stop')
    expect(replayDecision(403, 'forbidden')).toBe('park')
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

describe('parked and retrying queue items (review 17)', () => {
  const item = (over: Partial<QueuedMutation> = {}): QueuedMutation => ({
    id: 1,
    method: 'POST',
    path: '/api/v1/mailboxes/m1/send',
    body: '{}',
    at: 1000,
    owner: 'a@example.com',
    ...over,
  })
  const hooks = (store: Map<number, QueuedMutation>) => ({
    remove: async (id: number) => void store.delete(id),
    update: async (q: QueuedMutation) => void store.set(q.id, q),
  })
  const storeOf = (items: QueuedMutation[]) =>
    new Map(items.map((q) => [q.id, q]))

  it('backoff grows, caps, and honours Retry-After', () => {
    expect(retryDelayMs(1)).toBe(5_000)
    expect(retryDelayMs(2)).toBe(10_000)
    expect(retryDelayMs(3)).toBe(20_000)
    expect(retryDelayMs(99)).toBe(QUEUE_RETRY_MAX_MS)
    expect(retryAfterMs('30', 1000)).toBe(30_000)
    expect(retryAfterMs('99999', 1000)).toBe(15 * 60_000)
    expect(retryAfterMs('nonsense', 1000)).toBeNull()
    expect(retryAfterMs(null, 1000)).toBeNull()
    const patch = queueFailurePatch(item(), 429, 1000, '60')
    expect(patch.nextRetryAt).toBe(1000 + 60_000)
    expect(patch.blockedStatus).toBe(429)
  })

  it('transient failures park at the attempt cap', () => {
    const almost = item({ attempts: QUEUE_MAX_ATTEMPTS - 2 })
    expect(queueFailurePatch(almost, 500, 1000).nextRetryAt).not.toBeNull()
    const capped = queueFailurePatch(
      item({ attempts: QUEUE_MAX_ATTEMPTS - 1 }),
      500,
      1000,
    )
    expect(capped.nextRetryAt).toBeNull()
    expect(isParked(item(capped))).toBe(true)
    expect(isDueForReplay(item(capped), 999_999)).toBe(false)
  })

  it('ordering keys group same-message and draft sequences only', () => {
    const move = item({ path: '/api/v1/mailboxes/m1/messages/a/move' })
    const del = item({
      id: 2,
      method: 'DELETE',
      path: '/api/v1/mailboxes/m1/messages/a',
    })
    const other = item({ id: 3, path: '/api/v1/mailboxes/m1/messages/b/move' })
    expect(queueOrderingKey(move)).toBe(queueOrderingKey(del))
    expect(queueOrderingKey(move)).not.toBe(queueOrderingKey(other))
    const draftSave = item({
      id: 4,
      path: '/api/v1/mailboxes/m1/drafts',
      body: JSON.stringify({ draft_id: 'a' }),
    })
    const sendDraft = item({
      id: 5,
      body: JSON.stringify({ draft_id: 'a' }),
    })
    expect(queueOrderingKey(draftSave)).toBe(queueOrderingKey(move))
    expect(queueOrderingKey(sendDraft)).toBe(queueOrderingKey(move))
    // Sends without a draft id are independent of each other.
    expect(queueOrderingKey(item({ id: 6 }))).not.toBe(
      queueOrderingKey(item({ id: 7 })),
    )
    const sig1 = item({
      id: 8,
      method: 'PUT',
      path: '/api/v1/mailboxes/m1/signature',
    })
    const sig2 = item({
      id: 9,
      method: 'PUT',
      path: '/api/v1/mailboxes/m1/signature',
    })
    expect(queueOrderingKey(sig1)).toBe(queueOrderingKey(sig2))
  })

  it('a 403/409 parks and later independent items still replay', async () => {
    const items = [
      item({ id: 1, path: '/api/v1/mailboxes/m1/messages/a/move' }),
      item({ id: 2, path: '/api/v1/mailboxes/m1/messages/a/star' }),
      item({ id: 3, path: '/api/v1/mailboxes/m1/messages/b/star' }),
      item({ id: 4 }),
    ]
    const store = storeOf(items)
    const attempted: number[] = []
    const summary = await runQueueReplay(
      items,
      async (q) => {
        attempted.push(q.id)
        return { status: q.id === 1 ? 409 : 200 }
      },
      hooks(store),
      { now: 5000 },
    )
    // Item 2 shares item 1's message and keeps its place behind it;
    // items 3 and 4 proceed past the parked item.
    expect(attempted).toEqual([1, 3, 4])
    expect(summary).toMatchObject({ done: 2, parked: 1, stopped: null })
    expect(isParked(store.get(1)!)).toBe(true)
    expect(store.get(1)!.blockedStatus).toBe(409)
    expect(store.has(2)).toBe(true)
    expect(store.has(3)).toBe(false)
  })

  it('a transient failure waits out backoff and does not block others', async () => {
    const items = [
      item({ id: 1 }),
      item({ id: 2, path: '/api/v1/mailboxes/m1/messages/b/star' }),
    ]
    const store = storeOf(items)
    const summary = await runQueueReplay(
      items,
      async (q) => ({ status: q.id === 1 ? 503 : 200 }),
      hooks(store),
      { now: 5000 },
    )
    expect(summary).toMatchObject({ done: 1, retrying: 1, parked: 0 })
    expect(store.get(1)!.nextRetryAt).toBe(5000 + retryDelayMs(1))
    expect(summary.earliestRetryAt).toBe(5000 + retryDelayMs(1))
    // Not due before the backoff ends, due after.
    expect(isDueForReplay(store.get(1)!, 5000)).toBe(false)
    expect(isDueForReplay(store.get(1)!, 5000 + retryDelayMs(1))).toBe(true)
  })

  it('a waiting item holds only its ordering key', async () => {
    const waiting = item({
      id: 1,
      path: '/api/v1/mailboxes/m1/messages/a/move',
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 999_999,
    })
    const items = [
      waiting,
      item({ id: 2, path: '/api/v1/mailboxes/m1/messages/a/star' }),
      item({ id: 3, path: '/api/v1/mailboxes/m1/messages/b/star' }),
    ]
    const store = storeOf(items)
    const attempted: number[] = []
    const summary = await runQueueReplay(
      items,
      async (q) => {
        attempted.push(q.id)
        return { status: 200 }
      },
      hooks(store),
      { now: 5000 },
    )
    expect(attempted).toEqual([3])
    expect(summary.earliestRetryAt).toBe(999_999)
  })

  it('online force retries network-blocked but not server backoff', async () => {
    const net = item({
      id: 1,
      attempts: 1,
      blockedStatus: 0,
      nextRetryAt: 999_999,
    })
    const srv = item({
      id: 2,
      attempts: 1,
      blockedStatus: 503,
      nextRetryAt: 999_999,
    })
    expect(isDueForReplay(net, 5000, true)).toBe(true)
    expect(isDueForReplay(srv, 5000, true)).toBe(false)
    const store = storeOf([net, srv])
    const attempted: number[] = []
    await runQueueReplay(
      [net, srv],
      async (q) => {
        attempted.push(q.id)
        return { status: 200 }
      },
      hooks(store),
      { now: 5000, forceNetworkRetry: true },
    )
    expect(attempted).toEqual([1])
  })

  it('401 stops the run and leaves items untouched', async () => {
    const items = [item({ id: 1 }), item({ id: 2 })]
    const store = storeOf(items)
    const attempted: number[] = []
    const summary = await runQueueReplay(
      items,
      async (q) => {
        attempted.push(q.id)
        return { status: 401 }
      },
      hooks(store),
      { now: 5000 },
    )
    expect(attempted).toEqual([1])
    expect(summary.stopped).toBe('auth')
    expect(store.get(1)!.blockedStatus).toBeUndefined()
    expect(store.size).toBe(2)
  })

  it('network failure stops the run and schedules a retry', async () => {
    const items = [item({ id: 1 }), item({ id: 2 })]
    const store = storeOf(items)
    const summary = await runQueueReplay(
      items,
      async () => {
        throw new Error('offline')
      },
      hooks(store),
      { now: 5000 },
    )
    expect(summary).toMatchObject({ stopped: 'network', retrying: 1 })
    expect(store.get(1)!.blockedStatus).toBe(0)
    expect(store.get(1)!.nextRetryAt).toBe(5000 + retryDelayMs(1))
    expect(store.has(2)).toBe(true)
  })

  it('drop-parked and unpark touch only this account parked items', async () => {
    const b = memoryBackend()
    const parkedMine = item({ id: 1, attempts: 1, blockedStatus: 403 })
    const waitingMine = item({
      id: 2,
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 999_999,
    })
    const parkedOther = item({
      id: 3,
      owner: 'b@example.com',
      attempts: 1,
      blockedStatus: 409,
    })
    for (const q of [parkedMine, waitingMine, parkedOther])
      await queueUpdate(q, b)
    expect(await queueUnpark('a@example.com', b)).toBe(1)
    let all = await queueAll(b)
    expect(isParked(all.find((q) => q.id === 1)!)).toBe(false)
    expect(all.find((q) => q.id === 1)!.attempts).toBe(0)
    // Park it again, then drop: waiting and other-account items stay.
    await queueUpdate(parkedMine, b)
    expect(await queueDropParked('a@example.com', b)).toBe(1)
    all = await queueAll(b)
    expect(all.map((q) => q.id)).toEqual([2, 3])
  })
})

describe('retry timer, banner account, storage errors (trust fix)', () => {
  const item = (over: Partial<QueuedMutation> = {}): QueuedMutation => ({
    id: 1,
    method: 'POST',
    path: '/api/v1/mailboxes/m1/messages/a/move',
    body: '{}',
    at: 1000,
    owner: 'a@example.com',
    ...over,
  })
  const parked = (over: Partial<QueuedMutation> = {}) =>
    item({ attempts: 1, blockedStatus: 409, nextRetryAt: null, ...over })

  it('timer delay never drops below the base backoff', () => {
    expect(replayRetryDelayMs(1000, 5000)).toBe(5_000)
    expect(replayRetryDelayMs(5000, 5000)).toBe(5_000)
    expect(replayRetryDelayMs(6000, 5000)).toBe(5_000)
    expect(replayRetryDelayMs(65_000, 5000)).toBe(60_000)
  })

  it('a past-due item behind a parked item schedules no timer', () => {
    const behind = item({
      id: 2,
      path: '/api/v1/mailboxes/m1/messages/a/star',
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 2000,
    })
    // Parked alone, and parked holding a past-due item: neither
    // can run, so no timer may fire for them.
    expect(earliestActionableRetryAt([parked()], 5000)).toBeNull()
    expect(earliestActionableRetryAt([parked(), behind], 5000)).toBeNull()
    // Queue order decides, not input order.
    expect(earliestActionableRetryAt([behind, parked()], 5000)).toBeNull()
  })

  it('a past-due item behind a waiting item waits for the blocker', () => {
    const waiting = item({
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 999_999,
    })
    const behind = item({
      id: 2,
      path: '/api/v1/mailboxes/m1/messages/a/star',
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 2000,
    })
    expect(earliestActionableRetryAt([waiting, behind], 5000)).toBe(999_999)
  })

  it('independent waiting and due items are actionable', () => {
    const waiting = item({
      id: 2,
      path: '/api/v1/mailboxes/m1/messages/b/star',
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 60_000,
    })
    expect(earliestActionableRetryAt([parked(), waiting], 5000)).toBe(60_000)
    // Due and not held: actionable now, delay clamped by caller.
    const due = item({ id: 3, path: '/api/v1/mailboxes/m1/messages/b/star' })
    expect(earliestActionableRetryAt([parked(), due], 5000)).toBe(5000)
    const pastDue = item({
      id: 4,
      path: '/api/v1/mailboxes/m1/messages/b/star',
      attempts: 1,
      blockedStatus: 500,
      nextRetryAt: 2000,
    })
    expect(earliestActionableRetryAt([pastDue], 5000)).toBe(2000)
    expect(earliestActionableRetryAt([], 5000)).toBeNull()
  })

  it('sameAccountEmail gates banner actions to the same session', () => {
    expect(sameAccountEmail('a@example.com', 'A@Example.com')).toBe(true)
    expect(sameAccountEmail(' a@example.com ', 'a@example.com')).toBe(true)
    expect(sameAccountEmail('b@example.com', 'a@example.com')).toBe(false)
    expect(sameAccountEmail(null, 'a@example.com')).toBe(false)
    expect(sameAccountEmail(undefined, 'a@example.com')).toBe(false)
    expect(sameAccountEmail(null, undefined)).toBe(true)
  })

  it('queueUpdate and queueRemove propagate storage errors', async () => {
    const b = memoryBackend()
    b.queue.put = async () => {
      throw new Error('idb put failed')
    }
    await expect(queueUpdate(item(), b)).rejects.toThrow('idb put failed')
    b.queue.delete = async () => {
      throw new Error('idb delete failed')
    }
    await expect(queueRemove(1, b)).rejects.toThrow('idb delete failed')
  })

  it('banner unpark and drop propagate storage errors', async () => {
    const b = memoryBackend()
    await queueUpdate(parked(), b)
    b.queue.put = async () => {
      throw new Error('idb put failed')
    }
    await expect(queueUnpark('a@example.com', b)).rejects.toThrow(
      'idb put failed',
    )
    b.queue.delete = async () => {
      throw new Error('idb delete failed')
    }
    await expect(queueDropParked('a@example.com', b)).rejects.toThrow(
      'idb delete failed',
    )
    // Nothing was silently unparked or dropped.
    const all = await queueAll(b)
    expect(all).toHaveLength(1)
    expect(isParked(all[0])).toBe(true)
  })

  it('replay propagates a failed outcome write instead of hiding it', async () => {
    await expect(
      runQueueReplay(
        [item()],
        async () => ({ status: 409 }),
        {
          remove: async () => {},
          update: async () => {
            throw new Error('idb put failed')
          },
        },
        { now: 5000 },
      ),
    ).rejects.toThrow('idb put failed')
    await expect(
      runQueueReplay(
        [item()],
        async () => ({ status: 200 }),
        {
          remove: async () => {
            throw new Error('idb delete failed')
          },
          update: async () => {},
        },
        { now: 5000 },
      ),
    ).rejects.toThrow('idb delete failed')
  })
})
