// Persistent offline cache + mutation queue, backed by IndexedDB.
//
// Security boundary: cached mail is sensitive, so only same-origin
// mailbox/message GET responses are stored here (see isCacheablePath).
// Auth, session, company admin, and backup responses are never cached.
// The queue holds only mailbox mutations (send/move/star/seen/delete/
// drafts); auth and admin mutations are never queued, because replaying
// them later under a possibly different session would be wrong.
// Everything is wiped on logout / session loss via wipeOfflineCache().
// Queued items are tagged with the account that queued them and
// replay only under that account on a signed-in route; untagged
// items from before tagging are held, never executed, and dropped
// at the queue TTL.

export type CachedResponse = {
  /** When the body was fetched. The TTL runs from here, so reading
   * an entry never extends how long mail is retained. */
  storedAt: number
  /** Last read. Only drives LRU eviction. */
  accessedAt: number
  body: unknown
  /** Legacy single-timestamp shape, read as both stored/accessed. */
  at?: number
}
export type QueuedMutation = {
  id: number
  method: string
  path: string
  body: string | null
  at: number
  /** Account email that queued the action. Replay runs only under
   * this account. Missing on items queued before tagging existed:
   * those are never replayed (the owner is unknowable), they are
   * held until the queue TTL drops them. */
  owner?: string | null
  /** Sent as Idempotency-Key on the original attempt and on every
   * replay, so a retry after a lost response can dedupe server-side. */
  idempotencyKey?: string
}

export const CACHE_MAX_ENTRIES = 200
export const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000
export const QUEUE_MAX = 100
export const QUEUE_TTL_MS = 7 * 24 * 60 * 60 * 1000

export function newIdempotencyKey(): string {
  const c = globalThis.crypto
  if (c?.randomUUID) return c.randomUUID()
  if (c?.getRandomValues) {
    const bytes = c.getRandomValues(new Uint8Array(16))
    return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`
}

/** What replay does with one item after the server answers.
 * - done: applied, remove it.
 * - drop: permanently refused (the request can never succeed as
 *   queued), remove it and count it so the loss is surfaced.
 * - keep: transient, auth, or conflict failure. The item stays
 *   queued and replay stops, preserving order for everything after
 *   it. A queued send is never silently discarded on a 5xx/401/403/
 *   409, and unknown statuses keep too: only the named permanent
 *   class drops. */
export type ReplayDecision = 'done' | 'drop' | 'keep'
const PERMANENT_DROP_STATUSES = new Set([400, 404, 410, 422])
export function replayDecision(status: number): ReplayDecision {
  if (status >= 200 && status < 300) return 'done'
  if (PERMANENT_DROP_STATUSES.has(status)) return 'drop'
  return 'keep'
}

/** Routes that render without (or before) a session. The queue
 * never replays here, even if a session cookie exists: a shared
 * booking or invite link must not flush another account's mail
 * actions. Login has no hash of its own; the signed-out screen and
 * the no-session guard in the caller cover it. */
export function isPublicRoute(hash: string): boolean {
  const r = hash.replace(/^#/, '')
  return (
    r === '/book' ||
    r.startsWith('/book/') ||
    r.startsWith('/invite') ||
    r.startsWith('/reset-password') ||
    r === '/signed-out' ||
    r === '/login'
  )
}

export const isQueueExpired = (item: QueuedMutation, now: number) =>
  now - item.at > QUEUE_TTL_MS

/** An item replays only for the account that queued it, on a
 * signed-in route, inside its TTL. Untagged legacy items match no
 * account and therefore never execute. */
export function canReplayItem(
  item: QueuedMutation,
  sessionEmail: string | null | undefined,
  hash: string,
  now = Date.now(),
): boolean {
  if (!sessionEmail || isPublicRoute(hash) || isQueueExpired(item, now))
    return false
  return (
    !!item.owner &&
    item.owner.trim().toLowerCase() === sessionEmail.trim().toLowerCase()
  )
}

/** A revalidated message the server now refuses (deleted or no
 * longer accessible) must leave the persistent cache, or it stays
 * openable from IndexedDB after deletion. */
export const shouldEvictCachedResponse = (status: number) =>
  status === 404 || status === 403

/** Only mailbox message/list GETs may persist. Nothing else. */
export function isCacheablePath(path: string): boolean {
  const p = path.split('?')[0]
  if (p === '/api/v1/mailboxes') return true
  return /^\/api\/v1\/mailboxes\/[^/]+\/(messages|threads)(\/[^/]+)?$/.test(p)
}

/** Only mailbox mutations queue offline. Auth/admin/backup never do. */
export function isQueueableMutation(method: string, path: string): boolean {
  if (method === 'GET' || method === 'HEAD') return false
  const p = path.split('?')[0]
  if (!/^\/api\/v1\/mailboxes\/[^/]+\//.test(p)) return false
  // One-time tokens and undo-cancel are meaningless when replayed late.
  if (p.includes('/html-body-token') || p.includes('/pending-sends/'))
    return false
  return true
}

type Store = {
  get(key: string): Promise<unknown>
  put(key: string, value: unknown): Promise<void>
  delete(key: string): Promise<void>
  entries(): Promise<[string, unknown][]>
  clear(): Promise<void>
}
export type OfflineBackend = { cache: Store; queue: Store }

function memoryStore(): Store {
  const map = new Map<string, unknown>()
  return {
    get: async (k) => map.get(k),
    put: async (k, v) => void map.set(k, v),
    delete: async (k) => void map.delete(k),
    entries: async () => [...map.entries()],
    clear: async () => map.clear(),
  }
}
export const memoryBackend = (): OfflineBackend => ({
  cache: memoryStore(),
  queue: memoryStore(),
})

function idbStore(db: Promise<IDBDatabase>, name: string): Store {
  const tx = async <T>(
    mode: IDBTransactionMode,
    run: (s: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> => {
    const store = (await db).transaction(name, mode).objectStore(name)
    return new Promise((resolve, reject) => {
      const req = run(store)
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => reject(req.error)
    })
  }
  return {
    get: (k) => tx('readonly', (s) => s.get(k)),
    put: async (k, v) => void (await tx('readwrite', (s) => s.put(v, k))),
    delete: async (k) => void (await tx('readwrite', (s) => s.delete(k))),
    entries: async () => {
      const keys = await tx('readonly', (s) => s.getAllKeys())
      const vals = await tx('readonly', (s) => s.getAll())
      return keys.map((k, i) => [String(k), vals[i]] as [string, unknown])
    },
    clear: async () => void (await tx('readwrite', (s) => s.clear())),
  }
}

let defaultBackend: OfflineBackend | null = null
function backend(): OfflineBackend {
  if (defaultBackend) return defaultBackend
  if (typeof indexedDB === 'undefined') {
    defaultBackend = memoryBackend()
    return defaultBackend
  }
  const db = new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open('iris-offline', 1)
    req.onupgradeneeded = () => {
      req.result.createObjectStore('cache')
      req.result.createObjectStore('queue')
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
  defaultBackend = { cache: idbStore(db, 'cache'), queue: idbStore(db, 'queue') }
  return defaultBackend
}

export async function cacheGet(
  path: string,
  b: OfflineBackend = backend(),
  now = Date.now(),
): Promise<unknown | null> {
  if (!isCacheablePath(path)) return null
  try {
    const hit = (await b.cache.get(path)) as CachedResponse | undefined
    if (!hit) return null
    const storedAt = hit.storedAt ?? hit.at ?? 0
    if (now - storedAt > CACHE_TTL_MS) {
      await b.cache.delete(path)
      return null
    }
    // Touch for LRU only: accessedAt moves, storedAt does not, so
    // the retention bound stays CACHE_TTL_MS from fetch time.
    await b.cache.put(path, { storedAt, accessedAt: now, body: hit.body })
    return hit.body
  } catch {
    return null
  }
}

export async function cachePut(
  path: string,
  body: unknown,
  b: OfflineBackend = backend(),
  now = Date.now(),
): Promise<void> {
  if (!isCacheablePath(path)) return
  try {
    await b.cache.put(path, {
      storedAt: now,
      accessedAt: now,
      body,
    } satisfies CachedResponse)
    const all = await b.cache.entries()
    if (all.length > CACHE_MAX_ENTRIES) {
      const accessed = (v: unknown) => {
        const e = v as CachedResponse
        return e?.accessedAt ?? e?.at ?? 0
      }
      const sorted = all.sort((a, c) => accessed(a[1]) - accessed(c[1]))
      for (const [key] of sorted.slice(0, all.length - CACHE_MAX_ENTRIES))
        await b.cache.delete(key)
    }
  } catch {
    /* storage full or blocked: cache is best-effort */
  }
}

/** Drop one cached response (deleted/forbidden on revalidate). */
export async function cacheDelete(
  path: string,
  b: OfflineBackend = backend(),
): Promise<void> {
  try {
    await b.cache.delete(path)
  } catch {
    /* ignore */
  }
}

let queueSeq = 0
export async function queueAdd(
  method: string,
  path: string,
  body: string | null,
  b: OfflineBackend = backend(),
  now = Date.now(),
  opts: { owner?: string | null; idempotencyKey?: string } = {},
): Promise<boolean> {
  if (!isQueueableMutation(method, path)) return false
  // No owner, no queue: an untagged item could only ever be held
  // and dropped, which would lose the action silently. Refusing
  // here makes the caller surface the failure instead.
  const owner = opts.owner?.trim().toLowerCase()
  if (!owner) return false
  try {
    let all = await b.queue.entries()
    if (all.length >= QUEUE_MAX) {
      // Make room from expired items first. Expiry otherwise
      // prunes in replay, where the dropped count is surfaced.
      await queuePruneExpired(b, now)
      all = await b.queue.entries()
      if (all.length >= QUEUE_MAX) return false
    }
    const id = now * 1000 + (queueSeq++ % 1000)
    await b.queue.put(String(id), {
      id,
      method,
      path,
      body,
      at: now,
      owner,
      idempotencyKey: opts.idempotencyKey ?? newIdempotencyKey(),
    } satisfies QueuedMutation)
    return true
  } catch {
    return false
  }
}

/** Drop items past the queue TTL (including held legacy untagged
 * items). Returns how many were dropped so the caller can surface
 * the count instead of losing them silently. */
export async function queuePruneExpired(
  b: OfflineBackend = backend(),
  now = Date.now(),
): Promise<number> {
  try {
    let dropped = 0
    for (const [key, v] of await b.queue.entries()) {
      if (isQueueExpired(v as QueuedMutation, now)) {
        await b.queue.delete(key)
        dropped++
      }
    }
    return dropped
  } catch {
    return 0
  }
}

export async function queueAll(
  b: OfflineBackend = backend(),
): Promise<QueuedMutation[]> {
  try {
    return (await b.queue.entries())
      .map(([, v]) => v as QueuedMutation)
      .sort((a, c) => a.id - c.id)
  } catch {
    return []
  }
}

export async function queueRemove(
  id: number,
  b: OfflineBackend = backend(),
): Promise<void> {
  try {
    await b.queue.delete(String(id))
  } catch {
    /* ignore */
  }
}

export async function queueCount(
  b: OfflineBackend = backend(),
): Promise<number> {
  return (await queueAll(b)).length
}

/** Logout / session loss: no cached mail or queued action survives. */
export async function wipeOfflineCache(
  b: OfflineBackend = backend(),
): Promise<void> {
  try {
    await b.cache.clear()
    await b.queue.clear()
  } catch {
    /* ignore */
  }
}
