// Persistent offline cache + mutation queue, backed by IndexedDB.
//
// Security boundary: cached mail is sensitive, so only same-origin
// mailbox/message GET responses are stored here (see isCacheablePath).
// Auth, session, company admin, and backup responses are never cached.
// The queue holds only mailbox mutations (send/move/star/seen/delete/
// drafts); auth and admin mutations are never queued, because replaying
// them later under a possibly different session would be wrong.
// Everything is wiped on logout / session loss via wipeOfflineCache().

export type CachedResponse = { at: number; body: unknown }
export type QueuedMutation = {
  id: number
  method: string
  path: string
  body: string | null
  at: number
}

export const CACHE_MAX_ENTRIES = 200
export const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000
export const QUEUE_MAX = 100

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
    if (now - hit.at > CACHE_TTL_MS) {
      await b.cache.delete(path)
      return null
    }
    // Touch for LRU: re-put with a fresh timestamp keeps hot mail.
    await b.cache.put(path, { at: now, body: hit.body })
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
    await b.cache.put(path, { at: now, body } satisfies CachedResponse)
    const all = await b.cache.entries()
    if (all.length > CACHE_MAX_ENTRIES) {
      const sorted = all.sort(
        (a, c) =>
          ((a[1] as CachedResponse)?.at ?? 0) -
          ((c[1] as CachedResponse)?.at ?? 0),
      )
      for (const [key] of sorted.slice(0, all.length - CACHE_MAX_ENTRIES))
        await b.cache.delete(key)
    }
  } catch {
    /* storage full or blocked: cache is best-effort */
  }
}

let queueSeq = 0
export async function queueAdd(
  method: string,
  path: string,
  body: string | null,
  b: OfflineBackend = backend(),
  now = Date.now(),
): Promise<boolean> {
  if (!isQueueableMutation(method, path)) return false
  try {
    const all = await b.queue.entries()
    if (all.length >= QUEUE_MAX) return false
    const id = now * 1000 + (queueSeq++ % 1000)
    await b.queue.put(String(id), {
      id,
      method,
      path,
      body,
      at: now,
    } satisfies QueuedMutation)
    return true
  } catch {
    return false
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
