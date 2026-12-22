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
//
// A replay failure never blocks the whole queue until expiry:
// - 403/409 and other non-transient refusals park the one item.
//   The banner surfaces the parked count with Retry/Drop actions.
// - Transient failures (network, 408, 429, 5xx) retry on a timer
//   with exponential backoff, then park after QUEUE_MAX_ATTEMPTS.
// - 401 and CSRF failure stop the run: every later item would fail
//   the same way, and sign-in re-triggers replay.
// Ordering is preserved only where it can matter: mutations on the
// same message (including a draft save/send carrying that draft id),
// the signature, and one folder/label/filter resource never overtake
// an earlier parked or retry-waiting mutation on the same key.
// Independent actions (other messages, sends without a draft id,
// collection creates) proceed past a blocked item.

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
  /** Replay attempts that failed transiently or parked the item. */
  attempts?: number
  /** Last failure status (0 = network). Set with nextRetryAt null
   * means parked: no automatic retry, the user retries or drops it
   * from the banner. Set with a future nextRetryAt means waiting
   * out a backoff. Absent/null means never failed. */
  blockedStatus?: number | null
  nextRetryAt?: number | null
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
 * - park: refused in a way retrying will not fix (403, 409, other
 *   4xx/3xx). The item stays queued for the user to retry or drop
 *   from the banner, and later independent items still replay.
 * - retry: transient (network status 0, 408, 429, 5xx). The item
 *   waits out a backoff and a timer replays it; later independent
 *   items still replay.
 * - stop: 401 or CSRF failure. The session itself is the problem,
 *   so the run stops instead of parking every remaining item.
 * A queued send is never silently discarded: only the named
 * permanent class drops. */
export type ReplayDecision = 'done' | 'drop' | 'park' | 'retry' | 'stop'
const PERMANENT_DROP_STATUSES = new Set([400, 404, 410, 422])
export function replayDecision(status: number, code?: string): ReplayDecision {
  if (status >= 200 && status < 300) return 'done'
  if (PERMANENT_DROP_STATUSES.has(status)) return 'drop'
  if (status === 401 || (status === 403 && code === 'csrf_failed'))
    return 'stop'
  if (status === 0 || status === 408 || status === 429 || status >= 500)
    return 'retry'
  return 'park'
}

export const QUEUE_RETRY_BASE_MS = 5_000
export const QUEUE_RETRY_MAX_MS = 5 * 60_000
export const QUEUE_MAX_ATTEMPTS = 8

/** Backoff after the given failed attempt count (1-based). */
export function retryDelayMs(attempts: number): number {
  const n = Math.max(1, attempts)
  return Math.min(QUEUE_RETRY_MAX_MS, QUEUE_RETRY_BASE_MS * 2 ** (n - 1))
}

/** Delay before a scheduled replay timer fires. Never below the
 * base backoff: a due item that could not run in the last pass
 * (added mid-run, or behind a run that stopped) must not spin the
 * timer at 0ms. */
export function replayRetryDelayMs(at: number, now = Date.now()): number {
  return Math.max(QUEUE_RETRY_BASE_MS, at - now)
}

/** Retry-After as milliseconds, clamped. Null when absent/invalid. */
export function retryAfterMs(
  header: string | null | undefined,
  now: number,
): number | null {
  if (!header) return null
  const secs = Number(header)
  const ms = Number.isFinite(secs) ? secs * 1000 : Date.parse(header) - now
  if (!Number.isFinite(ms)) return null
  return Math.min(15 * 60_000, Math.max(0, ms))
}

export const isParked = (item: QueuedMutation) =>
  item.blockedStatus != null && item.nextRetryAt == null

/** Due for an attempt now. A network-blocked item (status 0) is
 * also due when connectivity returns, without waiting out a
 * backoff meant for a dead connection; server backoff (5xx/429)
 * is always honoured. */
export function isDueForReplay(
  item: QueuedMutation,
  now: number,
  forceNetworkRetry = false,
): boolean {
  if (isParked(item)) return false
  if (item.nextRetryAt == null || item.nextRetryAt <= now) return true
  return forceNetworkRetry && item.blockedStatus === 0
}

/** State after a park/retry failure. Transient failures park once
 * the attempt cap is reached, so a poison item ends in the banner
 * instead of retrying until the queue TTL. */
export function queueFailurePatch(
  item: QueuedMutation,
  status: number,
  now: number,
  retryAfter?: string | null,
): Pick<QueuedMutation, 'attempts' | 'blockedStatus' | 'nextRetryAt'> {
  const attempts = (item.attempts ?? 0) + 1
  if (replayDecision(status) === 'retry' && attempts < QUEUE_MAX_ATTEMPTS) {
    const delay = Math.max(
      retryDelayMs(attempts),
      retryAfterMs(retryAfter, now) ?? 0,
    )
    return { attempts, blockedStatus: status, nextRetryAt: now + delay }
  }
  return { attempts, blockedStatus: status, nextRetryAt: null }
}

/** Ordering key: items sharing a key replay in queue order and
 * never overtake a blocked earlier item with the same key. Items
 * with a unique key are independent of everything else. */
export function queueOrderingKey(item: QueuedMutation): string {
  const p = item.path.split('?')[0]
  const m = p.match(/^\/api\/v1\/mailboxes\/([^/]+)\/(.+)$/)
  if (!m) return `item:${item.id}`
  const [, mb, rest] = m
  const msg = rest.match(/^messages\/([^/]+)(?:\/|$)/)
  if (msg) return `msg:${mb}:${msg[1]}`
  if (rest === 'drafts' || rest === 'send') {
    // A draft save and the send/delete of that same draft are one
    // sequence; a send without a draft id is independent.
    try {
      const draftId = (JSON.parse(item.body ?? '{}') as { draft_id?: unknown })
        .draft_id
      if (typeof draftId === 'string' && draftId)
        return `msg:${mb}:${encodeURIComponent(draftId)}`
    } catch {
      /* unparseable body: treat as independent */
    }
    return `item:${item.id}`
  }
  if (rest === 'signature') return `signature:${mb}`
  if (/^(folders|labels|filters)\/[^/]+$/.test(rest))
    return `resource:${mb}:${rest}`
  return `item:${item.id}`
}

/** Earliest time a replay timer can usefully fire for these items
 * (already filtered to the signed-in account), or null when no
 * item is actionable. Parked items need the banner, and an item
 * held behind a parked or backoff-waiting item with the same
 * ordering key cannot run until that blocker clears, so neither
 * schedules a timer. A due item that is not held counts as
 * actionable now; the caller clamps the delay with
 * replayRetryDelayMs so it cannot spin. */
export function earliestActionableRetryAt(
  items: QueuedMutation[],
  now = Date.now(),
): number | null {
  const blockedKeys = new Set<string>()
  let earliest: number | null = null
  const note = (at: number) => {
    if (earliest == null || at < earliest) earliest = at
  }
  for (const item of [...items].sort((a, c) => a.id - c.id)) {
    const key = queueOrderingKey(item)
    if (blockedKeys.has(key)) continue
    if (isParked(item)) {
      blockedKeys.add(key)
      continue
    }
    if (item.nextRetryAt != null && item.nextRetryAt > now) {
      // Waiting out a backoff: actionable at that time, and it
      // holds its ordering key until then.
      note(item.nextRetryAt)
      blockedKeys.add(key)
      continue
    }
    note(item.nextRetryAt ?? now)
  }
  return earliest
}

export type ReplayAttemptResult = {
  status: number
  code?: string
  retryAfter?: string | null
}
export type ReplaySummary = {
  done: number
  dropped: number
  /** Items newly parked this run (need the banner actions). */
  parked: number
  /** Items newly waiting out a backoff this run. */
  retrying: number
  stopped: 'auth' | 'network' | null
  aborted: boolean
  earliestRetryAt: number | null
}

/** Replay already-filtered, queue-ordered items. `attempt` performs
 * one request and resolves its status (throwing means the network
 * failed); `remove`/`update` persist the outcome. A blocked item
 * parks or waits and the run continues past it, except items that
 * share its ordering key, which keep their place behind it. */
export async function runQueueReplay(
  items: QueuedMutation[],
  attempt: (item: QueuedMutation) => Promise<ReplayAttemptResult>,
  hooks: {
    remove: (id: number) => Promise<void>
    update: (item: QueuedMutation) => Promise<void>
  },
  opts: {
    now?: number
    forceNetworkRetry?: boolean
    shouldContinue?: () => boolean
  } = {},
): Promise<ReplaySummary> {
  const now = opts.now ?? Date.now()
  const summary: ReplaySummary = {
    done: 0,
    dropped: 0,
    parked: 0,
    retrying: 0,
    stopped: null,
    aborted: false,
    earliestRetryAt: null,
  }
  const blockedKeys = new Set<string>()
  const noteRetryAt = (at: number | null | undefined) => {
    if (
      at != null &&
      (summary.earliestRetryAt == null || at < summary.earliestRetryAt)
    )
      summary.earliestRetryAt = at
  }
  for (const item of items) {
    const key = queueOrderingKey(item)
    if (blockedKeys.has(key)) continue
    if (!isDueForReplay(item, now, opts.forceNetworkRetry)) {
      // Parked or waiting: holds its ordering key, nothing else.
      blockedKeys.add(key)
      noteRetryAt(item.nextRetryAt)
      continue
    }
    if (opts.shouldContinue && !opts.shouldContinue()) {
      summary.aborted = true
      break
    }
    let result: ReplayAttemptResult
    try {
      result = await attempt(item)
    } catch {
      // Connection lost mid-run: later items would fail the same
      // way, so stop, but this item retries on the backoff timer
      // (or immediately when the online event fires).
      const patch = queueFailurePatch(item, 0, now)
      await hooks.update({ ...item, ...patch })
      if (patch.nextRetryAt == null) summary.parked++
      else {
        summary.retrying++
        noteRetryAt(patch.nextRetryAt)
      }
      summary.stopped = 'network'
      break
    }
    const decision = replayDecision(result.status, result.code)
    if (decision === 'stop') {
      summary.stopped = 'auth'
      break
    }
    if (decision === 'done' || decision === 'drop') {
      await hooks.remove(item.id)
      if (decision === 'done') summary.done++
      else summary.dropped++
      continue
    }
    const patch = queueFailurePatch(item, result.status, now, result.retryAfter)
    await hooks.update({ ...item, ...patch })
    blockedKeys.add(key)
    if (patch.nextRetryAt == null) summary.parked++
    else {
      summary.retrying++
      noteRetryAt(patch.nextRetryAt)
    }
  }
  return summary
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

/** Same signed-in account, case and padding aside. Two missing
 * emails match (both signed out); a missing email never matches a
 * present one. Banner actions captured under one account recheck
 * with this before they execute under a possibly new session. */
export function sameAccountEmail(
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
  if (!a || !b) return !a && !b
  return a.trim().toLowerCase() === b.trim().toLowerCase()
}

export const isOwnedBy = (
  item: QueuedMutation,
  email: string | null | undefined,
) => !!email && !!item.owner && sameAccountEmail(item.owner, email)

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
  return isOwnedBy(item, sessionEmail)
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

/** Remove one queued item. Storage errors propagate: a swallowed
 * failure would count the item as dropped or applied while it is
 * still queued and set to replay again. */
export async function queueRemove(
  id: number,
  b: OfflineBackend = backend(),
): Promise<void> {
  await b.queue.delete(String(id))
}

export async function queueCount(
  b: OfflineBackend = backend(),
): Promise<number> {
  return (await queueAll(b)).length
}

/** Persist a replay outcome (attempts / parked / next retry).
 * Storage errors propagate to the caller, which surfaces them:
 * swallowing one would report the outcome as saved while the old
 * item state (due, unparked) is still what replays next. */
export async function queueUpdate(
  item: QueuedMutation,
  b: OfflineBackend = backend(),
): Promise<void> {
  await b.queue.put(String(item.id), item)
}

/** Banner Drop action: discard this account's parked items only.
 * Waiting items and other accounts' items are untouched. Returns
 * how many were dropped. Dropping also unblocks later items that
 * shared an ordering key with a parked item. A storage error
 * propagates; items already dropped stay dropped. */
export async function queueDropParked(
  email: string,
  b: OfflineBackend = backend(),
): Promise<number> {
  let dropped = 0
  for (const item of await queueAll(b)) {
    if (isOwnedBy(item, email) && isParked(item)) {
      await queueRemove(item.id, b)
      dropped++
    }
  }
  return dropped
}

/** Banner Retry action: clear the parked state of this account's
 * parked items so the next replay attempts them again. A storage
 * error propagates; items already unparked stay unparked. */
export async function queueUnpark(
  email: string,
  b: OfflineBackend = backend(),
): Promise<number> {
  let unparked = 0
  for (const item of await queueAll(b)) {
    if (isOwnedBy(item, email) && isParked(item)) {
      await queueUpdate(
        { ...item, attempts: 0, blockedStatus: null, nextRetryAt: null },
        b,
      )
      unparked++
    }
  }
  return unparked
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
