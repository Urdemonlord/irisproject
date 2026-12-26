import { SITE, footerLinks, initSite, setPage } from './site'
import { rewriteRemoteImages } from './remote-images'
import {
  QUEUE_RETRY_MAX_MS,
  cacheDelete,
  cacheGet,
  cachePut,
  canReplayItem,
  earliestActionableRetryAt,
  isCacheablePath,
  isOwnedBy,
  isParked,
  isPublicRoute,
  isQueueableMutation,
  newIdempotencyKey,
  queueAdd,
  queueAll,
  queueDropParked,
  queuePruneExpired,
  queueRemove,
  queueUnpark,
  queueUpdate,
  replayRetryDelayMs,
  runQueueReplay,
  sameAccountEmail,
  shouldEvictCachedResponse,
  wipeOfflineCache,
} from './offline-cache'
import {
  MessageGoneRegistry,
  mailDarkStyle,
  mailFrameCsp,
} from './reader-helpers'
import {
  MailBodyThemeRefresh,
  ThemeListeners,
  applyTheme,
  buildFrameForCurrentTheme,
  isStaleFrameBuild,
  loadThemeSetting,
  saveThemeSetting,
  type ThemeSetting,
} from './theme'
import {
  createPasswordToggle,
  passwordLengthState,
  passwordMatchState,
  passwordStrength,
} from './password-field'
import { INTEGRATION_DOCS_HTML } from './docs-integrations'
import { createPeopleSearchControls, peopleSearchError } from './people-search'
import { fetchAllPeoplePages, PICKER_PAGE_SIZE } from './people-picker'
import { applySessionIfCurrent, type SessionInfo } from './account-session'
import {
  BACKUP_SCOPE_WARNING,
  PENDING_RESTORE_WARNING,
  RESTORE_CONFIRM_WORD,
  backupErrorText,
  restoreReportLines,
  type BackupStatus,
  type RestoreReport,
} from './backup'
import {
  MONTHS_ID,
  WEEKDAYS_ID,
  addDaysKey,
  addMonths,
  dayHeading,
  draftFromEvent,
  eventPayload,
  expandEvents,
  gridRange,
  groupByDay,
  hasForeignRecurrence,
  localWindowToUtc,
  monthGrid,
  monthLabel,
  parseAttendees,
  parseDateKey,
  pickDefaultCalendar,
  todayKey,
  validateEventDraft,
  type CalendarEvent,
  type CalendarInfo,
  type EventDraft,
  type Occurrence,
  type Recurrence,
} from './calendar-dates'
import {
  GMAIL_PRESET,
  importErrorText,
  importJobActive,
  importProgressPercent,
  importStatusLine,
  type ImportJob,
} from './import-imap'
import {
  BOOKING_DURATIONS,
  BOOKING_TIMEZONES,
  WEEKDAY_KEYS,
  WEEKDAY_LABELS,
  defaultWorkingHours,
  formatBookingWhen,
  groupSlotsByDay,
  guestTimeZoneOptions,
  normalizeWorkingHours,
  slugify,
  upcomingBookings,
  validateBookingPageDraft,
  type Booking,
  type BookingPage,
  type BookingPageDraft,
  type PublicBookingPage,
  type WorkingHours,
} from './booking-slots'
import {
  AGENT_FOLDER_OPTIONS,
  AGENT_SCOPE_OPTIONS,
  agentEventLabel,
  agentKeyErrorText,
  agentKeyStatusLabel,
  agentScopeLabel,
  buildCreateAgentKeyPayload,
  mcpConfigExample,
  type AgentKey,
  type AgentKeyEvent,
} from './agent-access'

type Summary = {
  id: string
  from: string
  to: string[]
  subject: string
  preview: string
  received_at: string
  is_read: boolean
  is_draft?: boolean
  has_attachment?: boolean
  is_starred?: boolean
  labels?: string[]
  thread_id?: string | null
}
type Attachment = {
  part_id: string
  blob_id: string
  name: string
  content_type: string
  size: number
  disposition?: string | null
  cid?: string | null
}
type MimePart = {
  part_id: string
  content_type: string
  name?: string | null
  disposition?: string | null
  size: number
}
type Detail = Summary & {
  text_body: string | null
  html_body: string | null
  cc?: string[]
  message_id?: string | null
  references?: string[]
  attachments?: Attachment[]
  mime_parts?: MimePart[]
  body_source?: string
}
type TempInbox = {
  id: string
  address: string
  access_token: string
  expires_at: string
  extensions_left?: number
}
type Contact = { id: string; name: string; email: string }

const app = document.querySelector<HTMLDivElement>('#app')!

// Requests started by /early.js before this bundle loaded.
declare global {
  interface Window {
    __early?: Record<string, Promise<Response>>
  }
}
function takeEarly(path: string) {
  const p = window.__early?.[path]
  if (p) delete window.__early![path]
  return p
}

class HttpError extends Error {
  constructor(
    public status: number,
    public code: string,
    public messageText = '',
  ) {
    super(code)
  }
}

const csrfCookie = () =>
  document.cookie
    .split('; ')
    .find((c) => c.startsWith('iris_csrf='))
    ?.slice(10)
async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...(init.headers as Record<string, string>),
  }
  // Queueable mailbox mutations carry a client idempotency key from
  // the first attempt, so if the response is lost and the queued
  // copy replays later, the server can dedupe instead of sending
  // twice. The same key is stored with the queued item.
  const queueable = isQueueableMutation(method, path)
  const idempotencyKey = queueable ? newIdempotencyKey() : null
  if (
    idempotencyKey &&
    !headers['Idempotency-Key'] &&
    !headers['idempotency-key']
  )
    headers['Idempotency-Key'] = idempotencyKey
  if (method !== 'GET' && method !== 'HEAD') {
    if (!csrfCookie())
      await fetch('/auth/csrf', { credentials: 'same-origin' }).catch(() => {})
    headers['x-csrf-token'] = csrfCookie() ?? ''
  }
  let res: Response
  const early = method === 'GET' ? takeEarly(path) : undefined
  try {
    res = await (early ??
      fetch(path, { credentials: 'same-origin', ...init, headers }))
  } catch {
    // Offline: serve the persistent cache for mailbox reads, queue
    // mailbox mutations for replay. Everything else fails as before.
    if (method === 'GET' && isCacheablePath(path)) {
      const hit = await cacheGet(path)
      if (hit != null) return hit as T
    }
    if (
      queueable &&
      (typeof init.body === 'string' || init.body == null) &&
      // Tag with the signed-in account; without one the item could
      // never replay safely, so the failure surfaces instead.
      // Bodyless mutations (DELETE) queue with a null body.
      (await queueAdd(
        method,
        path,
        typeof init.body === 'string' ? init.body : null,
        undefined,
        Date.now(),
        { owner: account?.email, idempotencyKey: idempotencyKey ?? undefined },
      ))
    ) {
      void updateOfflineBanner()
      return { queued: true } as T
    }
    throw new HttpError(0, 'network')
  }
  if (!res.ok) {
    // Deleted or no longer accessible: the cached copy must not
    // stay openable from IndexedDB after this answer.
    if (
      method === 'GET' &&
      isCacheablePath(path) &&
      shouldEvictCachedResponse(res.status)
    )
      void cacheDelete(path)
    const body = (await res.json().catch(() => ({}))) as {
      error?: string
      message?: string
    }
    throw new HttpError(
      res.status,
      body.error ?? 'request_failed',
      typeof body.message === 'string' ? body.message : '',
    )
  }
  if (res.status === 204) return undefined as T
  const data = (await res.json()) as T
  if (method === 'GET' && isCacheablePath(path)) void cachePut(path, data)
  return data
}

// ---------- Offline: banner, queue replay, service worker ----------
// Counts and banner actions cover only the signed-in account's
// items: another account's queued actions are neither shown nor
// droppable here, and before auth is known nothing is counted.
let offlineBanner: HTMLElement | null = null
async function updateOfflineBanner() {
  const email = account?.email
  const mine = email
    ? (await queueAll()).filter((i) => isOwnedBy(i, email))
    : []
  // The account changed while the queue was read: this banner
  // would show the old account's counts and actions in the new
  // session. Render again for whoever is signed in now.
  if (!sameAccountEmail(account?.email, email)) {
    void updateOfflineBanner()
    return
  }
  const parked = mine.filter(isParked).length
  const waiting = mine.length - parked
  const offline = !navigator.onLine
  if (!offline && !mine.length) {
    offlineBanner?.remove()
    offlineBanner = null
    return
  }
  if (!offlineBanner) {
    offlineBanner = h('div', {
      className: 'offline-banner',
      role: 'status',
      'aria-live': 'polite',
    })
    document.body.append(offlineBanner)
  }
  const parts: string[] = []
  if (offline) parts.push('Offline')
  if (parked)
    parts.push(
      `${parked} blocked action${parked > 1 ? 's' : ''} need${parked > 1 ? '' : 's'} attention`,
    )
  if (waiting)
    parts.push(
      replaying && !offline
        ? `Syncing ${waiting} waiting action${waiting > 1 ? 's' : ''}…`
        : `${waiting} action${waiting > 1 ? 's' : ''} waiting to sync`,
    )
  if (!parts.length || (offline && !mine.length))
    parts.push('showing saved mail')
  const kids: (Node | string)[] = [h('span', {}, parts.join(' · '))]
  if (parked && email) {
    kids.push(
      h(
        'button',
        {
          type: 'button',
          className: 'offline-banner-btn',
          onclick: async () => {
            // The banner can outlive the session that rendered
            // it. Never unpark the old account's items from a
            // new session; render the current account's banner.
            if (!sameAccountEmail(account?.email, email)) {
              void updateOfflineBanner()
              return
            }
            try {
              await queueUnpark(email)
            } catch {
              if (sameAccountEmail(account?.email, email))
                toast(
                  'Blocked offline actions could not be updated in local storage. They are still blocked below.',
                )
            }
            void updateOfflineBanner()
            // During a replay this queues a follow-up run, so
            // items unparked now still sync in this session.
            void replayQueue()
          },
        },
        'Retry blocked',
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'offline-banner-btn',
          onclick: async () => {
            if (!sameAccountEmail(account?.email, email)) {
              void updateOfflineBanner()
              return
            }
            const ok = await confirmDialog(
              'Drop blocked actions?',
              `${parked} blocked offline action${parked > 1 ? 's' : ''} will be discarded and will not sync. This cannot be undone.`,
              'Drop blocked',
            )
            if (!ok) return
            // The account can change while the confirm is open.
            // Dropping now would discard the old account's items
            // from the new session, so recheck before executing.
            if (!sameAccountEmail(account?.email, email)) {
              void updateOfflineBanner()
              return
            }
            try {
              const dropped = await queueDropParked(email)
              if (dropped && sameAccountEmail(account?.email, email))
                toast(
                  `${dropped} blocked offline action${dropped > 1 ? 's' : ''} dropped.`,
                )
            } catch {
              if (sameAccountEmail(account?.email, email))
                toast(
                  'Blocked offline actions could not be dropped from local storage. They are still blocked below.',
                )
            }
            void updateOfflineBanner()
            // Dropping can unblock later actions held behind a
            // parked item with the same ordering key. During a
            // replay this queues a follow-up run.
            void replayQueue()
          },
        },
        'Drop blocked',
      ),
    )
  }
  offlineBanner.replaceChildren(...kids)
}

let replaying = false
// A replay asked for during a run (banner Retry or Drop, the
// online event) is queued here and runs right after, instead of
// being dropped: the current run works from a snapshot taken
// before those items were unparked or unblocked.
let replayRerun: { forceNetworkRetry: boolean } | null = null
let replayTimer: number | undefined
function scheduleReplayRetry(at: number | null) {
  window.clearTimeout(replayTimer)
  replayTimer = undefined
  if (at == null) return
  // Minimum delay: a past-due actionable item retries after the
  // base backoff, never in a 0ms timer loop.
  replayTimer = window.setTimeout(
    () => void replayQueue(),
    replayRetryDelayMs(at),
  )
}

async function replayQueue(opts: { forceNetworkRetry?: boolean } = {}) {
  if (replaying) {
    replayRerun = {
      forceNetworkRetry:
        (replayRerun?.forceNetworkRetry ?? false) || !!opts.forceNetworkRetry,
    }
    return
  }
  if (!navigator.onLine) return
  // Never replay before auth is known or on a public route: the
  // session cookie alone does not prove these items belong to the
  // account now signed in. ensureAccount() re-triggers replay once
  // the session email is known.
  const email = account?.email
  if (!email || isPublicRoute(location.hash)) {
    void updateOfflineBanner()
    return
  }
  replaying = true
  const notes: string[] = []
  try {
    const expired = await queuePruneExpired()
    if (expired)
      notes.push(
        `${expired} offline action${expired > 1 ? 's' : ''} expired and ${expired > 1 ? 'were' : 'was'} dropped`,
      )
    // Other accounts' items and untagged legacy items are held,
    // never executed here. They expire out via the queue TTL.
    const items = (await queueAll()).filter((i) =>
      canReplayItem(i, email, location.hash),
    )
    const summary = await runQueueReplay(
      items,
      async (item) => {
        // Fresh CSRF at replay: the token from queue time may be
        // stale. A csrf_failed answer refreshes once and retries
        // the same item; only a second failure stops the run.
        for (let attemptNo = 0; ; attemptNo++) {
          if (!csrfCookie() || attemptNo > 0)
            await fetch('/auth/csrf', { credentials: 'same-origin' }).catch(
              () => {},
            )
          const res = await fetch(item.path, {
            method: item.method,
            credentials: 'same-origin',
            headers: {
              'content-type': 'application/json',
              'x-csrf-token': csrfCookie() ?? '',
              ...(item.idempotencyKey
                ? { 'Idempotency-Key': item.idempotencyKey }
                : {}),
            },
            body: item.body ?? undefined,
          })
          if (res.ok)
            return {
              status: res.status,
              retryAfter: res.headers.get('retry-after'),
            }
          const body = (await res.clone().json().catch(() => ({}))) as {
            error?: string
          }
          if (
            res.status === 403 &&
            body.error === 'csrf_failed' &&
            attemptNo === 0
          )
            continue
          return {
            status: res.status,
            code: body.error,
            retryAfter: res.headers.get('retry-after'),
          }
        }
      },
      {
        remove: (id) => queueRemove(id),
        update: (item) => queueUpdate(item),
      },
      {
        forceNetworkRetry: opts.forceNetworkRetry,
        // Account changed mid-replay (logout/login): stop rather
        // than execute this account's items under the new session.
        shouldContinue: () =>
          account?.email === email && !isPublicRoute(location.hash),
      },
    )
    if (summary.dropped)
      notes.push(
        `${summary.dropped} offline action${summary.dropped > 1 ? 's' : ''} could not be applied and ${summary.dropped > 1 ? 'were' : 'was'} dropped`,
      )
    if (summary.parked)
      notes.push(
        `${summary.parked} offline action${summary.parked > 1 ? 's' : ''} ${summary.parked > 1 ? 'are' : 'is'} blocked and need${summary.parked > 1 ? '' : 's'} attention in the banner below`,
      )
    if (summary.stopped === 'auth') {
      const remaining = (await queueAll()).filter((i) =>
        canReplayItem(i, email, location.hash),
      ).length
      if (remaining)
        notes.push(
          `${remaining} offline action${remaining > 1 ? 's' : ''} still waiting to sync (sign in again to finish syncing)`,
        )
    }
    // Transient failures retry on a timer, not only on the next
    // online event or sign-in. Only an actionable item schedules
    // one: a past-due item held behind a parked item cannot run,
    // and timing it would spin. An auth stop or an account change
    // waits for sign-in to re-trigger replay instead of polling.
    if (
      summary.stopped !== 'auth' &&
      !summary.aborted &&
      sameAccountEmail(account?.email, email)
    ) {
      const remaining = (await queueAll()).filter((i) =>
        canReplayItem(i, email, location.hash),
      )
      scheduleReplayRetry(earliestActionableRetryAt(remaining))
    } else scheduleReplayRetry(null)
  } catch {
    // Persisting a replay outcome failed (queueUpdate or
    // queueRemove now propagate storage errors). Surface it and
    // retry at the maximum backoff: the item is still queued in
    // its old state, and a short timer would replay and fail to
    // persist in a loop, toasting every pass.
    notes.push(
      'offline actions could not be updated in local storage and will retry later',
    )
    scheduleReplayRetry(Date.now() + QUEUE_RETRY_MAX_MS)
  } finally {
    replaying = false
    void updateOfflineBanner()
    if (notes.length) toast(notes.join('. ') + '.')
  }
  if (replayRerun) {
    const rerun = replayRerun
    replayRerun = null
    void replayQueue(rerun)
  }
}

function initOffline() {
  if ('serviceWorker' in navigator)
    navigator.serviceWorker.register('/sw.js').catch(() => {})
  window.addEventListener('online', () => {
    void updateOfflineBanner()
    // Connectivity is back: network-blocked items retry now,
    // server backoff (5xx/429) is still honoured.
    void replayQueue({ forceNetworkRetry: true })
  })
  window.addEventListener('offline', () => void updateOfflineBanner())
  void updateOfflineBanner()
  // No replay at load: auth is not known yet and this may be a
  // public page. ensureAccount() triggers replay after sign-in is
  // confirmed; the online listener covers reconnects after that.
}

// ---------- DOM helpers ----------
type Props = Record<string, unknown>
function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...kids: (Node | string)[]
) {
  const el = document.createElement(tag)
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue
    if (k.includes('-')) el.setAttribute(k, String(v))
    else (el as unknown as Props)[k] = v
  }
  el.append(...kids)
  return el
}

function svgUse(id: string, viewBox: string, cls: string) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  s.setAttribute('viewBox', viewBox)
  s.setAttribute('class', cls)
  s.setAttribute('aria-hidden', 'true')
  s.setAttribute('focusable', 'false')
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use')
  u.setAttribute('href', `/mascot-sprite.svg#${id}`)
  s.append(u)
  return s
}
const icon = (id: string, cls = 'icon') => svgUse(`i-${id}`, '0 0 20 20', cls)
const eyeMark = (cls = 'eye-mark') => {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  s.setAttribute('viewBox', '0 0 48 28')
  s.setAttribute('class', cls)
  s.setAttribute('aria-hidden', 'true')
  s.setAttribute('focusable', 'false')
  s.innerHTML =
    '<path d="M2 14 C8 3 40 3 46 14 C40 25 8 25 2 14 Z" fill="var(--iris-vermilion)" stroke="var(--iris-cream)" stroke-width="1.5" stroke-linejoin="round" paint-order="stroke fill"/><path d="M24 8 C21 11 21 17 24 20 C27 17 27 11 24 8 Z" fill="var(--iris-ink)"/>'
  return s
}
const mascot = (id: 'cat-peek' | 'cat-sleep', cls = 'mascot') =>
  svgUse(id, id === 'cat-peek' ? '0 -4 160 82' : '0 0 260 150', cls)

/** Text button with optional icon. Icon-only variants keep the label for screen readers. */
const btn = (cls: string, label: string, ic?: string, props: Props = {}) => {
  const iconOnly = /\bbtn-icon(-sm)?\b/.test(cls)
  return h(
    'button',
    {
      type: 'button',
      className: cls,
      ...(iconOnly ? { ariaLabel: label, title: label } : {}),
      ...props,
    },
    ...(ic ? [icon(ic)] : []),
    ...(iconOnly ? [] : [h('span', { className: 'btn-label' }, label)]),
  )
}
/** Put a button into a busy state (spinner + label) and return a restore function. */
function busy(b: HTMLButtonElement, label: string) {
  const before = [...b.childNodes]
  b.disabled = true
  b.setAttribute('aria-busy', 'true')
  b.replaceChildren(
    h('span', { className: 'spinner', 'aria-hidden': 'true' }),
    h('span', { className: 'btn-label' }, label),
  )
  return () => {
    b.disabled = false
    b.removeAttribute('aria-busy')
    b.replaceChildren(...before)
  }
}

const fmtDate = (iso: string) =>
  new Date(iso).toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
const fmtTime = (d: Date) =>
  d.toLocaleTimeString(undefined, { timeStyle: 'short' })
const fmtShort = (iso: string) => {
  const d = new Date(iso)
  return d.toDateString() === new Date().toDateString()
    ? fmtTime(d)
    : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
const senderName = (from: string) =>
  from.replace(/\s*<[^>]*>$/, '').replace(/^"|"$/g, '') ||
  from ||
  '(unknown sender)'

const errorText: Record<string, string> = {
  invalid_credentials: 'Email or password is incorrect.',
  totp_required:
    'Enter the code from your authenticator app, or one recovery code.',
  totp_invalid:
    'That code is not correct. Check the time on your authenticator and try again.',
  too_many_attempts: 'Too many attempts. Try again in 15 minutes.',
  too_many_reads: 'Too many reads. Wait a moment and try again.',
  mail_server_unavailable: 'Mail server is unavailable. Try again shortly.',
  mail_server_error:
    'The mail server returned an unexpected response. Try again shortly.',
  database_unavailable: 'IRIS is temporarily unavailable. Try again shortly.',
  turnstile_failed: 'Verification failed. Please try again.',
  turnstile_unavailable:
    'Verification is temporarily unavailable. Please try again shortly.',
  network: 'Can’t reach IRIS. Check your connection and try again.',
}
const tempErrors: Record<string, string> = {
  rate_limited:
    'Too many addresses created from your network. Try again later.',
  quota_exceeded:
    'You already have 3 active temporary addresses. Wait for one to expire.',
  extension_limit_reached: 'This address cannot be extended any more.',
  network: errorText.network,
}

const brand = (sub: string) =>
  h(
    'a',
    { href: '#/', className: 'brand', ariaLabel: 'IRIS home' },
    h('span', { className: 'brand-mark' }, eyeMark(), 'IRIS'),
    h('span', { className: 'brand-sub' }, sub),
  )

// ---------- cat with trackable eyes ----------
const CAT_BODY = `
  <defs><filter id="ink" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency=".045" numOctaves="2" seed="7" result="n"/><feDisplacementMap in="SourceGraphic" in2="n" scale="3.2" xChannelSelector="R" yChannelSelector="G"/></filter></defs>
  <g filter="url(#ink)" fill="currentColor">
    <path d="M58 244C34 214 38 160 66 132C55 116 52 98 56 82L50 34L82 60C93 56 109 56 120 60L152 34L146 82C150 98 147 116 136 132C160 158 166 212 142 244Z"/>
    <path class="cat-tail" d="M140 238C178 240 196 214 186 184C180 166 162 168 166 184" fill="none" stroke="currentColor" stroke-width="13" stroke-linecap="round"/>
  </g>
  <path d="M96 112l4 3 4-3" style="stroke:var(--iris-bg)" stroke-width="1.6" fill="none" stroke-linecap="round" opacity=".7"/>`
const CAT_EYES_OPEN = `
  <path d="M84 216C86 228 84 238 80 244M116 216C114 228 116 238 120 244" style="stroke:var(--iris-bg)" stroke-width="2" fill="none" stroke-linecap="round" opacity=".55"/>
  <g class="cat-eyes">
  <path d="M70 92Q83 79 96 92Q83 103 70 92Z" fill="#B83232"/>
  <path class="pupil" d="M83 82.5C81 87 81 97 83 101C85 97 85 87 83 82.5Z" style="fill:var(--iris-bg)"/>
  <path d="M104 92Q117 79 130 92Q117 103 104 92Z" fill="#B83232"/>
  <path class="pupil" d="M117 82.5C115 87 115 97 117 101C119 97 119 87 117 82.5Z" style="fill:var(--iris-bg)"/>
  </g>`
const CAT_EYES_SHUT = `<path d="M71 92Q83 99 95 92M105 92Q117 99 129 92" stroke="#B83232" stroke-width="3" fill="none" stroke-linecap="round"/>`

function catSitSVG(shut = false): SVGSVGElement {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 200 250')
  svg.setAttribute('aria-hidden', 'true')
  svg.innerHTML = CAT_BODY + (shut ? CAT_EYES_SHUT : CAT_EYES_OPEN)
  return svg
}

function trackEyes(email: HTMLInputElement, wrap: HTMLElement) {
  const update = () => {
    const v = email.value
    const ratio = v.length ? (email.selectionStart ?? v.length) / v.length : 0.5
    const x = Math.max(-6, Math.min(6, ratio * 12 - 6))
    wrap.querySelectorAll<SVGPathElement>('.pupil').forEach((p) => {
      p.style.transform = `translateX(${x}px)`
    })
  }
  ;['input', 'keyup', 'click'].forEach((ev) =>
    email.addEventListener(ev, update),
  )
}

// ---------- Turnstile (login bot gate) ----------
// Explicit rendering (the app is an SPA, so the form does not exist at
// page load). Only used when a site key is baked into the build
// (SITE.turnstileSiteKey); without one the login form works as before.
declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        params: {
          sitekey: string
          // The action the token is minted for; the server requires
          // it to be "login" (see apps/api/src/turnstile.rs).
          action?: string
          theme?: 'light' | 'dark' | 'auto'
          callback?: (token: string) => void
          'expired-callback'?: () => void
          'error-callback'?: (code: string) => void
        },
      ) => string
      reset: (widgetId?: string) => void
    }
  }
}

const TURNSTILE_SCRIPT =
  'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
let turnstileScript: Promise<void> | null = null
function loadTurnstileScript(): Promise<void> {
  if (window.turnstile) return Promise.resolve()
  if (!turnstileScript) {
    turnstileScript = new Promise<void>((resolve, reject) => {
      const s = document.createElement('script')
      s.src = TURNSTILE_SCRIPT
      s.defer = true
      s.onload = () => resolve()
      // Clear the cache so a later visit to the login route retries
      // the load instead of reusing this rejected promise forever.
      s.onerror = () => {
        turnstileScript = null
        reject(new Error('turnstile script failed to load'))
      }
      document.head.append(s)
    })
  }
  return turnstileScript
}

/** Mount a Turnstile widget for one form. The token is single-use and
 * expires after 5 minutes: reset() clears it (and the widget) after
 * every completed request and on expiry, so the next attempt always
 * mints a fresh token. The server checks the action matches the form
 * ("login", "booking"). Without a site key this is inert and the form
 * works as before. */
function mountTurnstile(action: string, onError?: (message: string) => void) {
  let token: string | null = null
  let widgetId: string | null = null
  let failed = false
  const box = h('div', { className: 'turnstile-box' })
  const reset = () => {
    token = null
    if (widgetId && window.turnstile) window.turnstile.reset(widgetId)
  }
  if (SITE.turnstileSiteKey) {
    loadTurnstileScript()
      .then(() => {
        if (!window.turnstile) return
        widgetId = window.turnstile.render(box, {
          sitekey: SITE.turnstileSiteKey,
          action,
          theme: 'light',
          callback: (t) => {
            token = t
            failed = false
          },
          'expired-callback': reset,
          'error-callback': () => {
            token = null
            // Mark the failure so a submit shows the actionable
            // refresh message instead of "wait for verification".
            failed = true
            onError?.(
              'Verification failed to load. Refresh the page and try again.',
            )
          },
        })
      })
      .catch(() => {
        failed = true
        box.replaceChildren(
          h(
            'p',
            { className: 'field-error' },
            'Verification could not load. Check your connection and refresh.',
          ),
        )
      })
  }
  return {
    box,
    reset,
    get token() {
      return token
    },
    get failed() {
      return failed
    },
  }
}

// ---------- Login ----------
function field(
  id: string,
  label: string,
  ic: string,
  input: HTMLInputElement,
  extra?: HTMLElement,
  hint?: HTMLElement,
) {
  const err = h('p', {
    className: 'field-error',
    id: `${id}-error`,
    'aria-live': 'polite',
  })
  input.setAttribute('aria-describedby', hint ? `${hint.id} ${err.id}` : err.id)
  const wrap = h(
    'div',
    { className: 'field' },
    h('label', { htmlFor: id }, label),
    h(
      'div',
      { className: 'input-wrap' },
      icon(ic),
      input,
      ...(extra ? [extra] : []),
    ),
    ...(hint ? [hint] : []),
    err,
  )
  const set = (msg: string) => {
    err.replaceChildren(...(msg ? [icon('alert', 'icon icon-sm'), msg] : []))
    if (msg) input.setAttribute('aria-invalid', 'true')
    else input.removeAttribute('aria-invalid')
  }
  return { wrap, set }
}

function renderLogin() {
  setPage({
    title: 'Sign in',
    description:
      'Sign in to IRIS, the self-hosted mailbox from Meow Labs — or grab a 1-hour temporary inbox, no sign-up needed.',
    path: '/',
  })
  const status = h('div', { className: 'form-error', role: 'alert' })
  const email = h('input', {
    type: 'email',
    name: 'email',
    id: 'email',
    autocomplete: 'username',
    inputMode: 'email',
    placeholder: 'you@example.com',
    spellcheck: false,
  }) as HTMLInputElement
  const password = h('input', {
    type: 'password',
    name: 'password',
    id: 'password',
    className: 'has-pw-toggle',
    autocomplete: 'current-password',
    autocapitalize: 'off',
    spellcheck: false,
  }) as HTMLInputElement
  const submit = h(
    'button',
    { type: 'submit', className: 'btn btn-ink btn-block' },
    h('span', { className: 'btn-label' }, 'Sign in'),
  ) as HTMLButtonElement
  const showPw = createPasswordToggle(password)
  const emailF = field('email', 'Email', 'mail', email)
  const pwF = field('password', 'Password', 'lock', password, showPw)
  // Second factor: hidden until the server answers totp_required
  // after the password checks out. Accepts a 6-digit authenticator
  // code or one recovery code in the same field.
  const totpCode = h('input', {
    type: 'text',
    name: 'totp-code',
    id: 'totp-code',
    autocomplete: 'one-time-code',
    inputMode: 'numeric',
    spellcheck: false,
    placeholder: '123456',
  }) as HTMLInputElement
  const totpF = field('totp-code', 'Authentication code', 'shield', totpCode)
  totpF.wrap.hidden = true
  let totpRequired = false

  const catWrap = h('div', { className: 'mascot-wrap' }, catSitSVG(false))
  trackEyes(email, catWrap)

  // Turnstile widget, only when a site key is baked into the build.
  const turnstile = mountTurnstile('login', (message) =>
    status.replaceChildren(icon('alert'), h('span', {}, message)),
  )
  const turnstileBox = turnstile.box

  const left = h(
    'div',
    { className: 'login-left' },
    h(
      'div',
      { className: 'topline' },
      h(
        'span',
        { className: 'wordmark' },
        eyeMark('eye-mark wordmark-eye'),
        'IRIS',
      ),
      h('span', {}, 'Meow Labs'),
    ),
    h(
      'p',
      { className: 'login-tagline' },
      h('span', {}, 'Every'),
      h('span', {}, 'message'),
      h('span', {}, 'finds'),
      h('span', {}, 'its way.'),
    ),
    h(
      'div',
      { className: 'login-route', 'aria-hidden': 'true' },
      h('div', { className: 'route-line' }),
      h(
        'div',
        { className: 'route-nodes' },
        h('span', { className: 'route-node-sq' }),
        h('span', { className: 'route-node-sq' }),
        h('span', { className: 'route-node-rd' }),
      ),
      catWrap,
    ),
    h(
      'div',
      { className: 'login-footer' },
      h('span', {}, 'MX → Auth → Inbox'),
      h('span', {}, location.hostname),
    ),
  )
  const form = h(
    'form',
    { className: 'login-form', noValidate: true },
    emailF.wrap,
    pwF.wrap,
    totpF.wrap,
    ...(SITE.turnstileSiteKey ? [turnstileBox] : []),
    status,
    submit,
    h(
      'p',
      { className: 'login-foot' },
      'Need a throwaway? ',
      h('a', { href: '#/temp', className: 'link' }, 'Temporary inbox →'),
    ),
  )
  const right = h(
    'main',
    { className: 'login-right' },
    h('div', { className: 'login-panel' }, h('h1', {}, 'Sign in'), form),
    footerLinks(),
  )

  const clearStatus = () => status.replaceChildren()
  email.addEventListener('input', () => {
    emailF.set('')
    clearStatus()
  })
  password.addEventListener('input', () => {
    pwF.set('')
    clearStatus()
  })
  totpCode.addEventListener('input', () => {
    totpF.set('')
    clearStatus()
  })
  password.addEventListener('focus', () =>
    catWrap.replaceChildren(catSitSVG(true)),
  )
  password.addEventListener('blur', () =>
    catWrap.replaceChildren(catSitSVG(false)),
  )

  const validate = () => {
    const e = email.value.trim()
    const eMsg = !e
      ? 'Enter your email address.'
      : !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)
        ? 'That doesn’t look like an email address.'
        : ''
    const pMsg = password.value ? '' : 'Enter your password.'
    const cMsg =
      totpRequired && !totpCode.value.trim()
        ? 'Enter the code from your authenticator app, or one recovery code.'
        : ''
    emailF.set(eMsg)
    pwF.set(pMsg)
    totpF.set(cMsg)
    ;(eMsg ? email : pMsg ? password : cMsg ? totpCode : null)?.focus()
    return !eMsg && !pMsg && !cMsg
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault()
    clearStatus()
    if (!validate()) return
    // With the widget on, a submit without a token means the challenge
    // has not finished (or the script failed to load): say so instead
    // of spending a login attempt the server would reject.
    if (SITE.turnstileSiteKey && !turnstile.token) {
      status.replaceChildren(
        icon('alert'),
        h(
          'span',
          {},
          turnstile.failed
            ? 'Verification could not load. Check your connection and refresh.'
            : 'Please wait for the verification to finish.',
        ),
      )
      return
    }
    const restore = busy(submit, 'Signing in…')
    try {
      await api('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: email.value.trim(),
          password: password.value,
          turnstile_token: turnstile.token ?? undefined,
          totp_code: totpRequired ? totpCode.value.trim() : undefined,
        }),
      })
      // The token was spent by the request: reset so the widget mints
      // a fresh one (single-use tokens cannot be replayed).
      turnstile.reset()
      await renderMailbox()
    } catch (err) {
      const code = (err as HttpError).code
      // The token was already spent on the failed attempt (or never
      // minted one): reset so the next attempt gets a fresh token.
      // No-op when the widget is off.
      turnstile.reset()
      if (code === 'invalid_credentials') {
        ;[email, password].forEach((i) =>
          i.setAttribute('aria-invalid', 'true'),
        )
        password.select()
      }
      if (code === 'totp_required') {
        // Password was right. Reveal the code field and ask for it;
        // the password stays filled for the retry.
        totpRequired = true
        totpF.wrap.hidden = false
        totpCode.focus()
      }
      if (code === 'totp_invalid') {
        totpCode.setAttribute('aria-invalid', 'true')
        totpCode.select()
      }
      status.replaceChildren(
        icon('alert'),
        h('span', {}, errorText[code] ?? 'Sign-in failed. Please try again.'),
      )
      restore()
    }
  })
  app.className = 'login-shell'
  app.replaceChildren(left, right)
  email.focus({ preventScroll: true })
}

// ---------- Shared pieces ----------
function skeleton(rows = 6) {
  return h(
    'div',
    {
      className: 'skel-list',
      'aria-busy': 'true',
      ariaLabel: 'Loading messages',
      role: 'status',
    },
    ...Array.from({ length: rows }, () =>
      h(
        'div',
        { className: 'skel-row' },
        h('span', { className: 'skel skel-from' }),
        h('span', { className: 'skel skel-date' }),
        h('span', { className: 'skel skel-subject' }),
        h('span', { className: 'skel skel-preview' }),
      ),
    ),
  )
}
const readerSkeleton = () =>
  h(
    'div',
    {
      className: 'reader-skel',
      'aria-busy': 'true',
      role: 'status',
      ariaLabel: 'Loading message',
    },
    h('span', { className: 'skel skel-title' }),
    h('span', { className: 'skel skel-from' }),
    h('span', { className: 'skel skel-subject' }),
    h('span', { className: 'skel skel-preview' }),
    h('span', { className: 'skel skel-preview' }),
  )

const navItem = (
  href: string,
  ic: string,
  label: string,
  current = false,
  count?: HTMLElement,
) =>
  h(
    'a',
    {
      href,
      className: 'nav-item',
      ...(current ? { 'aria-current': 'page' } : {}),
    },
    icon(ic),
    h('span', { className: 'nav-label' }, label),
    ...(count ? [count] : []),
  )
const navSection = (label: string) =>
  h('div', { className: 'nav-section' }, label)

/** Account chip: opens the Mailboxes dialog. A button everywhere (not a
 *  plain label) so the multi-mailbox UI is reachable from every page,
 *  including on phones where the chip is icon-only (see styles.css). */
const accountChip = (email: string) =>
  h(
    'button',
    {
      type: 'button',
      className: 'account-chip',
      title: email,
      onclick: () => {
        manageMailboxes().catch(() =>
          toast('Could not load mailboxes. Try again.'),
        )
      },
    },
    icon('account'),
    h('span', { className: 'account-email' }, email),
  )

/** Bottom navigation for pages without the mail sidebar (Organize, DMARC,
 *  Admin). Same destinations as the mailbox bottom bar; only shown on
 *  phones (see styles.css), where those pages otherwise have no nav. */
const mobileNav = (current: string, isAdmin: boolean) =>
  h(
    'nav',
    { className: 'mobile-nav', ariaLabel: 'Sections' },
    navItem('#/', 'inbox', 'Mail', current === 'mail'),
    navItem('#/calendar', 'calendar', 'Calendar', current === 'calendar'),
    navItem('#/temp', 'timer', 'Temp', current === 'temp'),
    navItem('#/organize', 'filter', 'Organize', current === 'organize'),
    navItem('#/dmarc', 'shield', 'DMARC', current === 'dmarc'),
    ...(isAdmin
      ? [navItem('#/admin', 'account', 'Admin', current === 'admin')]
      : []),
  )

function emptyState(ic: string, title: string, text: string) {
  return h(
    'div',
    { className: 'empty' },
    h('span', { className: 'empty-art' }, icon(ic, 'icon icon-xl')),
    h('p', { className: 'empty-title' }, title),
    h('p', { className: 'empty-text' }, text),
  )
}
const errorState = (text: string, retry?: () => void) =>
  h(
    'div',
    { className: 'error-state', role: 'alert' },
    h('p', { className: 'form-error' }, icon('alert'), text),
    ...(retry
      ? [btn('btn btn-secondary', 'Try again', 'refresh', { onclick: retry })]
      : []),
  )

const REMOTE_IMG = /<img\b[^>]*\bsrc\s*=\s*["']?\s*(https?:)?\/\//i
const fmtBytes = (n: number) =>
  n < 1024
    ? `${n} B`
    : n < 1024 * 1024
      ? `${(n / 1024).toFixed(1)} KB`
      : `${(n / 1024 / 1024).toFixed(1)} MB`
const previewable = (a: Attachment) =>
  /\.gz$|\.zip$|\.xml$/i.test(a.name) || /gzip|zip|xml/i.test(a.content_type)
/** Mint a one-time render URL for `src` mode, or null when the separate
 *  content origin is off / minting failed. Supplied by the caller
 *  (permanent mailboxes only); temp inboxes pass nothing and stay on srcdoc. */
type HtmlBodyMinter = (
  allowRemote: boolean,
  dark: boolean,
) => Promise<string | null>

/** Build the minter for a permanent mailbox message, or `undefined` when
 *  the separate content origin is off — then messageBody stays on the
 *  srcdoc frame, exactly as today. A mint failure resolves to null and
 *  also falls back to srcdoc, so the user still sees the message. */
const htmlBodyMinter = (messageUrl: string): HtmlBodyMinter | undefined =>
  SITE.mailContentOrigin
    ? async (allowRemote, dark) => {
        try {
          const { url } = await api<{ url: string }>(
            `${messageUrl}/html-body-token`,
            {
              method: 'POST',
              body: JSON.stringify({ allow_remote: allowRemote, dark }),
            },
          )
          return url
        } catch {
          return null
        }
      }
    : undefined

// Inline cid: images point at MIME parts of the same message. Browsers
// cannot load the cid: scheme, so rewrite each reference to the
// attachment endpoint of that part. Only when a same-origin attachment
// base is known; temp inboxes need a bearer header an <img> cannot send.
function inlineCidImages(m: Detail, attachmentBase?: string): string {
  const html = m.html_body ?? ''
  if (!attachmentBase || !html.includes('cid:')) return html
  let out = html
  for (const a of m.attachments ?? []) {
    if (!a.cid) continue
    const cid = a.cid.replace(/^<|>$/g, '')
    const url = `${attachmentBase}/attachments/${encodeURIComponent(a.part_id)}`
    out = out.split(`cid:${cid}`).join(url)
    out = out.split(`cid:<${cid}>`).join(url)
  }
  return out
}

// Remote images load by default, like Gmail. The per-browser setting
// can block them; senders can then not see opens via tracking pixels.
const loadRemoteImages = () =>
  localStorage.getItem('iris.loadRemoteImages') !== '0'

// Theme: System/Light/Dark per browser. early.js applied the first
// paint; this keeps it live, including OS changes under System.
let themeSetting: ThemeSetting = loadThemeSetting(localStorage)
const systemDark = () =>
  window.matchMedia('(prefers-color-scheme: dark)').matches
const isDarkTheme = () => document.documentElement.dataset.theme === 'dark'
// The open mail frame bakes its dark style/flag in at render time;
// rebuild just that frame on an effective theme change. No route
// re-render, so composer state and reader scroll stay put.
const mailBodyTheme = new MailBodyThemeRefresh()
const themeListeners = new ThemeListeners()
// Single notify path: manual setting changes and OS changes under
// System both land here, so header icon and Organize control stay
// in sync either way. Listeners prune their own detached DOM.
const applyThemeLive = (setting: ThemeSetting) => {
  const resolved = applyTheme(document, setting, systemDark())
  mailBodyTheme.themeChanged(resolved === 'dark')
  themeListeners.notify()
}
const setThemeSetting = (setting: ThemeSetting) => {
  themeSetting = setting
  saveThemeSetting(localStorage, setting)
  applyThemeLive(setting)
}
/** Header theme button: cycles System, Light, Dark. The Organize
 * segmented control stays; both stay in sync via themeListeners.
 * Icon shows the resolved theme, label names the setting. */
const themeToggle = () => {
  const order: ThemeSetting[] = ['system', 'light', 'dark']
  const b = h('button', {
    type: 'button',
    className: 'btn btn-ghost btn-icon-sm theme-toggle',
  }) as HTMLButtonElement
  const draw = () => {
    const label = `Theme: ${themeSetting}. Tap to change.`
    b.setAttribute('aria-label', label)
    b.title = label
    b.replaceChildren(icon(isDarkTheme() ? 'moon' : 'sun'))
  }
  b.onclick = () =>
    setThemeSetting(order[(order.indexOf(themeSetting) + 1) % order.length])
  themeListeners.add(draw, () => b.isConnected)
  draw()
  return b
}
const initTheme = () => {
  applyTheme(document, themeSetting, systemDark())
  window
    .matchMedia('(prefers-color-scheme: dark)')
    .addEventListener('change', () => {
      if (themeSetting === 'system') applyThemeLive(themeSetting)
    })
}
const setLoadRemoteImages = (on: boolean) =>
  localStorage.setItem('iris.loadRemoteImages', on ? '1' : '0')

async function messageBody(
  m: Detail,
  mintUrl?: HtmlBodyMinter,
  attachmentBase?: string,
) {
  if (!m.html_body)
    return m.text_body
      ? [h('pre', { className: 'mail-text' }, m.text_body)]
      : []
  const frame = (allowRemote: boolean, dark: boolean) => {
    // The srcdoc frame is sandboxed with no scripts and no top
    // navigation; allow-same-origin below exists only so the parent
    // can measure height, and is safe only while allow-scripts stays
    // absent. Adding allow-scripts would make this same-origin XSS.
    // This meta CSP is its only policy (mailFrameCsp in
    // reader-helpers.ts): img-src carries no bare 'self' and no
    // https:, only this message's attachment prefix and, when remote
    // images are allowed, the same-origin image proxy path. The
    // srcdoc frame also inherits the app shell CSP (img-src 'self'
    // data:) and policies intersect, so direct https: could never
    // load; remote images are rewritten to the proxy instead.
    const csp = `<meta http-equiv="Content-Security-Policy" content="${mailFrameCsp(location.origin, attachmentBase, allowRemote)}">`
    // Email HTML is authored for a 600px desktop column. Without a
    // viewport it renders at that width inside a phone frame: huge
    // type, right edge cut off, sideways scroll. Inject a viewport
    // and a fit stylesheet ahead of the message markup. Links open
    // in a new tab; the frame itself never navigates.
    const fit =
      '<meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<base target="_blank">' +
      '<style>html,body{margin:0;padding:0}body{overflow-wrap:break-word}' +
      'img,table,div,p,td,th,span,a{max-width:100%!important}img{height:auto!important}' +
      'td,th{overflow-wrap:anywhere}' +
      'table{width:auto!important}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>'
    const f = h('iframe', {
      className: 'mail-frame',
      title: 'Message body',
      srcdoc:
        csp +
        fit +
        mailDarkStyle(dark) +
        (allowRemote
          ? rewriteRemoteImages(inlineCidImages(m, attachmentBase))
          : inlineCidImages(m, attachmentBase)),
      loading: 'lazy',
    })
    // allow-same-origin without allow-scripts lets the parent measure
    // content height, so the page scrolls once instead of a nested
    // frame scroll. Scripts stay off, so the frame cannot act.
    f.setAttribute(
      'sandbox',
      'allow-same-origin allow-popups allow-popups-to-escape-sandbox',
    )
    f.setAttribute('referrerpolicy', 'no-referrer')
    f.onload = () => {
      const doc = f.contentDocument
      if (!doc?.body) return
      // Cap growth: content sized in vh plus fixed blocks would
      // otherwise grow the frame on every observer callback.
      const cap = 20000
      const fitHeight = () => {
        const next = Math.min(doc.documentElement.scrollHeight, cap)
        if (f.style.height !== `${next}px`) f.style.height = `${next}px`
      }
      fitHeight()
      const observer = new ResizeObserver(() => {
        // Disconnect once the frame leaves the page, one observer
        // per opened message otherwise.
        if (!f.isConnected) {
          observer.disconnect()
          return
        }
        fitHeight()
      })
      observer.observe(doc.body)
    }
    return f
  }
  // Separate-origin mode: the HTML is served from MAIL_CONTENT_ORIGIN
  // under a one-time token URL, so it never executes in the app origin.
  // Any mint failure falls back to the srcdoc frame below.
  const srcFrame = async (
    allowRemote: boolean,
    dark: boolean,
  ): Promise<HTMLElement | null> => {
    if (!mintUrl) return null
    const src = await mintUrl(allowRemote, dark).catch(() => null)
    if (!src) return null
    // sandbox without allow-same-origin / allow-scripts: the frame stays
    // an opaque origin even if the content origin is ever misconfigured.
    const f = h('iframe', {
      className: 'mail-frame mail-frame-src',
      title: 'Message body',
      src,
      loading: 'lazy',
    })
    f.setAttribute('sandbox', 'allow-popups allow-popups-to-escape-sandbox')
    f.setAttribute('referrerpolicy', 'no-referrer')
    return f
  }
  let remoteAllowed = loadRemoteImages()
  // Rebuild if the theme flips during the mint: registering a
  // stale-theme frame under the new theme would stick, because
  // the registry would see no further change to refresh on.
  const built = await buildFrameForCurrentTheme(
    async (dark) =>
      (await srcFrame(remoteAllowed, dark)) ?? frame(remoteAllowed, dark),
    isDarkTheme,
  )
  let body: HTMLElement = built.frame
  // Theme refresh rebuilds only this frame, keeping the current
  // remote-image choice (a Load-images-once stays loaded) and the
  // reader scroll position. Generation guards a slow mint against a
  // newer refresh or a Load-images click landing first.
  let generation = 0
  const refreshForTheme = async () => {
    const gen = ++generation
    const scroller = body.closest('.reader')
    const scrollTop = scroller?.scrollTop
    const scrollY = window.scrollY
    const dark = isDarkTheme()
    const next =
      (await srcFrame(remoteAllowed, dark)) ?? frame(remoteAllowed, dark)
    if (isStaleFrameBuild(gen, generation, body.isConnected)) return
    if (body.style.height) next.style.height = body.style.height
    const restoreScroll = () => {
      if (scroller && scrollTop !== undefined)
        scroller.scrollTop = scrollTop
      if (window.scrollY !== scrollY) window.scrollTo(0, scrollY)
    }
    const prevOnload = next.onload
    next.onload = (event) => {
      prevOnload?.call(next, event)
      restoreScroll()
    }
    body.replaceWith(next)
    body = next
    restoreScroll()
  }
  mailBodyTheme.register(built.dark, refreshForTheme, () =>
    body.isConnected,
  )
  if (remoteAllowed || !REMOTE_IMG.test(m.html_body)) return [body]
  const load = btn('btn btn-secondary btn-sm', 'Load images once')
  const bar = h(
    'div',
    { className: 'remote-bar' },
    icon('eye'),
    h(
      'span',
      {},
      h('strong', {}, 'Remote images blocked'),
      ' to protect your privacy.',
    ),
    load,
  )
  load.onclick = async () => {
    remoteAllowed = true
    // Capture own generation: a theme refresh (or a second click)
    // starting during this mint bumps it and owns the frame. The
    // refresh already reads remoteAllowed, so dropping this stale
    // build loses neither the images nor the new theme.
    const gen = ++generation
    const dark = isDarkTheme()
    const next = (await srcFrame(true, dark)) ?? frame(true, dark)
    bar.remove()
    if (isStaleFrameBuild(gen, generation, body.isConnected)) return
    body.replaceWith(next)
    body = next
  }
  return [bar, body]
}

/** Attachments, the no-body fallback note, and View Original. Rendered
 *  after the body for both permanent mailboxes and temp inboxes, since
 *  both go through openMessageAt with their own detail URL + auth init.
 *  Attachment downloads are fetched (not plain links) so temp-inbox
 *  bearer auth travels with the request too. */
function messageExtras(url: string, init: RequestInit | undefined, m: Detail) {
  const nodes: HTMLElement[] = []
  const hasBody = !!(m.html_body || m.text_body)
  if (!hasBody) {
    const parts = [
      ...new Set((m.mime_parts ?? []).map((p) => p.content_type)),
    ].join(', ')
    nodes.push(
      h(
        'div',
        { className: 'mail-empty-note', role: 'note' },
        h('p', {}, 'This message has no readable text body.'),
        h(
          'p',
          {},
          m.attachments?.length
            ? `It carries ${m.attachments.length} attachment${m.attachments.length > 1 ? 's' : ''} instead — open one below, or check View original to see the raw message.`
            : 'It has no text part and no attachment, so there is nothing to render.',
        ),
        ...(parts
          ? [h('p', { className: 'mail-parts' }, `MIME parts: ${parts}`)]
          : []),
      ),
    )
  }
  if (m.attachments?.length) {
    const rows = m.attachments.map((a) => {
      const box = h('div', { className: 'attach-preview' })
      const dl = btn('btn btn-secondary btn-sm', 'Download')
      dl.onclick = async () => {
        const restore = busy(dl, 'Downloading…')
        try {
          const res = await fetch(
            `${url}/attachments/${encodeURIComponent(a.part_id)}`,
            { credentials: 'same-origin', ...init },
          )
          if (!res.ok) throw new Error(`download failed (${res.status})`)
          const blob = await res.blob()
          const href = URL.createObjectURL(blob)
          const link = h('a', { href, download: a.name })
          document.body.append(link)
          link.click()
          link.remove()
          setTimeout(() => URL.revokeObjectURL(href), 5000)
        } catch {
          box.replaceChildren(
            h(
              'p',
              { className: 'form-error' },
              'Could not download this attachment.',
            ),
          )
        }
        restore()
      }
      const actions = [dl]
      if (previewable(a)) {
        const pv = btn('btn btn-secondary btn-sm', 'Preview')
        pv.onclick = async () => {
          if (box.childNodes.length) {
            box.replaceChildren()
            return
          }
          const restore = busy(pv, 'Loading…')
          try {
            const p = await api<{
              inner_name: string
              text: string
              truncated: boolean
            }>(
              `${url}/attachments/${encodeURIComponent(a.part_id)}/preview`,
              init,
            )
            box.replaceChildren(
              h('p', { className: 'attach-inner' }, p.inner_name),
              h('pre', { className: 'attach-text' }, p.text),
              ...(p.truncated
                ? [
                    h(
                      'p',
                      { className: 'mail-parts' },
                      'Preview truncated — download the attachment for the full file.',
                    ),
                  ]
                : []),
            )
          } catch (err) {
            box.replaceChildren(
              h(
                'p',
                { className: 'form-error' },
                (err as HttpError).code === 'not_previewable'
                  ? 'Preview is not available for this file type — download it instead.'
                  : 'Could not preview this attachment. Try downloading it instead.',
              ),
            )
          }
          restore()
        }
        actions.push(pv)
      }
      return h(
        'div',
        { className: 'attach-row' },
        h(
          'div',
          { className: 'attach-meta' },
          h('strong', {}, a.name),
          h('span', {}, `${a.content_type} · ${fmtBytes(a.size)}`),
        ),
        h('div', { className: 'attach-actions' }, ...actions),
        box,
      )
    })
    nodes.push(
      h(
        'section',
        { className: 'attach-section' },
        h('h2', {}, 'Attachments'),
        ...rows,
      ),
    )
  }
  const rawBox = h('div', { className: 'raw-box' })
  const rawBtn = btn('btn btn-secondary btn-sm', 'View original')
  rawBtn.onclick = async () => {
    if (rawBox.childNodes.length) {
      rawBox.replaceChildren()
      rawBtn.replaceChildren(
        h('span', { className: 'btn-label' }, 'View original'),
      )
      return
    }
    const restore = busy(rawBtn, 'Loading…')
    try {
      const res = await fetch(`${url}/raw`, {
        credentials: 'same-origin',
        ...init,
      })
      if (!res.ok) throw new Error(`raw failed (${res.status})`)
      const text = await res.text()
      const copy = btn('btn btn-secondary btn-sm', 'Copy')
      copy.onclick = async () => {
        try {
          await navigator.clipboard.writeText(text)
        } catch {
          /* clipboard unavailable */
        }
        copy.replaceChildren(h('span', { className: 'btn-label' }, 'Copied'))
      }
      rawBox.replaceChildren(copy, h('pre', { className: 'mail-raw' }, text))
      restore()
      rawBtn.replaceChildren(
        h('span', { className: 'btn-label' }, 'Hide original'),
      )
    } catch {
      restore()
      rawBox.replaceChildren(
        h(
          'p',
          { className: 'form-error' },
          'Could not load the original message.',
        ),
      )
    }
  }
  nodes.push(h('div', { className: 'raw-section' }, rawBtn, rawBox))
  return nodes
}

// Message bodies don't change: keep them (as promises) for instant re-open and hover prefetch.
//
// Eviction rules: bodies are immutable, so an entry is never invalidated by
// content -- only by age, size, or a mutation that removes the message:
// - TTL: entries older than MESSAGE_CACHE_TTL_MS are refetched on next use.
//   Bodies never change server-side, so this is only a memory-hygiene bound
//   for entries that outlive their tab's activity (e.g. prefetched bodies
//   in a tab left idle).
// - Size: at most MESSAGE_CACHE_MAX entries, oldest (first inserted)
//   evicted first. The previous `size > 100` check ran before `set`, so the
//   map could grow to 101 entries.
// - Mutation: move()/deleteForever() drop the entry; logout -- and a 401
//   while reading -- drop the whole cache via clearMailCache().
// Folder switches deliberately do NOT clear this cache: keys are
// mailbox+message ids and bodies don't depend on the folder.
const MESSAGE_CACHE_MAX = 100
const MESSAGE_CACHE_TTL_MS = 30 * 60 * 1000
const messageCache = new Map<
  string,
  { at: number; p: Promise<{ message: Detail }> }
>()
/** Readers showing a cache-first message register here so a
 * revalidate that answers 404/403 can replace the painted copy
 * with a gone state instead of leaving a deleted message open.
 * The registry prunes readers that left the document and deletes
 * empty per-url sets, so a long session does not accumulate
 * listeners (or the detached reader DOM they close over). */
const messageGone = new MessageGoneRegistry()
const readerGoneCleanup = new WeakMap<HTMLElement, () => void>()
function cleanupReaderGone(reader: HTMLElement) {
  readerGoneCleanup.get(reader)?.()
  readerGoneCleanup.delete(reader)
}
function prefetchMessage(url: string, init?: RequestInit) {
  const hit = messageCache.get(url)
  if (hit) {
    if (Date.now() - hit.at < MESSAGE_CACHE_TTL_MS) return hit.p
    messageCache.delete(url) // expired: refetch below
  }
  // Persistent cache first: a previously opened message paints
  // instantly, online or off. Bodies are immutable, so the cached
  // copy is served and revalidated in the background only.
  const p = (async (): Promise<{ message: Detail }> => {
    const cached = (await cacheGet(url)) as { message: Detail } | null
    if (cached?.message) {
      if (navigator.onLine)
        api<{ message: Detail }>(url, init)
          .then(() => messageGone.clear(url))
          .catch((err) => {
            // Deleted/forbidden on revalidate: evict both caches
            // (api() already dropped the persistent entry) and tell
            // any reader painting the cached copy. Other failures
            // keep the cached copy: it is still the best available.
            if (shouldEvictCachedResponse((err as HttpError).status)) {
              if (messageCache.get(url)?.p === p) messageCache.delete(url)
              void cacheDelete(url)
              messageGone.fire(url)
            } else messageGone.clear(url)
          })
      return cached
    }
    return api<{ message: Detail }>(url, init)
  })()
  p.catch(() => {
    if (messageCache.get(url)?.p === p) messageCache.delete(url)
  })
  while (messageCache.size >= MESSAGE_CACHE_MAX)
    messageCache.delete(messageCache.keys().next().value!)
  messageCache.set(url, { at: Date.now(), p })
  return p
}

// Last message list per account, per tab (sessionStorage is cleared when the tab closes).
//
// Eviction rules: the stored list is only an initial paint -- load()
// refetches it on render, on a stream notice, and every 30 s while the
// live stream is down -- so the stored copy is bounded on both axes:
// - TTL: entries older than LIST_CACHE_TTL_MS are ignored, so a reloaded
//   tab shows a skeleton and fetches fresh instead of serving a stale list.
//   A live tab never hits this: every successful poll rewrites the entry.
// - Size: at most LIST_CACHE_MAX_MESSAGES summaries per folder are stored.
//   Load-more can grow the in-memory list beyond that, but only the first
//   pages are persisted, so the stored object stays far under the
//   sessionStorage quota instead of growing with every load-more click.
const LIST_KEY = 'iris_list_cache'
const LIST_CACHE_TTL_MS = 10 * 60 * 1000
const LIST_CACHE_MAX_MESSAGES = 200
type ListCache = {
  email: string
  mb: string
  savedAt: number
  folders: Record<string, Summary[]>
}
function readListCache(
  email: string,
  mb: string,
  folder: string,
): Summary[] | null {
  try {
    const c = JSON.parse(
      sessionStorage.getItem(LIST_KEY) ?? 'null',
    ) as ListCache | null
    if (!c || c.email !== email || c.mb !== mb) return null
    if (!c.savedAt || Date.now() - c.savedAt > LIST_CACHE_TTL_MS) return null
    return c.folders?.[folder] ?? null
  } catch {
    return null
  }
}
function writeListCache(
  email: string,
  mb: string,
  folder: string,
  messages: Summary[],
) {
  try {
    const c = JSON.parse(
      sessionStorage.getItem(LIST_KEY) ?? 'null',
    ) as ListCache | null
    const folders =
      c && c.email === email && c.mb === mb ? (c.folders ?? {}) : {}
    folders[folder] = messages.slice(0, LIST_CACHE_MAX_MESSAGES)
    sessionStorage.setItem(
      LIST_KEY,
      JSON.stringify({ email, mb, savedAt: Date.now(), folders }),
    )
  } catch {
    /* storage full or blocked */
  }
}
function clearMailCache(wipePersistent = false) {
  messageCache.clear()
  // No reader from before logout/session loss may paint (or be
  // retained) after it.
  messageGone.clearAll()
  if (wipePersistent) void wipeOfflineCache()
  try {
    sessionStorage.removeItem(LIST_KEY)
  } catch {
    /* ignore */
  }
}

async function openMessageAt(
  url: string,
  reader: HTMLElement,
  init: RequestInit | undefined,
  onAuthFail: () => void,
  position: string,
  toolbar?: (d: Detail) => HTMLElement,
  htmlBodyToken?: HtmlBodyMinter,
) {
  if (!messageCache.has(url)) reader.replaceChildren(readerSkeleton())
  const showGone = () =>
    reader.replaceChildren(
      errorState('This message is no longer available.', () =>
        openMessageAt(
          url,
          reader,
          init,
          onAuthFail,
          position,
          toolbar,
          htmlBodyToken,
        ),
      ),
    )
  // Only the latest open in this reader may paint the gone state:
  // replacing the message cleans up the previous registration.
  cleanupReaderGone(reader)
  const goneCleanup = messageGone.register(url, reader, showGone)
  readerGoneCleanup.set(reader, goneCleanup)
  try {
    const { message: m } = await prefetchMessage(url, init)
    const initial = (
      senderName(m.from).replace(/[^\p{L}\p{N}]/gu, '')[0] ?? '?'
    ).toUpperCase()
    reader.replaceChildren(
      ...(toolbar ? [toolbar(m)] : []),
      h('p', { className: 'reader-pos' }, position),
      h('h1', { className: 'reader-subject' }, m.subject || '(no subject)'),
      h(
        'div',
        { className: 'reader-head' },
        h('span', { className: 'avatar', 'aria-hidden': 'true' }, initial),
        h(
          'dl',
          { className: 'reader-meta' },
          h('dt', {}, 'From'),
          h('dd', { className: 'reader-from' }, m.from),
          h('dt', {}, 'To'),
          h('dd', {}, m.to.join(', ') || '—'),
          ...(m.cc?.length
            ? [h('dt', {}, 'Cc'), h('dd', {}, m.cc.join(', '))]
            : []),
          h('dt', {}, 'Date'),
          h(
            'dd',
            {},
            h('time', { dateTime: m.received_at }, fmtDate(m.received_at)),
          ),
        ),
      ),
      ...(await messageBody(m, htmlBodyToken, init ? undefined : url)),
      ...messageExtras(url, init, m),
    )
    reader.focus({ preventScroll: true })
  } catch (err) {
    // The open failed and an error/gone state paints instead: this
    // registration has nothing left to notify. Guard the WeakMap
    // slot so a newer open in this reader keeps its registration.
    goneCleanup()
    if (readerGoneCleanup.get(reader) === goneCleanup)
      readerGoneCleanup.delete(reader)
    if ([401, 410].includes((err as HttpError).status)) return onAuthFail()
    messageCache.delete(url)
    if (shouldEvictCachedResponse((err as HttpError).status)) {
      void cacheDelete(url)
      return showGone()
    }
    reader.replaceChildren(
      errorState('Could not open this message.', () =>
        openMessageAt(
          url,
          reader,
          init,
          onAuthFail,
          position,
          toolbar,
          htmlBodyToken,
        ),
      ),
    )
  }
}

/** Three-pane layout: sidebar · list · reader (+ optional right rail). Mobile shows one pane at a time. */
function mailShell(o: {
  topbar: HTMLElement
  nav: HTMLElement[]
  listTop: HTMLElement[]
  idle: HTMLElement
  rail?: HTMLElement
  listBottom?: HTMLElement
}) {
  const list = h('div', { className: 'list-body' }, skeleton())
  const readerBody = h(
    'div',
    { className: 'reader-body', tabIndex: -1, 'aria-live': 'polite' },
    o.idle,
  )
  const back = btn('btn btn-ghost reader-back', 'Back to list', 'back')
  const reader = h(
    'section',
    { className: 'reader', ariaLabel: 'Message' },
    back,
    readerBody,
  )
  const layout = h(
    'div',
    { className: `mail-layout${o.rail ? ' has-rail' : ''}` },
    h('nav', { className: 'sidebar', ariaLabel: 'Mail' }, ...o.nav),
    h(
      'section',
      { className: 'list-pane', ariaLabel: 'Message list' },
      ...o.listTop,
      list,
      ...(o.listBottom ? [o.listBottom] : []),
    ),
    reader,
    ...(o.rail ? [o.rail] : []),
  )
  layout.dataset.view = 'list'
  back.onclick = () => {
    layout.dataset.view = 'list'
    list.querySelector<HTMLElement>('[aria-current="true"]')?.focus()
  }
  app.className = 'app-shell'
  app.replaceChildren(o.topbar, h('main', { className: 'app-main' }, layout))
  return {
    list,
    readerBody,
    show: () => {
      layout.dataset.view = 'reader'
      reader.scrollTop = 0
    },
    hide: (idle: HTMLElement) => {
      layout.dataset.view = 'list'
      // Reader closed: its gone registration must not outlive it.
      cleanupReaderGone(readerBody)
      readerBody.replaceChildren(idle)
    },
  }
}

/** Render message rows. Rows are buttons; an optional OTP copy button sits beside each row (never nested). */
function fillList(
  list: HTMLElement,
  messages: Summary[],
  o: {
    current: string
    empty: HTMLElement
    compact?: boolean
    showTo?: boolean
    footer?: HTMLElement
    onOpen: (m: Summary, index: number, wasUnread: boolean) => void
    onIntent?: (m: Summary) => void
    onStar?: (m: Summary) => void
  },
) {
  if (!messages.length) return list.replaceChildren(o.empty)
  const prevList = list.querySelector('.message-list')
  const seen = new Set(
    [...list.querySelectorAll<HTMLElement>('.msg-item')].map(
      (li) => li.dataset.id,
    ),
  )
  list.replaceChildren(
    h(
      'ul',
      {
        className: `message-list${prevList ? '' : ' stagger'}`,
        ariaLabel: 'Messages',
      },
      ...messages.map((m, i) => {
        const mark = m.is_read
          ? []
          : [
              h(
                'span',
                { className: 'iris-mark', title: 'Unread' },
                h('span', { className: 'sr-only' }, 'Unread: '),
              ),
            ]
        const row = h(
          'button',
          {
            type: 'button',
            className: `msg${m.is_read ? '' : ' unread'}${o.compact ? ' compact' : ''}`,
          },
          h(
            'span',
            { className: 'msg-from' },
            ...mark,
            ...(m.is_draft
              ? [h('span', { className: 'draft-tag' }, 'Draft')]
              : []),
            h(
              'span',
              { className: 'msg-from-name' },
              o.showTo
                ? m.to.length
                  ? `To: ${m.to.map(senderName).join(', ')}`
                  : '(no recipients)'
                : senderName(m.from),
            ),
            ...(m.has_attachment
              ? [icon('clip', 'icon icon-sm msg-clip')]
              : []),
          ),
          h(
            'time',
            {
              className: 'msg-date',
              dateTime: m.received_at,
              title: fmtDate(m.received_at),
            },
            fmtShort(m.received_at),
          ),
          h('span', { className: 'msg-subject' }, m.subject || '(no subject)'),
          ...(m.preview
            ? [h('span', { className: 'msg-preview' }, m.preview)]
            : []),
          ...(m.labels?.length
            ? [
                h(
                  'span',
                  { className: 'msg-labels' },
                  ...m.labels.map((l) =>
                    h(
                      'span',
                      { className: 'label-chip' },
                      icon('tag', 'icon icon-xs'),
                      l,
                    ),
                  ),
                ),
              ]
            : []),
        )
        if (m.id === o.current) row.setAttribute('aria-current', 'true')
        if (o.onIntent) {
          const intent = () => o.onIntent!(m)
          row.addEventListener('pointerenter', intent, { once: true })
          row.addEventListener('focus', intent, { once: true })
          row.addEventListener('touchstart', intent, {
            once: true,
            passive: true,
          })
        }
        row.onclick = () => {
          list
            .querySelectorAll('.msg')
            .forEach((b) => b.removeAttribute('aria-current'))
          row.setAttribute('aria-current', 'true')
          row.classList.remove('unread')
          row.querySelector('.iris-mark')?.remove()
          const wasUnread = !m.is_read
          m.is_read = true
          o.onOpen(m, i, wasUnread)
        }
        const li = h(
          'li',
          {
            className: `msg-item${prevList && !seen.has(m.id) ? ' is-new' : ''}`,
          },
          row,
        )
        li.dataset.id = m.id
        li.style.setProperty('--i', String(Math.min(i, 12)))
        const code = o.compact
          ? `${m.subject} ${m.preview}`.match(/\b(\d{4,8})\b/)?.[1]
          : undefined
        if (code)
          li.append(copyButton(code, `Copy code ${code}`, 'otp-chip', code))
        if (o.onStar) {
          const label = m.is_starred ? 'Unstar' : 'Star'
          li.append(
            h(
              'button',
              {
                type: 'button',
                className: `star-btn${m.is_starred ? ' is-on' : ''}`,
                ariaLabel: `${label}: ${m.subject || '(no subject)'}`,
                title: label,
                'aria-pressed': String(!!m.is_starred),
                onclick: () => o.onStar!(m),
              },
              icon(m.is_starred ? 'star-fill' : 'star', 'icon icon-sm'),
            ),
          )
        }
        return li
      }),
    ),
    ...(o.footer ? [o.footer] : []),
  )
}

/** One conversation in the list: all loaded messages sharing a threadId. */
type ThreadGroup = {
  id: string
  subject: string
  participants: string[]
  count: number
  latest: Summary
  unread: boolean
  messages: Summary[]
}
type ThreadDetail = { thread_id: string; subject: string; messages: Detail[] }

/** Group loaded summaries into conversations, newest thread first.
 * Messages without a threadId are a thread of their own. Pure, so the
 * grouping rule is the same everywhere the list is drawn. With `showTo`
 * (Sent, Drafts) participants are the recipients, as in the flat list. */
function groupThreads(messages: Summary[], showTo = false): ThreadGroup[] {
  const byId = new Map<string, Summary[]>()
  for (const m of messages) {
    const key = m.thread_id ?? `msg:${m.id}`
    const g = byId.get(key)
    if (g) g.push(m)
    else byId.set(key, [m])
  }
  const groups: ThreadGroup[] = []
  for (const [id, ms] of byId) {
    const sorted = [...ms].sort((a, b) =>
      b.received_at.localeCompare(a.received_at),
    )
    const latest = sorted[0]
    groups.push({
      id,
      subject: sorted.find((m) => m.subject.trim())?.subject ?? '',
      participants: uniq(
        ms.flatMap((m) =>
          showTo ? m.to.map(senderName) : [senderName(m.from)],
        ),
      ),
      count: ms.length,
      latest,
      unread: ms.some((m) => !m.is_read),
      messages: ms,
    })
  }
  return groups.sort((a, b) =>
    b.latest.received_at.localeCompare(a.latest.received_at),
  )
}

/** Render one row per conversation. Expanding a row shows its messages
 * oldest first (the full thread when fetched, else the loaded page's
 * slice) using the same rows as the flat list. */
function fillThreadList(
  list: HTMLElement,
  groups: ThreadGroup[],
  o: {
    current: string
    empty: HTMLElement
    footer?: HTMLElement
    showTo?: boolean
    expanded: Set<string>
    threads: Map<string, ThreadDetail>
    onToggle: (g: ThreadGroup) => void
    onOpen: (
      m: Summary,
      index: number,
      wasUnread: boolean,
      total: number,
    ) => void
    onIntent?: (m: Summary) => void
    onStar?: (m: Summary) => void
  },
) {
  if (!groups.length) return list.replaceChildren(o.empty)
  list.replaceChildren(
    h(
      'ul',
      { className: 'message-list thread-list', ariaLabel: 'Conversations' },
      ...groups.map((g, index) => {
        const isOpen = o.expanded.has(g.id)
        const countLabel = g.count === 1 ? '1 message' : `${g.count} messages`
        const row = h(
          'button',
          {
            type: 'button',
            className: `thread-row${g.unread ? ' unread' : ''}`,
            title: countLabel,
          },
          h(
            'span',
            { className: 'msg-from' },
            ...(g.unread
              ? [
                  h(
                    'span',
                    { className: 'iris-mark', title: 'Unread' },
                    h('span', { className: 'sr-only' }, 'Unread: '),
                  ),
                ]
              : []),
            h(
              'span',
              { className: 'msg-from-name' },
              g.participants.join(', ') || '(unknown sender)',
            ),
            ...(g.count > 1
              ? [h('span', { className: 'thread-count' }, String(g.count))]
              : []),
          ),
          h(
            'time',
            {
              className: 'msg-date',
              dateTime: g.latest.received_at,
              title: fmtDate(g.latest.received_at),
            },
            fmtShort(g.latest.received_at),
          ),
          h('span', { className: 'msg-subject' }, g.subject || '(no subject)'),
          ...(g.latest.preview
            ? [h('span', { className: 'msg-preview' }, g.latest.preview)]
            : []),
        )
        // One tap opens the latest message, like Gmail. Expanding the
        // conversation is the chevron button below, not the row.
        row.onclick = () =>
          o.onOpen(g.latest, index, !g.latest.is_read, groups.length)
        if (o.onIntent) {
          const intent = () => o.onIntent!(g.latest)
          row.addEventListener('pointerenter', intent)
          row.addEventListener('focus', intent)
        }
        const head = h('div', { className: 'thread-head' }, row)
        if (g.count > 1) {
          head.append(
            h(
              'button',
              {
                type: 'button',
                className: `thread-expand${isOpen ? ' is-open' : ''}`,
                'aria-expanded': String(isOpen),
                ariaLabel: `${isOpen ? 'Hide' : 'Show'} ${countLabel} in this conversation`,
                title: countLabel,
                onclick: (e: Event) => {
                  e.stopPropagation()
                  o.onToggle(g)
                },
              },
              h('span', { className: 'thread-chevron', 'aria-hidden': 'true' }),
            ),
          )
        }
        if (o.onStar) {
          const latest = g.latest
          head.append(
            h(
              'button',
              {
                type: 'button',
                className: `star-btn${latest.is_starred ? ' is-on' : ''}`,
                ariaLabel: `${latest.is_starred ? 'Unstar' : 'Star'}: ${g.subject || '(no subject)'}`,
                title: latest.is_starred ? 'Unstar' : 'Star',
                'aria-pressed': String(!!latest.is_starred),
                onclick: () => o.onStar!(latest),
              },
              icon(latest.is_starred ? 'star-fill' : 'star', 'icon icon-sm'),
            ),
          )
        }
        const li = h('li', { className: 'thread-item' }, head)
        if (isOpen) {
          const cached = o.threads.get(g.id)
          const msgs = [...(cached?.messages ?? g.messages)].sort((a, b) =>
            a.received_at.localeCompare(b.received_at),
          )
          const box = h('div', { className: 'thread-messages' })
          fillList(box, msgs, {
            current: o.current,
            showTo: o.showTo,
            empty: h('div'),
            onOpen: (m, i, wasUnread) => o.onOpen(m, i, wasUnread, msgs.length),
            ...(o.onIntent ? { onIntent: o.onIntent } : {}),
            ...(o.onStar ? { onStar: o.onStar } : {}),
          })
          li.append(box)
        }
        return li
      }),
    ),
    ...(o.footer ? [o.footer] : []),
  )
}

function copyButton(
  text: string,
  label: string,
  cls: string,
  visible?: string,
) {
  const b = h(
    'button',
    { type: 'button', className: cls, ariaLabel: label, title: label },
    ...(visible ? [h('span', {}, visible)] : []),
    icon('copy', 'icon icon-sm'),
  ) as HTMLButtonElement
  b.onclick = async () => {
    const ok = await navigator.clipboard?.writeText(text).then(
      () => true,
      () => false,
    )
    b.classList.toggle('is-done', !!ok)
    b.lastElementChild!.replaceWith(
      icon(ok ? 'check' : 'alert', 'icon icon-sm'),
    )
    b.setAttribute('aria-label', ok ? 'Copied' : 'Copy failed')
    setTimeout(() => {
      b.classList.remove('is-done')
      b.lastElementChild!.replaceWith(icon('copy', 'icon icon-sm'))
      b.setAttribute('aria-label', label)
    }, 2000)
  }
  return b
}

function searchBox(onSearch: (q: string) => void) {
  const input = h('input', {
    type: 'search',
    placeholder: 'Search messages',
    ariaLabel: 'Search messages',
    autocomplete: 'off',
  }) as HTMLInputElement
  input.addEventListener('input', () =>
    onSearch(input.value.trim().toLowerCase()),
  )
  return h('label', { className: 'topbar-search' }, icon('search'), input)
}
const matches = (m: Summary, q: string) =>
  !q || `${m.from} ${m.subject} ${m.preview}`.toLowerCase().includes(q)

// ---------- Mailbox ----------
type FolderRole = 'inbox' | 'sent' | 'drafts' | 'archive' | 'trash'
type FolderInfo = {
  id: string
  role: FolderRole | 'custom'
  name: string
  total: number
  unread: number
}
/** What a mailbox page lists: a standard folder, a custom folder, Starred, or one label. */
type MailView =
  | { kind: 'role'; role: FolderRole }
  | { kind: 'folder'; id: string }
  | { kind: 'starred' }
  | { kind: 'label'; name: string }
type MoveTarget = { folder: FolderRole } | { folder_id: string }
type FilterRule = {
  id: string
  field: 'from' | 'to' | 'subject'
  value: string
  action: 'move' | 'label' | 'star' | 'read'
  target: string | null
}
const FOLDERS: {
  role: FolderRole
  label: string
  icon: string
  empty: [string, string]
}[] = [
  {
    role: 'inbox',
    label: 'Inbox',
    icon: 'inbox',
    empty: [
      'Your inbox is clear',
      'New mail for this address will appear here.',
    ],
  },
  {
    role: 'sent',
    label: 'Sent',
    icon: 'send',
    empty: ['Nothing sent yet', 'Messages you send appear here.'],
  },
  {
    role: 'drafts',
    label: 'Drafts',
    icon: 'draft',
    empty: ['No drafts', 'Messages you start but don’t send are saved here.'],
  },
  {
    role: 'archive',
    label: 'Archive',
    icon: 'archive',
    empty: [
      'Archive is empty',
      'Archive mail to clear your inbox without deleting it.',
    ],
  },
  {
    role: 'trash',
    label: 'Trash',
    icon: 'trash',
    empty: [
      'Trash is empty',
      'Deleted messages stay here until you delete them forever.',
    ],
  },
]
const folderHash = (r: FolderRole) => (r === 'inbox' ? '#/' : `#/${r}`)
const folderMeta = (r: FolderRole) => FOLDERS.find((f) => f.role === r)!

/** Custom folders and labels, kept across navigation so the sidebar draws at once. */
let org: { folders: FolderInfo[]; labels: string[] } = {
  folders: [],
  labels: [],
}
const customFolders = () => org.folders.filter((f) => f.role === 'custom')
const viewHash = (v: MailView) =>
  v.kind === 'role'
    ? folderHash(v.role)
    : v.kind === 'starred'
      ? '#/starred'
      : v.kind === 'folder'
        ? `#/folder/${encodeURIComponent(v.id)}`
        : `#/label/${encodeURIComponent(v.name)}`
/** Key for the list cache and for marking the current nav item. */
const viewKey = (v: MailView) =>
  v.kind === 'role'
    ? v.role
    : v.kind === 'starred'
      ? 'starred'
      : v.kind === 'folder'
        ? `folder:${v.id}`
        : `label:${v.name}`
const viewParams = (v: MailView): Record<string, string> =>
  v.kind === 'role'
    ? { folder: v.role }
    : v.kind === 'starred'
      ? { view: 'starred' }
      : v.kind === 'folder'
        ? { folder_id: v.id }
        : { label: v.name }
function viewMeta(v: MailView): {
  label: string
  icon: string
  empty: [string, string]
} {
  switch (v.kind) {
    case 'role':
      return folderMeta(v.role)
    case 'starred':
      return {
        label: 'Starred',
        icon: 'star',
        empty: ['No starred mail', 'Star a message to find it here quickly.'],
      }
    case 'folder':
      return {
        label: org.folders.find((f) => f.id === v.id)?.name ?? 'Folder',
        icon: 'folder',
        empty: [
          'This folder is empty',
          'Move messages here to keep them together.',
        ],
      }
    case 'label':
      return {
        label: v.name,
        icon: 'tag',
        empty: [
          'No messages with this label',
          'Open a message and choose Labels to add one.',
        ],
      }
  }
}

/** A mailbox linked to this login, as the list endpoint returns it. */
type LinkedMailbox = {
  id: string
  email_address: string
  is_primary: boolean
  unlocked: boolean
  kind?: string
  display_name?: string
  /** Caller's role on this mailbox: viewer, editor, or owner. */
  access_role?: string
}

/** Signed-in account, kept while switching folders so each switch skips two requests. `is_admin` only decides whether the Admin nav link shows; the server gates the admin endpoints. `boxes` is every mailbox linked to this login, primary first; `mb` is the active one. */
let account: {
  email: string
  lifetime: number
  mb: string
  role: string
  is_admin: boolean
  boxes: LinkedMailbox[]
} | null = null
/** One id per signed-in lifetime. A fresh sign-in, even of the same
 * account, gets a new id, so a session response captured before a
 * logout cannot land on the account that signed in after it. */
let nextAccountLifetime = 1

const sendErrors: Record<string, string> = {
  external_sending_disabled:
    'IRIS can only send to local addresses for now. Sending to other domains isn’t set up yet.',
  too_many_sends:
    'You’ve reached the sending limit (100 per hour). Try again later.',
  invalid_recipient: 'One of the addresses isn’t valid.',
  no_recipients: 'Add at least one recipient.',
  too_many_recipients: 'Too many recipients (50 max).',
  invalid_attachment:
    'One of the attachments isn’t valid — too large, too many, or a bad file name.',
  send_rejected: 'The mail server refused this message.',
  mail_server_error:
    'The mail server returned an unexpected response. Try again shortly.',
  database_unavailable: 'IRIS is temporarily unavailable. Try again shortly.',
  network: errorText.network,
}

// ----- toast + confirm -----
function toast(
  text: string,
  action?: { label: string; run: () => void },
  ms?: number,
) {
  document.querySelector('.toast')?.remove()
  const t = h(
    'div',
    { className: 'toast', role: 'status' },
    h('span', {}, text),
  )
  if (action)
    t.append(
      h(
        'button',
        {
          type: 'button',
          className: 'toast-action',
          onclick: () => {
            t.remove()
            action.run()
          },
        },
        action.label,
      ),
    )
  document.body.append(t)
  setTimeout(() => t.remove(), ms ?? (action ? 7000 : 4000))
}

function confirmDialog(
  title: string,
  text: string,
  confirmLabel: string,
): Promise<boolean> {
  return new Promise((resolve) => {
    const ok = h(
      'button',
      { type: 'button', className: 'btn btn-primary' },
      h('span', { className: 'btn-label' }, confirmLabel),
    )
    const cancel = h(
      'button',
      { type: 'button', className: 'btn btn-secondary' },
      h('span', { className: 'btn-label' }, 'Cancel'),
    )
    const d = h(
      'dialog',
      { className: 'confirm' },
      h('h2', {}, title),
      h('p', { className: 'muted' }, text),
      h('div', { className: 'confirm-actions' }, cancel, ok),
    ) as HTMLDialogElement
    const done = (v: boolean) => {
      d.close()
      d.remove()
      resolve(v)
    }
    ok.onclick = () => done(true)
    cancel.onclick = () => done(false)
    d.addEventListener('cancel', (e) => {
      e.preventDefault()
      done(false)
    })
    document.body.append(d)
    d.showModal()
    cancel.focus()
  })
}

/** Text-input dialog. `submit` returns an error to show, or null to close. Resolves true when submitted. */
function promptDialog(o: {
  title: string
  label: string
  value?: string
  confirm: string
  hint?: string
  type?: string
  submit: (v: string) => Promise<string | null>
}): Promise<boolean> {
  return new Promise((resolve) => {
    const input = h('input', {
      id: 'prompt-input',
      type: o.type ?? 'text',
      value: o.value ?? '',
      autocomplete: o.type === 'password' ? 'current-password' : 'off',
      spellcheck: false,
      'aria-describedby': 'prompt-error',
    }) as HTMLInputElement
    const err = h('p', {
      className: 'field-error',
      id: 'prompt-error',
      role: 'alert',
    })
    const ok = h(
      'button',
      { type: 'submit', className: 'btn btn-primary' },
      h('span', { className: 'btn-label' }, o.confirm),
    ) as HTMLButtonElement
    const cancel = h(
      'button',
      { type: 'button', className: 'btn btn-secondary' },
      h('span', { className: 'btn-label' }, 'Cancel'),
    )
    const form = h(
      'form',
      { className: 'prompt-form' },
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'prompt-input' }, o.label),
        input,
        ...(o.hint ? [h('p', { className: 'prompt-hint muted' }, o.hint)] : []),
        err,
      ),
      h('div', { className: 'confirm-actions' }, cancel, ok),
    )
    const d = h(
      'dialog',
      { className: 'confirm' },
      h('h2', {}, o.title),
      form,
    ) as HTMLDialogElement
    const done = (v: boolean) => {
      d.close()
      d.remove()
      resolve(v)
    }
    form.onsubmit = async (e) => {
      e.preventDefault()
      const restore = busy(ok, 'Saving…')
      const problem = await o.submit(input.value)
      if (!problem) return done(true)
      restore()
      err.textContent = problem
      input.setAttribute('aria-invalid', 'true')
      input.focus()
    }
    input.oninput = () => {
      err.textContent = ''
      input.removeAttribute('aria-invalid')
    }
    cancel.onclick = () => done(false)
    d.addEventListener('cancel', (e) => {
      e.preventDefault()
      done(false)
    })
    document.body.append(d)
    d.showModal()
    input.focus()
    input.select()
  })
}

/** List of one-click choices (e.g. Move to). */
function choiceDialog(
  title: string,
  items: { label: string; icon: string; run: () => void }[],
  extra?: { label: string; run: () => void },
) {
  const d = h('dialog', { className: 'confirm' }) as HTMLDialogElement
  const close = () => {
    if (d.open) d.close()
  }
  const cancel = btn('btn btn-secondary', 'Cancel', undefined, {
    onclick: close,
  })
  d.append(
    h('h2', {}, title),
    h(
      'div',
      { className: 'choice-list' },
      ...items.map((i) =>
        h(
          'button',
          {
            type: 'button',
            className: 'choice-item',
            onclick: () => {
              close()
              i.run()
            },
          },
          icon(i.icon, 'icon icon-sm'),
          h('span', {}, i.label),
        ),
      ),
    ),
    h(
      'div',
      { className: 'confirm-actions' },
      ...(extra
        ? [
            btn('btn btn-ghost', extra.label, 'plus', {
              onclick: () => {
                close()
                extra.run()
              },
            }),
          ]
        : []),
      cancel,
    ),
  )
  d.addEventListener('close', () => d.remove())
  document.body.append(d)
  d.showModal()
  ;((d.querySelector('.choice-item') as HTMLElement | null) ?? cancel).focus()
}

// ----- composer -----
type ComposeAttachmentIn = {
  name: string
  content_type: string
  data: string
  size: number
}
type ComposeDraft = {
  draftId?: string
  to?: string[]
  cc?: string[]
  bcc?: string[]
  subject?: string
  text?: string
  html?: string
  inReplyTo?: string | null
  references?: string[]
  title?: string
  attachments?: ComposeAttachmentIn[]
}
const MAX_COMPOSE_FILES = 5
const MAX_COMPOSE_FILE_BYTES = 5_000_000
const MAX_COMPOSE_TOTAL_BYTES = 10_000_000

/// ArrayBuffer to base64, chunked so a 5 MB file never blows the stack
/// (String.fromCharCode.apply on the whole buffer would).
function bufToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf)
  let s = ''
  const CHUNK = 0x8000
  for (let i = 0; i < bytes.length; i += CHUNK)
    s += String.fromCharCode(...bytes.subarray(i, i + CHUNK))
  return btoa(s)
}
const emailOf = (a: string) =>
  (a.match(/<([^>]+)>/)?.[1] ?? a).trim().toLowerCase()
const ADDRESS =
  /^[^\s@<>(),;:"[\]\\]+@[^\s@<>(),;:"[\]\\]+\.[^\s@<>(),;:"[\]\\]+$/
const splitAddrs = (v: string) =>
  v
    .split(/[,;\s]+/)
    .map((x) => x.trim())
    .filter(Boolean)
const uniq = (xs: string[]) => [...new Set(xs)]

function htmlToText(html: string) {
  // Parsing into an inert document never runs scripts; only text is read back.
  const doc = new DOMParser().parseFromString(html, 'text/html')
  doc.querySelectorAll('br').forEach((b) => b.replaceWith('\n'))
  doc
    .querySelectorAll('p, div, li, tr, h1, h2, h3')
    .forEach((b) => b.append('\n'))
  return (doc.body.textContent ?? '').replace(/\n{3,}/g, '\n\n').trim()
}
const plainBody = (d: Detail) =>
  (d.text_body ?? htmlToText(d.html_body ?? '')).trim()

/** Plain text as simple HTML: escaped, one `<br>` per line break. */
function textToHtml(text: string) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\n/g, '<br>')
}

type Signature = { text: string; html: string }
const signatureCache = new Map<string, Signature>()
async function loadSignature(base: string): Promise<Signature> {
  const hit = signatureCache.get(base)
  if (hit) return hit
  try {
    const sig = await api<Signature>(`${base}/signature`)
    signatureCache.set(base, sig)
    return sig
  } catch {
    return { text: '', html: '' }
  }
}

const normWs = (s: string) => s.replace(/\s+/g, ' ').trim()
/** Insert a signature into a fresh body, once: after the leading blank
 * lines (the typing area) when there are any, else at the end behind a
 * standard `-- ` divider. A body that already contains the signature
 * (typed by hand, or reopened from a draft) is left alone. */
function withSignature(text: string, sig: string): string {
  const s = sig.trim()
  if (!s || normWs(text).includes(normWs(s))) return text
  const block = `-- \n${s}`
  if (!text.trim()) return `\n\n${block}`
  const lines = text.split('\n')
  let lead = 0
  while (lead < lines.length && lines[lead].trim() === '') lead++
  if (lead === 0) return `${text}\n\n${block}`
  return `${lines.slice(0, lead).join('\n')}\n${block}\n\n${lines.slice(lead).join('\n')}`
}

/** A small dependency-free rich-text editor: a contenteditable area with
 * a formatting toolbar (bold, italic, underline, link, lists).
 * Formatting runs through document.execCommand, which every browser
 * still supports for these commands; the server sanitizes the HTML
 * before it is stored or sent. Pastes land as plain text, so formatted
 * content from elsewhere cannot smuggle in styles or tracking pixels. */
function makeRichEditor(initialHtml: string, onInput: () => void) {
  const ed = h('div', {
    className: 'compose-rich',
    contentEditable: 'true',
    ariaLabel: 'Message',
    spellcheck: true,
  }) as HTMLDivElement
  ed.innerHTML = initialHtml
  ed.addEventListener('input', onInput)
  ed.addEventListener('paste', (e) => {
    e.preventDefault()
    document.execCommand(
      'insertText',
      false,
      e.clipboardData?.getData('text/plain') ?? '',
    )
  })
  const tool = (label: string, cmd: string, arg?: string) => {
    const b = h(
      'button',
      { type: 'button', className: 'btn btn-ghost btn-sm rich-tool' },
      label,
    ) as HTMLButtonElement
    b.onclick = (e) => {
      e.preventDefault()
      ed.focus()
      document.execCommand(cmd, false, arg)
      onInput()
    }
    return b
  }
  const link = h(
    'button',
    { type: 'button', className: 'btn btn-ghost btn-sm rich-tool' },
    'Link',
  ) as HTMLButtonElement
  link.onclick = async () => {
    ed.focus()
    await promptDialog({
      title: 'Add link',
      label: 'Link address',
      confirm: 'Add link',
      hint: 'A web address or email address.',
      submit: async (v) => {
        const url = v.trim()
        if (!/^(https?:\/\/|mailto:)/i.test(url))
          return 'Use a web address starting with http:// or https://, or a mailto: address.'
        document.execCommand('createLink', false, url)
        onInput()
        return null
      },
    })
  }
  const toolbar = h(
    'div',
    { className: 'rich-toolbar', role: 'toolbar', ariaLabel: 'Formatting' },
    tool('Bold', 'bold'),
    tool('Italic', 'italic'),
    tool('Underline', 'underline'),
    link,
    tool('Bullets', 'insertUnorderedList'),
    tool('Numbered', 'insertOrderedList'),
  )
  const wrap = h('div', { className: 'rich-wrap' }, toolbar, ed)
  return {
    wrap,
    el: ed,
    getHtml: () => ed.innerHTML,
    setHtml: (html: string) => {
      ed.innerHTML = html
    },
  }
}

function replyDraft(
  d: Detail,
  kind: 'reply' | 'all' | 'forward',
  me: string,
): ComposeDraft {
  const subject = d.subject || ''
  if (kind === 'forward') {
    return {
      title: 'Forward',
      subject: /^fwd?:/i.test(subject) ? subject : `Fwd: ${subject}`,
      text: `\n\n---------- Forwarded message ----------\nFrom: ${d.from}\nDate: ${fmtDate(d.received_at)}\nSubject: ${subject}\nTo: ${d.to.join(', ')}\n\n${plainBody(d)}`,
    }
  }
  const fromMe = emailOf(d.from) === me
  let to = fromMe ? d.to.map(emailOf) : [emailOf(d.from)]
  let cc: string[] = []
  if (kind === 'all') {
    to = uniq([...to, ...d.to.map(emailOf)]).filter((a) => a !== me)
    cc = uniq((d.cc ?? []).map(emailOf)).filter(
      (a) => a !== me && !to.includes(a),
    )
  }
  const quoted = plainBody(d)
    .split('\n')
    .map((l) => `> ${l}`)
    .join('\n')
  return {
    title: kind === 'all' ? 'Reply all' : 'Reply',
    to,
    cc,
    subject: /^re:/i.test(subject) ? subject : `Re: ${subject}`,
    text: `\n\nOn ${fmtDate(d.received_at)}, ${d.from} wrote:\n${quoted}`,
    inReplyTo: d.message_id,
    references: [
      ...(d.references ?? []),
      ...(d.message_id ? [d.message_id] : []),
    ],
  }
}

let closeComposer: (() => Promise<void>) | null = null

/** Contact autocomplete for one recipient field. Typing suggests matching
 * contacts below the field; Arrow keys move, Enter picks the
 * highlighted one, tap picks directly, Escape closes. Tab moves fields.
 * Picking replaces the address being typed, never the whole field. */
function attachContactSuggest(
  f: { el: HTMLInputElement; row: HTMLDivElement },
  onPick: () => void,
) {
  // The browser's own email completion would fight this dropdown.
  f.el.setAttribute('autocomplete', 'off')
  const box = h('div', {
    className: 'compose-suggest',
    role: 'listbox',
    hidden: true,
  })
  f.row.append(box)
  let items: Contact[] = []
  let active = -1
  let seq = 0
  let timer = 0
  const close = () => {
    seq++
    clearTimeout(timer)
    box.hidden = true
    items = []
    active = -1
  }
  // The address being typed: the comma/semicolon-separated token around the caret.
  const token = () => {
    const v = f.el.value
    const pos = f.el.selectionStart ?? v.length
    const before = v.slice(0, pos)
    const raw = Math.max(before.lastIndexOf(','), before.lastIndexOf(';')) + 1
    const leading = v.slice(raw, pos).match(/^\s*/)?.[0].length ?? 0
    const start = raw + leading
    const after = v.slice(pos)
    const next = after.search(/[,;]/)
    const end = next === -1 ? v.length : pos + next
    return { text: v.slice(start, end).trim(), start, end }
  }
  const render = () => {
    box.replaceChildren(
      ...items.map((c, i) => {
        const b = h(
          'button',
          {
            type: 'button',
            className: 'suggest-item',
            role: 'option',
            'aria-selected': String(i === active),
          },
          h('span', { className: 'suggest-name' }, c.name),
          h('span', { className: 'suggest-email' }, c.email),
        )
        // mousedown (not click) so the input never blurs before the pick lands.
        b.addEventListener('mousedown', (e) => {
          e.preventDefault()
          pick(i)
        })
        return b
      }),
    )
    box.hidden = !items.length
  }
  const pick = (i: number) => {
    const c = items[i]
    if (!c) return
    const { start, end } = token()
    const v = f.el.value
    const rest = v.slice(end).replace(/^[,;\s]*/, '')
    f.el.value = v.slice(0, start) + c.email + ', ' + rest
    const caret = start + c.email.length + 2
    f.el.setSelectionRange(caret, caret)
    close()
    f.el.focus()
    onPick()
  }
  f.el.addEventListener('input', () => {
    clearTimeout(timer)
    if (token().text.length < 1) {
      close()
      return
    }
    const my = ++seq
    timer = window.setTimeout(async () => {
      try {
        const q = encodeURIComponent(token().text)
        const [mine, company] = await Promise.all([
          api<{ contacts: Contact[] }>(`/api/v1/contacts?q=${q}&limit=8`).catch(
            () => ({ contacts: [] as Contact[] }),
          ),
          api<{ people: { name: string; email: string }[] }>(
            `/api/v1/directory?q=${q}&limit=8`,
          ).catch(() => ({ people: [] as { name: string; email: string }[] })),
        ])
        if (my !== seq) return
        const seen = new Set<string>()
        items = [
          ...mine.contacts,
          ...company.people.map((person) => ({ id: person.email, ...person })),
        ]
          .filter(
            (c) =>
              !seen.has(c.email.toLowerCase()) &&
              seen.add(c.email.toLowerCase()),
          )
          .slice(0, 8)
        // A complete typed address is detected at once, no Enter needed:
        // it becomes the first suggestion when nothing matches it exactly.
        const typed = token().text.toLowerCase()
        if (
          ADDRESS.test(typed) &&
          !items.some((c) => c.email.toLowerCase() === typed)
        ) {
          items = [
            { id: typed, name: 'Use this address', email: typed },
            ...items,
          ].slice(0, 8)
        }
        // Nothing is preselected: Tab must move fields, never pick a
        // recipient the user only half-typed. Tap or arrow keys choose.
        active = -1
        render()
      } catch {
        if (my === seq) close()
      }
    }, 120)
  })
  f.el.addEventListener('keydown', (e) => {
    if (e.key === ' ' && ADDRESS.test(token().text)) {
      // Space after a complete address commits it, Gmail style.
      e.preventDefault()
      const { end } = token()
      f.el.value =
        f.el.value.slice(0, end) +
        ', ' +
        f.el.value.slice(end).replace(/^[,;\s]*/, '')
      const caret = end + 2
      f.el.setSelectionRange(caret, caret)
      close()
      onPick()
      return
    }
    if (box.hidden) return
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      active =
        e.key === 'ArrowDown'
          ? (active + 1) % items.length
          : (active - 1 + items.length) % items.length
      render()
    } else if (e.key === 'Enter' || e.key === 'Tab') {
      if (active >= 0) {
        e.preventDefault()
        pick(active)
      }
    } else if (e.key === 'Escape') {
      // Stop here so the composer's own Escape handler does not close the panel.
      e.preventDefault()
      e.stopPropagation()
      close()
    }
  })
  f.el.addEventListener('blur', () => {
    close()
    const { text, end } = token()
    if (ADDRESS.test(text) && end === f.el.value.length) f.el.value += ', '
  })
}

async function openComposer(
  base: string,
  d: ComposeDraft,
  onChange: () => void,
  onDiscard?: (id: string) => void,
) {
  if (closeComposer) await closeComposer()
  let draftId = d.draftId
  let dirty = false
  let saving: Promise<void> | null = null
  let timer = 0
  let closed = false

  // The mailbox signature is appended once, at open, behind the typing
  // area. The fetch races a short timeout so a slow server never blocks
  // opening the composer; the cache makes later opens instant.
  const sig = await Promise.race([
    loadSignature(base),
    new Promise<Signature>((r) =>
      setTimeout(() => r({ text: '', html: '' }), 1500),
    ),
  ])
  // Plain text stays the default: HTML mode opens only for a draft that
  // already holds HTML. Switching modes converts the body in place.
  let htmlMode = !!d.html
  const rawText = d.text ?? ''
  const initialText = withSignature(rawText, sig.text)
  const sigInserted = initialText !== rawText
  let initialHtml = d.html ?? textToHtml(initialText)
  if (sigInserted) initialHtml = initialHtml.replace('-- <br>', '<hr>')

  const input = (id: string, label: string, value: string, type = 'text') => {
    const el = h('input', {
      id,
      type,
      value,
      autocomplete: type === 'email' ? 'email' : 'off',
      spellcheck: type !== 'email',
    }) as HTMLInputElement
    if (type === 'email') {
      el.type = 'text'
      el.inputMode = 'email'
      el.setAttribute('autocapitalize', 'off')
    }
    const err = h('p', { className: 'field-error', id: `${id}-error` })
    el.setAttribute('aria-describedby', err.id)
    const row = h(
      'div',
      { className: 'compose-row' },
      h('label', { htmlFor: id }, label),
      el,
    )
    return {
      el,
      row,
      err,
      set: (m: string) => {
        err.textContent = m
        if (m) el.setAttribute('aria-invalid', 'true')
        else el.removeAttribute('aria-invalid')
      },
    }
  }
  const to = input('c-to', 'To', (d.to ?? []).join(', '), 'email')
  const cc = input('c-cc', 'Cc', (d.cc ?? []).join(', '), 'email')
  const bcc = input('c-bcc', 'Bcc', (d.bcc ?? []).join(', '), 'email')
  const subject = input('c-subject', 'Subject', d.subject ?? '')
  const body = h('textarea', {
    className: 'compose-body',
    ariaLabel: 'Message',
    value: initialText,
    placeholder: 'Write your message…',
  }) as HTMLTextAreaElement
  const rich = makeRichEditor(initialHtml, () => changed())
  const plainBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-ghost btn-sm',
      'aria-pressed': String(!htmlMode),
    },
    'Plain',
  ) as HTMLButtonElement
  const richBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-ghost btn-sm',
      'aria-pressed': String(htmlMode),
    },
    'Rich',
  ) as HTMLButtonElement
  const setMode = (richMode: boolean) => {
    if (richMode === htmlMode) return
    htmlMode = richMode
    if (richMode) {
      let html = textToHtml(body.value)
      if (sig.text.trim() && normWs(body.value).includes(normWs(sig.text)))
        html = html.replace('-- <br>', '<hr>')
      rich.setHtml(html)
    } else {
      body.value = htmlToText(rich.getHtml())
    }
    body.hidden = richMode
    rich.wrap.hidden = !richMode
    plainBtn.setAttribute('aria-pressed', String(!richMode))
    richBtn.setAttribute('aria-pressed', String(richMode))
    changed()
  }
  plainBtn.onclick = () => setMode(false)
  richBtn.onclick = () => setMode(true)
  const modeRow = h(
    'div',
    { className: 'compose-mode', role: 'group', ariaLabel: 'Message format' },
    plainBtn,
    richBtn,
  )
  body.hidden = htmlMode
  rich.wrap.hidden = !htmlMode
  const showCc = !!(d.cc?.length || d.bcc?.length)
  cc.row.hidden = bcc.row.hidden = !showCc
  const ccToggle = h(
    'button',
    { type: 'button', className: 'linklike cc-toggle', hidden: showCc },
    'Cc / Bcc',
  )
  ccToggle.onclick = () => {
    cc.row.hidden = bcc.row.hidden = false
    ccToggle.hidden = true
    cc.el.focus()
  }
  to.row.append(ccToggle)

  // Attachments: kept in memory as base64 (same shape the API validates),
  // listed with name + size and a remove button. The file input is hidden
  // inside its label so the whole button opens the picker.
  const atts: ComposeAttachmentIn[] = [...(d.attachments ?? [])]
  const attachList = h('div', { className: 'compose-attach-list' })
  const fileInput = h('input', {
    type: 'file',
    multiple: true,
    ariaLabel: 'Choose files to attach',
  }) as HTMLInputElement
  const attachBtn = h(
    'label',
    { className: 'btn btn-secondary btn-sm' },
    'Attach files',
    fileInput,
  )
  const attachBox = h(
    'div',
    { className: 'compose-attach' },
    attachBtn,
    attachList,
  )
  const renderAtts = () => {
    attachList.replaceChildren(
      ...atts.map((a, i) =>
        h(
          'div',
          { className: 'attach-row' },
          h(
            'div',
            { className: 'attach-meta' },
            h('strong', {}, a.name),
            h('span', {}, `${a.content_type} · ${fmtBytes(a.size)}`),
          ),
          h(
            'div',
            { className: 'attach-actions' },
            btn('btn btn-ghost btn-sm', 'Remove', undefined, {
              onclick: () => {
                atts.splice(i, 1)
                renderAtts()
                changed()
              },
            }),
          ),
        ),
      ),
    )
  }
  renderAtts()
  fileInput.onchange = async () => {
    const files = [...(fileInput.files ?? [])]
    fileInput.value = ''
    if (!files.length) return
    error.replaceChildren()
    let used = atts.reduce((n, a) => n + a.size, 0)
    for (const f of files) {
      if (atts.length >= MAX_COMPOSE_FILES) {
        error.replaceChildren(
          icon('alert'),
          h('span', {}, `At most ${MAX_COMPOSE_FILES} attachments.`),
        )
        break
      }
      if (f.size > MAX_COMPOSE_FILE_BYTES) {
        error.replaceChildren(
          icon('alert'),
          h('span', {}, `“${f.name}” is over the 5 MB limit.`),
        )
        continue
      }
      if (used + f.size > MAX_COMPOSE_TOTAL_BYTES) {
        error.replaceChildren(
          icon('alert'),
          h('span', {}, 'Attachments total over the 10 MB limit.'),
        )
        continue
      }
      const data = await new Promise<string>((resolve) => {
        const r = new FileReader()
        r.onload = () => resolve(String(r.result).split(',')[1] ?? '')
        r.onerror = () => resolve('')
        r.readAsDataURL(f)
      })
      if (!data) {
        error.replaceChildren(
          icon('alert'),
          h('span', {}, `Could not read “${f.name}”.`),
        )
        continue
      }
      atts.push({
        name: f.name,
        content_type: f.type || 'application/octet-stream',
        data,
        size: f.size,
      })
      used += f.size
    }
    renderAtts()
    changed()
  }

  const status = h('span', {
    className: 'compose-status',
    'aria-live': 'polite',
  })
  const error = h('div', { className: 'form-error', role: 'alert' })
  // With several mailboxes linked, say which one this sends from. With
  // one mailbox the composer reads exactly as before.
  const fromLine =
    (account?.boxes.length ?? 0) > 1
      ? h(
          'p',
          { className: 'compose-from' },
          `From: ${activeBox()?.email_address ?? account?.email ?? ''}`,
        )
      : null
  const send = h(
    'button',
    { type: 'button', className: 'btn btn-primary' },
    icon('send'),
    h('span', { className: 'btn-label' }, 'Send'),
  ) as HTMLButtonElement
  const discard = btn('btn btn-ghost btn-icon-sm', 'Discard draft', 'trash')
  const closeBtn = btn(
    'btn btn-ghost btn-icon-sm',
    'Close (saves draft)',
    'close',
  )
  const panel = h(
    'section',
    {
      className: 'composer',
      role: 'dialog',
      ariaLabel: d.title ?? 'New message',
    },
    h(
      'header',
      { className: 'composer-head' },
      h('h2', {}, d.title ?? 'New message'),
      status,
      closeBtn,
    ),
    h(
      'div',
      { className: 'composer-fields' },
      ...(fromLine ? [fromLine] : []),
      to.row,
      to.err,
      cc.row,
      cc.err,
      bcc.row,
      bcc.err,
      subject.row,
    ),
    attachBox,
    modeRow,
    rich.wrap,
    body,
    error,
    h(
      'footer',
      { className: 'composer-foot' },
      send,
      h('span', { className: 'compose-hint' }, 'Ctrl + Enter to send'),
      discard,
    ),
  )

  /** The body text in the current mode: the editor HTML rendered as
   * plain text, or the textarea value. */
  const currentText = () => (htmlMode ? htmlToText(rich.getHtml()) : body.value)
  const payload = () => {
    const p = {
      to: splitAddrs(to.el.value),
      cc: splitAddrs(cc.el.value),
      bcc: splitAddrs(bcc.el.value),
      subject: subject.el.value.replace(/[\r\n]+/g, ' '),
      text: currentText(),
      in_reply_to: d.inReplyTo ?? null,
      references: d.references ?? [],
      draft_id: draftId ?? null,
      attachments: atts.map(({ name, content_type, data }) => ({
        name,
        content_type,
        data,
      })),
    }
    return htmlMode ? { ...p, html: rich.getHtml() } : p
  }
  const isEmpty = () =>
    !to.el.value.trim() &&
    !cc.el.value.trim() &&
    !bcc.el.value.trim() &&
    !subject.el.value.trim() &&
    !currentText().trim() &&
    !atts.length

  const save = async () => {
    clearTimeout(timer)
    if (saving) await saving
    if (!dirty || (closed && isEmpty())) return
    // Drafts may hold half-typed addresses; keep only valid ones so the save never fails.
    const p = payload()
    for (const k of ['to', 'cc', 'bcc'] as const)
      p[k] = p[k].filter((a) => ADDRESS.test(a))
    dirty = false
    status.textContent = 'Saving…'
    saving = api<{ id: string }>(`${base}/drafts`, {
      method: 'POST',
      body: JSON.stringify(p),
    })
      .then((r) => {
        draftId = r.id
        status.textContent = `Saved ${fmtTime(new Date())}`
        onChange()
      })
      .catch(() => {
        dirty = true
        status.textContent = 'Not saved'
      })
      .finally(() => {
        saving = null
      })
    await saving
  }
  const changed = () => {
    dirty = true
    status.textContent = ''
    clearTimeout(timer)
    timer = window.setTimeout(save, 2500)
  }
  ;[to.el, cc.el, bcc.el, subject.el, body].forEach((el) =>
    el.addEventListener('input', changed),
  )
  ;[to, cc, bcc].forEach((f) => f.el.addEventListener('input', () => f.set('')))
  ;[to, cc, bcc].forEach((f) => attachContactSuggest(f, changed))

  const close = async () => {
    if (closed) return
    closed = true
    closeComposer = null
    document.removeEventListener('keydown', onKey)
    panel.classList.add('is-closing')
    if (dirty && !isEmpty()) {
      await save()
      toast('Draft saved')
    }
    setTimeout(() => panel.remove(), 160)
  }
  closeComposer = close
  closeBtn.onclick = () => close()

  discard.onclick = async () => {
    clearTimeout(timer)
    if (saving) await saving
    const id = draftId
    closed = true
    closeComposer = null
    document.removeEventListener('keydown', onKey)
    panel.remove()
    if (id) {
      await api(`${base}/messages/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }).catch(() => {})
      onDiscard?.(id)
      onChange()
    }
    toast('Draft discarded')
  }

  send.onclick = async () => {
    error.replaceChildren()
    const p = payload()
    let bad = false
    for (const [f, list] of [
      [to, p.to],
      [cc, p.cc],
      [bcc, p.bcc],
    ] as const) {
      const wrong = list.find((a) => !ADDRESS.test(a))
      f.set(wrong ? `“${wrong}” isn’t a valid email address.` : '')
      bad ||= !!wrong
    }
    if (!bad && !p.to.length && !p.cc.length && !p.bcc.length) {
      to.set('Add at least one recipient.')
      bad = true
    }
    if (bad) {
      panel.querySelector<HTMLInputElement>('[aria-invalid="true"]')?.focus()
      return
    }
    clearTimeout(timer)
    if (saving) await saving
    const restore = busy(send, 'Sending…')
    try {
      const r = await api<{
        pending: boolean
        id: string
        send_at: string
        queued?: boolean
      }>(
        `${base}/send`,
        {
          method: 'POST',
          body: JSON.stringify({ ...p, draft_id: draftId ?? null }),
        },
      )
      closed = true
      closeComposer = null
      document.removeEventListener('keydown', onKey)
      panel.classList.add('is-closing')
      setTimeout(() => panel.remove(), 160)
      if (r.queued) {
        toast('Offline · message will send when you are back online')
        onChange()
        return
      }
      // The send waits out a 10 second undo window on the server; the
      // toast lives exactly that long. Undo cancels the queued send, and
      // the draft stays in Drafts. Past the window the message is already
      // on its way, so Undo reports that instead.
      toast(
        'Sending message…',
        {
          label: 'Undo',
          run: async () => {
            try {
              await api(`${base}/pending-sends/${encodeURIComponent(r.id)}`, {
                method: 'DELETE',
              })
              toast('Send cancelled')
            } catch {
              toast('Already sent')
            }
          },
        },
        10000,
      )
      onChange()
    } catch (err) {
      restore()
      const code = (err as HttpError).code
      error.replaceChildren(
        icon('alert'),
        h(
          'span',
          {},
          sendErrors[code] ?? 'Could not send. Your draft is kept.',
        ),
      )
      if ((err as HttpError).status === 401) {
        account = null
        renderLogin()
      }
    }
  }

  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Escape' && !document.querySelector('dialog[open]')) {
      e.preventDefault()
      close()
    }
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault()
      send.click()
    }
  }
  document.addEventListener('keydown', onKey)
  document.body.append(panel)
  const focusEl = d.to?.length
    ? d.subject
      ? htmlMode
        ? rich.el
        : body
      : subject.el
    : to.el
  focusEl.focus()
  // The typing area is the blank lines at the top (a reply, or a fresh
  // message with a signature below it): start the caret there. Setting
  // the selection now persists until the user clicks or tabs in.
  if (initialText.startsWith('\n')) {
    if (htmlMode) {
      const range = document.createRange()
      range.selectNodeContents(rich.el)
      range.collapse(true)
      const sel = window.getSelection()
      sel?.removeAllRanges()
      sel?.addRange(range)
    } else {
      body.setSelectionRange(0, 0)
    }
  }
}

// ----- mailbox view -----
async function ensureAccount() {
  if (!account) {
    const [session, { mailboxes }] = await Promise.all([
      api<{ email: string; role?: string; is_admin?: boolean }>(
        '/api/v1/session',
      ),
      api<{ mailboxes: LinkedMailbox[] }>('/api/v1/mailboxes'),
    ])
    account = {
      email: session.email,
      lifetime: nextAccountLifetime++,
      mb: mailboxes[0]?.id ?? '',
      role: session.role ?? (session.is_admin ? 'admin' : 'member'),
      is_admin: session.is_admin === true,
      boxes: mailboxes,
    }
    // Session email is known now: flush this account's queued
    // offline actions (replayQueue still guards public routes).
    void replayQueue()
  }
  return account
}

/** Re-reads the session role from the server into the cached
 * account, preserving the selected mailbox. Opening Admin calls
 * this so a promotion or demotion by another owner takes effect
 * without a relogin; the cached role alone would hide the owner
 * controls from a newly promoted admin. */
async function refreshSessionRole() {
  if (!account) return
  const captured = account
  const session = await api<SessionInfo>('/api/v1/session')
  // Logout or a 401 may have cleared the account while the request
  // was in flight; a late response must not resurrect it.
  account = applySessionIfCurrent(captured, account, session)
}

/** Re-reads the linked mailboxes from the server (after link/unlink/unlock). If the active mailbox is gone, falls back to the first one. */
async function refreshBoxes() {
  if (!account) return
  const { mailboxes } = await api<{ mailboxes: LinkedMailbox[] }>(
    '/api/v1/mailboxes',
  )
  account.boxes = mailboxes
  if (!mailboxes.some((b) => b.id === account!.mb))
    account.mb = mailboxes[0]?.id ?? ''
}

const activeBox = () => account?.boxes.find((b) => b.id === account!.mb)

/** Makes `id` the active mailbox everywhere: closes the live stream and the composer, drops the cached lists and folders, and re-renders the current view. */
async function switchMailbox(id: string) {
  if (!account || account.mb === id) return
  account.mb = id
  await reswitch()
}

/** Drops the live stream, the composer and the cached lists, then re-renders the current view for the mailbox `account.mb` already points at. */
async function reswitch() {
  mailStream?.close()
  mailStream = null
  clearMailCache()
  org = { folders: [], labels: [] }
  await closeComposer?.()
  route()
}

const mailboxErrors: Record<string, string> = {
  invalid_credentials:
    'The email or password is wrong. Check them and try again.',
  mailbox_already_linked: 'That mailbox is already linked to an IRIS account.',
  invalid_request: 'Enter a valid email address and a password.',
  already_unlocked: 'That mailbox is already unlocked.',
  cannot_unlink_primary: 'The primary mailbox cannot be unlinked.',
  mailbox_has_aliases:
    'This mailbox still has aliases. Remove its aliases in Organize first, then unlink it.',
  mailbox_has_agent_keys:
    'This mailbox still has agent keys. Revoke them in Organize, under Agent access, then unlink it.',
  not_found: 'It no longer exists. Reload the page and try again.',
  mail_server_error: errorText.mail_server_error,
  mail_server_unavailable: errorText.mail_server_unavailable,
  network: errorText.network,
}
const mailboxError = (err: unknown) =>
  mailboxErrors[(err as HttpError).code] ?? 'Something went wrong. Try again.'

/** Mailbox switcher dialog: switch, unlock, unlink, and add a mailbox. A locked mailbox asks for its password here; a wrong password shows inline and never signs the user out. */
async function manageMailboxes() {
  if (!account) return
  await refreshBoxes()
  const list = h('div', { className: 'mailbox-list' })
  const err = h('p', { className: 'field-error', role: 'alert' })
  const emailInput = h('input', {
    type: 'email',
    autocomplete: 'username',
    spellcheck: false,
    placeholder: 'name@example.com',
    'aria-label': 'Mailbox email',
  }) as HTMLInputElement
  const passInput = h('input', {
    type: 'password',
    autocomplete: 'current-password',
    placeholder: 'Mailbox password',
    'aria-label': 'Mailbox password',
  }) as HTMLInputElement
  const addBtn = h(
    'button',
    { type: 'button', className: 'btn btn-primary' },
    h('span', { className: 'btn-label' }, 'Add mailbox'),
  ) as HTMLButtonElement
  const closeBtn = h(
    'button',
    { type: 'button', className: 'btn btn-secondary' },
    h('span', { className: 'btn-label' }, 'Close'),
  )
  const d = h(
    'dialog',
    { className: 'confirm mailbox-dialog' },
    h('h2', {}, 'Mailboxes'),
    h(
      'p',
      { className: 'muted' },
      'Switch between your mailboxes, including shared team mailboxes, or add another one.',
    ),
    list,
    h(
      'div',
      { className: 'mailbox-add' },
      h(
        'div',
        { className: 'field' },
        h('label', {}, 'Add a mailbox'),
        emailInput,
        passInput,
        err,
      ),
      h('div', { className: 'confirm-actions' }, addBtn),
    ),
    h('div', { className: 'confirm-actions' }, closeBtn),
  ) as HTMLDialogElement
  const done = () => {
    d.close()
    d.remove()
  }
  closeBtn.onclick = done
  d.addEventListener('cancel', (e) => {
    e.preventDefault()
    done()
  })
  const draw = () => {
    const boxes = account!.boxes
    list.replaceChildren(
      ...boxes.map((b) => {
        const active = b.id === account!.mb
        const isShared = b.kind === 'shared'
        const tagText = active
          ? 'Active'
          : b.is_primary
            ? 'Primary'
            : isShared
              ? 'Shared'
              : b.unlocked
                ? ''
                : 'Locked'
        const label =
          isShared && b.display_name
            ? `${b.display_name} <${b.email_address}>${b.access_role ? ` (${b.access_role})` : ''}`
            : b.email_address
        const row = h(
          'div',
          { className: 'mailbox-row' },
          icon('mail', 'icon'),
          h(
            'span',
            { className: 'mailbox-email', title: b.email_address },
            label,
          ),
          ...(tagText
            ? [h('span', { className: 'mailbox-tag' }, tagText)]
            : []),
        )
        const unlockErr = h('p', { className: 'field-error', role: 'alert' })
        if (!b.unlocked) {
          const pw = h('input', {
            type: 'password',
            autocomplete: 'current-password',
            placeholder: 'Password for this mailbox',
            'aria-label': `Password for ${b.email_address}`,
          }) as HTMLInputElement
          const unlockBtn = h(
            'button',
            { type: 'button', className: 'btn btn-secondary btn-sm' },
            h('span', { className: 'btn-label' }, 'Unlock'),
          ) as HTMLButtonElement
          unlockBtn.onclick = async () => {
            const restore = busy(unlockBtn, 'Unlocking…')
            try {
              await api(
                `/api/v1/mailboxes/${encodeURIComponent(b.id)}/unlock`,
                {
                  method: 'POST',
                  body: JSON.stringify({ password: pw.value }),
                },
              )
              await refreshBoxes()
              draw()
            } catch (e) {
              restore()
              unlockErr.textContent = mailboxError(e)
              pw.setAttribute('aria-invalid', 'true')
              pw.focus()
            }
          }
          pw.oninput = () => {
            unlockErr.textContent = ''
            pw.removeAttribute('aria-invalid')
          }
          row.append(
            h('div', { className: 'mailbox-unlock' }, pw, unlockBtn, unlockErr),
          )
        } else if (!active) {
          const switchBtn = h(
            'button',
            { type: 'button', className: 'btn btn-secondary btn-sm' },
            h('span', { className: 'btn-label' }, 'Switch'),
          ) as HTMLButtonElement
          switchBtn.onclick = async () => {
            done()
            await switchMailbox(b.id)
          }
          row.append(switchBtn)
        }
        if (!b.is_primary && !isShared) {
          const unlinkBtn = h(
            'button',
            { type: 'button', className: 'btn btn-ghost btn-sm' },
            h('span', { className: 'btn-label' }, 'Unlink'),
          ) as HTMLButtonElement
          unlinkBtn.onclick = async () => {
            const ok = await confirmDialog(
              `Unlink ${b.email_address}?`,
              'Only the IRIS-side data for this mailbox is removed. Mail on the server stays untouched.',
              'Unlink',
            )
            if (!ok) return
            try {
              await api(
                `/api/v1/mailboxes/${encodeURIComponent(b.id)}/unlink`,
                { method: 'POST' },
              )
              const wasActive = b.id === account!.mb
              await refreshBoxes()
              // refreshBoxes already moved `mb` to the first box; the
              // stream, composer and caches still point at the old one.
              if (wasActive) {
                done()
                await reswitch()
                return
              }
              draw()
            } catch (e) {
              err.textContent = mailboxError(e)
            }
          }
          row.append(unlinkBtn)
        }
        return row
      }),
    )
  }
  addBtn.onclick = async () => {
    const restore = busy(addBtn, 'Adding…')
    try {
      await api('/api/v1/mailboxes/link', {
        method: 'POST',
        body: JSON.stringify({
          email: emailInput.value,
          password: passInput.value,
        }),
      })
      restore()
      await refreshBoxes()
      draw()
      emailInput.value = ''
      passInput.value = ''
      err.textContent = ''
      toast('Mailbox added')
    } catch (e) {
      restore()
      err.textContent = mailboxError(e)
      emailInput.setAttribute('aria-invalid', 'true')
      emailInput.focus()
    }
  }
  draw()
  document.body.append(d)
  d.showModal()
}

/** Refreshes `org` (folders with counts + labels). Returns the folder list. */
async function loadOrg(base: string) {
  const [{ folders }, { labels }] = await Promise.all([
    api<{ folders: FolderInfo[] }>(`${base}/folders`),
    api<{ labels: { name: string }[] }>(`${base}/labels`),
  ])
  org = { folders, labels: labels.map((l) => l.name) }
  return folders
}

/** Sidebar links (and mobile tabs) for Starred, custom folders, labels and Organize. */
function orgNav(current: string) {
  const link = (
    href: string,
    ic: string,
    label: string,
    key: string,
    count?: number,
  ) => {
    const a = navItem(
      href,
      ic,
      label,
      key === current,
      count ? h('span', { className: 'nav-count' }, String(count)) : undefined,
    )
    a.classList.add('nav-folder')
    return a
  }
  const tab = (href: string, label: string, key: string) =>
    h(
      'a',
      {
        href,
        className: 'folder-tab',
        ...(key === current ? { 'aria-current': 'page' } : {}),
      },
      label,
    )
  const sidebar = h('div', { className: 'nav-group' })
  const tabs = h('div', { className: 'nav-group' })
  let drawn = ''
  const draw = () => {
    const custom = customFolders()
    const sig = JSON.stringify([
      custom.map((f) => [f.id, f.name, f.unread]),
      org.labels,
    ])
    if (sig === drawn) return
    drawn = sig
    sidebar.replaceChildren(
      ...(custom.length ? [navSection('Folders')] : []),
      ...custom.map((f) =>
        link(
          viewHash({ kind: 'folder', id: f.id }),
          'folder',
          f.name,
          `folder:${f.id}`,
          f.unread,
        ),
      ),
      ...(org.labels.length ? [navSection('Labels')] : []),
      ...org.labels.map((l) =>
        link(viewHash({ kind: 'label', name: l }), 'tag', l, `label:${l}`),
      ),
      link('#/organize', 'filter', 'Organize', 'organize'),
    )
    tabs.replaceChildren(
      tab('#/starred', 'Starred', 'starred'),
      ...custom.map((f) =>
        tab(viewHash({ kind: 'folder', id: f.id }), f.name, `folder:${f.id}`),
      ),
      ...org.labels.map((l) =>
        tab(viewHash({ kind: 'label', name: l }), `# ${l}`, `label:${l}`),
      ),
      tab('#/organize', 'Organize', 'organize'),
    )
  }
  draw()
  return {
    starred: link('#/starred', 'star', 'Starred', 'starred'),
    sidebar,
    tabs,
    draw,
  }
}

const orgErrors: Record<string, string> = {
  invalid_label: 'Use 1–32 lowercase letters, numbers, “-” or “_”.',
  too_many_labels: 'You’ve reached the limit of 50 labels.',
  invalid_folder_name:
    'Use 1–64 characters, no “/”, and not a built-in folder name.',
  folder_exists: 'A folder with this name already exists.',
  too_many_folders: 'You’ve reached the limit of 50 folders.',
  folder_not_empty:
    'This folder still has messages. Move or delete them first.',
  folder_in_use_by_filter:
    'A filter moves mail into this folder. Delete that filter first.',
  label_in_use_by_filter: 'A filter adds this label. Delete that filter first.',
  invalid_filter: 'Choose what to match and enter the text to look for.',
  too_many_filters: 'You’ve reached the limit of 50 filters.',
  unknown_label: 'That label no longer exists. Reload the page and try again.',
  invalid_folder: 'That folder can’t be used here.',
  invalid_contact_name: 'Use a name of 1–100 characters.',
  invalid_contact_email: 'Enter a valid email address.',
  contact_exists: 'A contact with this email already exists.',
  too_many_contacts: 'You’ve reached the limit of 500 contacts.',
  aliases_unavailable: 'Alias management is not configured on this server.',
  alias_taken: 'That address is already in use.',
  alias_limit_reached: 'You’ve reached the limit of 20 aliases.',
  not_found: 'It no longer exists. Reload the page and try again.',
  mail_server_unavailable: errorText.mail_server_unavailable,
  mail_server_error: errorText.mail_server_error,
  network: errorText.network,
}
const orgError = (err: unknown) =>
  orgErrors[(err as HttpError).code] ?? 'Something went wrong. Try again.'
const labelName = (v: string) => v.trim().toLowerCase().replace(/\s+/g, '-')

const newLabelDialog = (base: string) =>
  promptDialog({
    title: 'New label',
    label: 'Label name',
    confirm: 'Create label',
    hint: 'Lowercase letters, numbers, “-” and “_”. Up to 32 characters.',
    submit: async (v) => {
      try {
        const { label } = await api<{ label: { name: string } }>(
          `${base}/labels`,
          { method: 'POST', body: JSON.stringify({ name: labelName(v) }) },
        )
        org.labels = uniq([...org.labels, label.name]).sort()
        return null
      } catch (err) {
        return orgError(err)
      }
    },
  })
const newFolderDialog = (base: string) =>
  promptDialog({
    title: 'New folder',
    label: 'Folder name',
    confirm: 'Create folder',
    submit: async (v) => {
      try {
        const { folder } = await api<{ folder: FolderInfo }>(
          `${base}/folders`,
          { method: 'POST', body: JSON.stringify({ name: v }) },
        )
        org.folders = [...org.folders, folder]
        return null
      } catch (err) {
        return orgError(err)
      }
    },
  })

async function renderMailbox(view: MailView = { kind: 'role', role: 'inbox' }) {
  const { email, mb, is_admin } = await ensureAccount()
  // The chip shows the active mailbox, and opens the switcher. With one
  // mailbox linked it reads exactly as before.
  const activeEmail = activeBox()?.email_address ?? email
  const folder = view.kind === 'role' ? view.role : null
  const key = viewKey(view)
  let meta = viewMeta(view)
  const base = `/api/v1/mailboxes/${mb}`
  setPage({
    title: meta.label,
    description: `Your IRIS ${meta.label.toLowerCase()}.`,
    path: '/',
    noindex: true,
  })

  let all: Summary[] = (mb && readListCache(email, mb, key)) || []
  let query = ''
  let current = ''
  /** Server-side total for the current view/search; `all` is only page 1 until load-more appends. */
  let total = 0
  /** The query `all` was last fetched with. While it differs from `query`, draw() falls back to the local matches() filter (cached list / search in flight). */
  let loadedQuery = ''
  let loadingMore = false
  let searchTimer: number | undefined
  /** True while the live stream is connected: the 30 s poll stands down. */
  let streamLive = false
  /** New arrivals the stream has reported since the last list load. */
  let pendingNew = 0

  const signOut = () => {
    mailStream?.close()
    mailStream = null
    clearMailCache(true)
    account = null
    org = { folders: [], labels: [] }
    closeComposer?.()
  }
  const logout = btn('btn btn-ghost btn-icon-sm', 'Sign out', 'logout')
  logout.onclick = async () => {
    busy(logout, '')
    signOut()
    await api('/auth/logout', { method: 'POST' }).catch(() => {})
    location.hash = '#/signed-out'
  }
  const refresh = btn('btn btn-ghost btn-icon-sm', 'Refresh', 'refresh')
  const synced = h('span', { className: 'synced', 'aria-live': 'polite' })
  const unreadChip = h('span', { className: 'pane-chip', hidden: true })
  const counts = new Map(
    FOLDERS.map((f) => [f.role, h('span', { className: 'nav-count' })]),
  )
  const tabCounts = new Map(
    FOLDERS.map((f) => [f.role, h('span', { className: 'tab-count' })]),
  )
  const title = h('h2', { className: 'pane-title' }, meta.label)
  const nav = orgNav(key)

  const compose = (d: ComposeDraft = {}) => {
    if (mb) openComposer(base, d, onMutate, (id) => dropThreadsWith(id))
  }
  const composeBtn = btn('btn btn-primary compose-btn', 'Compose', 'pen', {
    onclick: () => compose(),
  })
  const fab = btn('btn btn-primary fab', 'Compose', 'pen', {
    onclick: () => compose(),
  })

  const topbar = h(
    'header',
    { className: 'topbar' },
    brand(location.hostname),
    searchBox((q) => {
      query = q
      draw() // instant local filter on the loaded list; the server search below replaces it
      window.clearTimeout(searchTimer)
      searchTimer = window.setTimeout(() => {
        void load()
      }, 300)
    }),
    h(
      'div',
      { className: 'topbar-right' },
      synced,
      themeToggle(),
      accountChip(activeEmail),
      logout,
    ),
  )

  const folderTabs = h(
    'nav',
    { className: 'folder-tabs', ariaLabel: 'Folders' },
    ...FOLDERS.map((f) =>
      h(
        'a',
        {
          href: folderHash(f.role),
          className: 'folder-tab',
          ...(f.role === folder ? { 'aria-current': 'page' } : {}),
        },
        f.label,
        tabCounts.get(f.role)!,
      ),
    ),
    nav.tabs,
  )

  const idle = () =>
    emptyState(
      'mail',
      'No message selected',
      'Choose a message from the list to read it here.',
    )
  // Phone bottom-bar items: the sidebar becomes a fixed bottom bar on
  // phones, and these classes order it Mail, Calendar, Temp, Organize,
  // DMARC, Admin (same as mobileNav). The Organize item is phone-only.
  const calNav = navItem('#/calendar', 'calendar', 'Calendar')
  calNav.classList.add('nav-calendar')
  const dmarcNav = navItem('#/dmarc', 'shield', 'DMARC')
  dmarcNav.classList.add('nav-dmarc')
  const tempNav = navItem('#/temp', 'timer', 'Temp')
  tempNav.classList.add('nav-temp')
  const orgNavItem = navItem('#/organize', 'filter', 'Organize')
  orgNavItem.classList.add('nav-organize')
  const adminNav = navItem('#/admin', 'account', 'Admin')
  adminNav.classList.add('nav-admin')
  const ui = mailShell({
    topbar,
    nav: [
      composeBtn,
      navSection('Folders'),
      ...FOLDERS.map((f) => {
        const a = navItem(
          folderHash(f.role),
          f.icon,
          f.label,
          f.role === folder,
          counts.get(f.role),
        )
        a.classList.add('nav-folder')
        return a
      }),
      nav.starred,
      nav.sidebar,
      calNav,
      dmarcNav,
      h(
        'a',
        {
          href: viewHash(view),
          className: 'nav-item nav-mail',
          'aria-current': 'page',
        },
        icon('mail'),
        h('span', { className: 'nav-label' }, 'Mail'),
      ),
      navSection('Temp'),
      tempNav,
      orgNavItem,
      ...(is_admin ? [navSection('Admin'), adminNav] : []),
      footerLinks('sidebar-footer'),
    ],
    listTop: [
      h('header', { className: 'pane-head' }, title, unreadChip, refresh),
      folderTabs,
    ],
    listBottom: fab,
    idle: idle(),
  })

  const url = (id: string) => `${base}/messages/${encodeURIComponent(id)}`

  const loadFolders = async () => {
    if (!mb) return
    try {
      const folders = await loadOrg(base)
      for (const f of folders) {
        const n =
          f.role === 'inbox' ? f.unread : f.role === 'drafts' ? f.total : 0
        const c = counts.get(f.role as FolderRole)
        if (!c) continue
        c.textContent = n ? String(n) : ''
        tabCounts.get(f.role as FolderRole)!.textContent = n ? String(n) : ''
      }
      nav.draw()
      if (view.kind === 'folder') {
        meta = viewMeta(view)
        title.textContent = meta.label
        setPage({
          title: meta.label,
          description: 'Your IRIS folder.',
          path: '/',
          noindex: true,
        })
      }
    } catch {
      /* counts are optional */
    }
  }

  const removeLocal = (id: string) => {
    all = all.filter((m) => m.id !== id)
    writeListCache(email, mb, key, all)
    if (current === id) {
      current = ''
      ui.hide(idle())
    }
    draw()
  }
  const keepLocal = () => {
    writeListCache(email, mb, key, all)
    draw()
  }

  /** Mirror a mutation onto the Summary in `all`. A message opened
   * from a fetched thread is a Detail, not the Summary the thread row
   * is drawn from, so mutating it alone leaves the row (unread dot,
   * star) and the unread count stale until the next reload. */
  const syncSummary = (id: string, patch: Partial<Summary>) => {
    const s = all.find((x) => x.id === id)
    if (s) Object.assign(s, patch)
  }

  /** Where messages in this view live, for Undo. Starred/label views span folders, so they have none. */
  const here: MoveTarget | null =
    view.kind === 'role'
      ? { folder: view.role }
      : view.kind === 'folder'
        ? { folder_id: view.id }
        : null
  const targetName = (t: MoveTarget) =>
    'folder' in t
      ? folderMeta(t.folder).label
      : (org.folders.find((f) => f.id === t.folder_id)?.name ?? 'folder')

  const move = async (m: Summary, target: MoveTarget) => {
    const toTrash = 'folder' in target && target.folder === 'trash'
    // Starred and label views show mail from every folder except Trash.
    if (here || toTrash) removeLocal(m.id)
    messageCache.delete(url(m.id)) // the body is no longer in this folder; refetch if it comes back (undo)
    try {
      await api(`${url(m.id)}/move`, {
        method: 'POST',
        body: JSON.stringify(target),
      })
      toast(
        toTrash ? 'Moved to Trash' : `Moved to ${targetName(target)}`,
        here
          ? {
              label: 'Undo',
              run: async () => {
                await api(`${url(m.id)}/move`, {
                  method: 'POST',
                  body: JSON.stringify(here),
                }).catch(() => toast('Could not undo.'))
                load()
                loadFolders()
              },
            }
          : undefined,
      )
      loadFolders()
    } catch {
      toast('Could not move the message.')
      load()
    }
  }

  const moveDialog = (m: Summary) => {
    type Item = { label: string; icon: string; target: MoveTarget }
    const fixed: Item[] = [
      { label: 'Inbox', icon: 'inbox', target: { folder: 'inbox' } },
      { label: 'Archive', icon: 'archive', target: { folder: 'archive' } },
    ]
    const items = [
      ...fixed,
      ...customFolders().map((f): Item => ({
        label: f.name,
        icon: 'folder',
        target: { folder_id: f.id },
      })),
    ].filter((i) => JSON.stringify(i.target) !== JSON.stringify(here))
    choiceDialog(
      'Move to',
      items.map((i) => ({
        label: i.label,
        icon: i.icon,
        run: () => move(m, i.target),
      })),
      {
        label: 'New folder',
        run: async () => {
          if (await newFolderDialog(base)) {
            nav.draw()
            moveDialog(m)
          }
        },
      },
    )
  }

  const toggleStar = async (m: Summary) => {
    const on = !m.is_starred
    m.is_starred = on
    syncSummary(m.id, { is_starred: on })
    if (view.kind === 'starred' && !on) removeLocal(m.id)
    else keepLocal()
    try {
      await api(`${url(m.id)}/star`, {
        method: 'POST',
        body: JSON.stringify({ starred: on }),
      })
    } catch {
      m.is_starred = !on
      toast('Could not update the star.')
      load()
    }
  }

  const setLabel = async (m: Summary, label: string, on: boolean) => {
    try {
      await api(`${url(m.id)}/labels`, {
        method: 'POST',
        body: JSON.stringify({ label, on }),
      })
    } catch (err) {
      toast(orgError(err))
      return false
    }
    m.labels = on
      ? uniq([...(m.labels ?? []), label]).sort()
      : (m.labels ?? []).filter((l) => l !== label)
    if (view.kind === 'label' && view.name === label && !on) removeLocal(m.id)
    else keepLocal()
    return true
  }

  const labelsDialog = (m: Summary) => {
    const list = h('div', { className: 'choice-list' })
    const render = () =>
      list.replaceChildren(
        ...(org.labels.length
          ? org.labels.map((l) => {
              const cb = h('input', {
                type: 'checkbox',
                checked: !!m.labels?.includes(l),
              }) as HTMLInputElement
              cb.onchange = async () => {
                cb.disabled = true
                if (!(await setLabel(m, l, cb.checked)))
                  cb.checked = !cb.checked
                cb.disabled = false
              }
              return h(
                'label',
                { className: 'choice-item choice-check' },
                cb,
                icon('tag', 'icon icon-sm'),
                h('span', {}, l),
              )
            })
          : [
              h(
                'p',
                { className: 'muted' },
                'No labels yet. Create one to start sorting mail.',
              ),
            ]),
      )
    render()
    const done = btn('btn btn-primary', 'Done')
    const create = btn('btn btn-secondary', 'New label', 'plus')
    const d = h(
      'dialog',
      { className: 'confirm' },
      h('h2', {}, 'Labels'),
      list,
      h('div', { className: 'confirm-actions' }, create, done),
    ) as HTMLDialogElement
    create.onclick = async () => {
      if (await newLabelDialog(base)) {
        render()
        nav.draw()
      }
    }
    done.onclick = () => d.close()
    d.addEventListener('close', () => d.remove())
    document.body.append(d)
    d.showModal()
    done.focus()
  }

  const deleteForever = async (m: Summary) => {
    if (
      !(await confirmDialog(
        'Delete forever?',
        'This message will be permanently deleted. This can’t be undone.',
        'Delete forever',
      ))
    )
      return
    removeLocal(m.id)
    dropThreadsWith(m.id)
    try {
      await api(url(m.id), { method: 'DELETE' })
      messageCache.delete(url(m.id))
      toast('Message deleted forever')
      loadFolders()
    } catch {
      toast('Could not delete the message.')
      load()
    }
  }

  const markUnread = async (m: Summary) => {
    m.is_read = false
    syncSummary(m.id, { is_read: false })
    current = ''
    ui.hide(idle())
    draw()
    await api(`${url(m.id)}/seen`, {
      method: 'POST',
      body: JSON.stringify({ seen: false }),
    }).catch(() => {})
    loadFolders()
  }

  const toolbar = (m: Summary) => (d: Detail) => {
    const b = (
      label: string,
      ic: string,
      run: () => void,
      cls = 'btn btn-secondary btn-sm',
    ) => btn(cls, label, ic, { onclick: run })
    const many = d.to.length + (d.cc?.length ?? 0) > 1
    const actions: HTMLElement[] = []
    if (folder !== 'trash') {
      actions.push(
        b('Reply', 'reply', () => compose(replyDraft(d, 'reply', email))),
      )
      if (many)
        actions.push(
          b('Reply all', 'reply', () => compose(replyDraft(d, 'all', email))),
        )
      actions.push(
        b('Forward', 'forward', () => compose(replyDraft(d, 'forward', email))),
      )
    }
    const icons: HTMLElement[] = []
    const ib = (label: string, ic: string, run: () => void) =>
      btn('btn btn-ghost btn-icon-sm', label, ic, { onclick: run })
    const star = (): HTMLElement => {
      const s = ib(
        m.is_starred ? 'Unstar' : 'Star',
        m.is_starred ? 'star-fill' : 'star',
        () => {
          void toggleStar(m)
          s.replaceWith(star())
        },
      )
      s.classList.toggle('is-starred', !!m.is_starred)
      s.setAttribute('aria-pressed', String(!!m.is_starred))
      return s
    }
    icons.push(
      star(),
      ib('Labels', 'tag', () => labelsDialog(m)),
    )
    if (folder === 'inbox')
      icons.push(ib('Archive', 'archive', () => move(m, { folder: 'archive' })))
    if (folder === 'archive' || view.kind === 'folder')
      icons.push(
        ib('Move to Inbox', 'inbox', () => move(m, { folder: 'inbox' })),
      )
    if (folder !== 'trash' && folder !== 'drafts')
      icons.push(ib('Move to…', 'folder', () => moveDialog(m)))
    if (folder === 'trash') {
      actions.push(
        b('Restore to Inbox', 'inbox', () => move(m, { folder: 'inbox' })),
      )
      actions.push(
        b(
          'Delete forever',
          'trash',
          () => deleteForever(m),
          'btn btn-danger btn-sm',
        ),
      )
    } else {
      icons.push(ib('Delete', 'trash', () => move(m, { folder: 'trash' })))
    }
    if (folder !== 'trash' && folder !== 'sent' && folder !== 'drafts')
      icons.push(ib('Mark as unread', 'mail', () => markUnread(m)))
    return h(
      'div',
      { className: 'reader-toolbar' },
      h('div', { className: 'reader-actions' }, ...actions),
      h('div', { className: 'reader-icons' }, ...icons),
    )
  }

  const openDraft = async (m: Summary) => {
    try {
      const { message: d } = await api<{ message: Detail }>(url(m.id))
      // A draft's attachments must come along: the next autosave replaces
      // the draft, so opening it without them would silently drop them.
      // If a download fails, don't open the draft at all — the files stay
      // safe in Drafts until the user retries.
      const attachments: ComposeAttachmentIn[] = []
      for (const a of d.attachments ?? []) {
        const res = await fetch(
          `${url(m.id)}/attachments/${encodeURIComponent(a.part_id)}`,
          { credentials: 'same-origin' },
        )
        if (!res.ok) throw new Error('attachment download failed')
        const buf = await res.arrayBuffer()
        attachments.push({
          name: a.name,
          content_type: a.content_type,
          data: bufToBase64(buf),
          size: buf.byteLength,
        })
      }
      compose({
        title: 'Draft',
        draftId: m.id,
        to: d.to.map(emailOf),
        cc: (d.cc ?? []).map(emailOf),
        subject: d.subject,
        text: d.text_body ?? '',
        html: d.html_body ?? undefined,
        attachments,
      })
    } catch {
      toast('Could not open the draft.')
    }
  }

  const loadMoreFooter = () => {
    if (loadedQuery !== query || all.length === 0 || all.length >= total)
      return undefined
    return h(
      'div',
      { className: 'load-more' },
      h(
        'span',
        { className: 'load-more-count' },
        `Showing ${all.length} of ${total}`,
      ),
      btn(
        'btn btn-secondary btn-sm',
        loadingMore ? 'Loading…' : 'Load more',
        undefined,
        {
          disabled: loadingMore,
          onclick: () => {
            void loadMore()
          },
        },
      ),
    )
  }

  /** Opened threads and their fetched details, kept across redraws. */
  const expandedThreads = new Set<string>()
  const threadDetails = new Map<string, ThreadDetail>()
  /** In-flight thread fetches, so collapsing and re-expanding a row
   * while its fetch is still running does not start a second one. */
  const threadFetches = new Map<string, Promise<{ thread: ThreadDetail }>>()
  /** Drop every cached thread holding `id`: after a delete (or a
   * discarded draft) the cached detail would otherwise keep showing
   * a message that no longer exists. */
  const dropThreadsWith = (id: string) => {
    for (const [tid, t] of threadDetails) {
      if (t.messages.some((d) => d.id === id)) threadDetails.delete(tid)
    }
  }

  const openFromList = (
    m: Summary,
    i: number,
    wasUnread: boolean,
    total: number,
  ) => {
    // A draft opens in the composer only when it really is one: the
    // $draft keyword, or listed in this Drafts folder. A thread fetch
    // is account-wide, so an expanded Drafts conversation can also
    // hold the original message — opening that in the composer would
    // let an autosave destroy it (the server refuses non-draft ids
    // too, but the composer must never offer the edit).
    const isDraft =
      m.is_draft || (folder === 'drafts' && all.some((s) => s.id === m.id))
    if (isDraft) return void openDraft(m)
    if (wasUnread) {
      api(`${url(m.id)}/seen`, {
        method: 'POST',
        body: JSON.stringify({ seen: true }),
      }).then(
        () => {
          syncSummary(m.id, { is_read: true })
          writeListCache(email, mb, key, all)
          loadFolders()
          draw()
        },
        () => {},
      )
    }
    current = m.id
    draw()
    ui.show()
    openMessageAt(
      url(m.id),
      ui.readerBody,
      undefined,
      () => {
        signOut()
        renderLogin()
      },
      `${i + 1} of ${total}`,
      toolbar(m),
      htmlBodyMinter(url(m.id)),
    )
  }

  const toggleThread = (g: ThreadGroup) => {
    if (expandedThreads.has(g.id)) {
      expandedThreads.delete(g.id)
      draw()
      return
    }
    expandedThreads.add(g.id)
    draw()
    // The loaded page's count is only a lower bound: a thread's other
    // messages may sit on later pages or in other folders, so a count
    // of one on this page does not prove the thread is a singleton.
    // Expand always fetches a real thread id once and caches it.
    if (
      !threadDetails.has(g.id) &&
      !g.id.startsWith('msg:') &&
      !threadFetches.has(g.id)
    ) {
      const p = api<{ thread: ThreadDetail }>(
        `${base}/threads/${encodeURIComponent(g.id)}`,
      )
      threadFetches.set(g.id, p)
      p.then(({ thread }) => {
        threadDetails.set(g.id, thread)
        // Seed the message cache so opening a message in the thread
        // needs no second fetch.
        for (const d of thread.messages) {
          const u = url(d.id)
          if (!messageCache.has(u)) {
            while (messageCache.size >= MESSAGE_CACHE_MAX)
              messageCache.delete(messageCache.keys().next().value!)
            messageCache.set(u, {
              at: Date.now(),
              p: Promise.resolve({ message: d }),
            })
          }
        }
        draw()
      })
        .catch((err) => {
          if ((err as HttpError).status === 401) {
            signOut()
            renderLogin()
            return
          }
          toast('Could not load this conversation.')
        })
        .finally(() => {
          threadFetches.delete(g.id)
        })
    }
  }

  const draw = () => {
    // When the loaded list already matches the query (server-side search),
    // show it as-is: a body-only hit would fail the local from/subject/preview filter.
    const shown =
      loadedQuery === query ? all : all.filter((m) => matches(m, query))
    const unread = all.filter((m) => !m.is_read).length
    unreadChip.textContent = `${unread} unread`
    unreadChip.hidden = folder !== 'inbox' || !unread
    const [emptyTitle, emptyText] = meta.empty
    fillThreadList(
      ui.list,
      groupThreads(shown, folder === 'sent' || folder === 'drafts'),
      {
        current,
        showTo: folder === 'sent' || folder === 'drafts',
        empty: query
          ? emptyState(
              'search',
              'No matches',
              `Nothing in ${meta.label} matches “${query}”.`,
            )
          : emptyState(meta.icon, emptyTitle, emptyText),
        footer: loadMoreFooter(),
        expanded: expandedThreads,
        threads: threadDetails,
        onToggle: (g) => {
          toggleThread(g)
        },
        onOpen: (m, i, wasUnread, total) =>
          openFromList(m, i, wasUnread, total),
        onStar:
          folder === 'drafts'
            ? undefined
            : (m) => {
                void toggleStar(m)
              },
        onIntent:
          folder === 'drafts' ? undefined : (m) => prefetchMessage(url(m.id)),
      },
    )
  }

  const params = (extra: Record<string, string> = {}) => {
    const p = new URLSearchParams({
      ...viewParams(view),
      limit: '50',
      ...extra,
    })
    if (query) p.set('q', query)
    return p
  }

  const load = async () => {
    if (!mb) {
      ui.list.replaceChildren(
        emptyState(
          'inbox',
          'No mailbox yet',
          'Your account has no mailbox. Contact your administrator.',
        ),
      )
      return
    }
    if (!all.length) ui.list.replaceChildren(skeleton())
    const restore = busy(refresh, '')
    refresh.classList.add('is-spinning')
    try {
      const { messages: fresh, total: t } = await api<{
        messages: Summary[]
        total: number
      }>(`${base}/messages?${params()}`)
      const read = new Set(all.filter((m) => m.is_read).map((m) => m.id))
      all = fresh.map((m) => ({ ...m, is_read: m.is_read || read.has(m.id) }))
      total = t
      loadedQuery = query
      writeListCache(email, mb, key, all)
      pendingNew = 0 // the list is fresh, so nothing is pending anymore
      synced.textContent = `Synced ${fmtTime(new Date())}`
      draw()
    } catch (err) {
      if ((err as HttpError).status === 401) {
        signOut()
        return renderLogin()
      }
      if ((err as HttpError).status === 404 && view.kind === 'folder') {
        ui.list.replaceChildren(
          emptyState(
            'folder',
            'Folder not found',
            'This folder was deleted or renamed elsewhere.',
          ),
        )
        return
      }
      if (all.length) {
        synced.textContent = 'Offline · showing saved list'
        return
      }
      ui.list.replaceChildren(
        errorState(
          errorText[(err as HttpError).code] ?? 'Could not load messages.',
          load,
        ),
      )
    } finally {
      restore()
      refresh.classList.remove('is-spinning')
    }
  }
  const loadMore = async () => {
    if (loadingMore || loadedQuery !== query || all.length >= total) return
    loadingMore = true
    draw()
    try {
      const { messages, total: t } = await api<{
        messages: Summary[]
        total: number
      }>(`${base}/messages?${params({ position: String(all.length) })}`)
      total = t
      const seen = new Set(all.map((m) => m.id))
      const read = new Set(all.filter((m) => m.is_read).map((m) => m.id))
      all = [
        ...all,
        ...messages
          .filter((m) => !seen.has(m.id))
          .map((m) => ({ ...m, is_read: m.is_read || read.has(m.id) })),
      ]
      loadedQuery = query
      writeListCache(email, mb, key, all)
    } catch {
      toast('Could not load more messages.')
    } finally {
      loadingMore = false
      draw()
    }
  }

  // After sending or saving: refresh counts, and the list if it's the folder that changed.
  function onMutate() {
    loadFolders()
    if (folder === 'drafts' || folder === 'sent') load()
    if (folder === 'inbox') setTimeout(load, 1500) // a message sent to yourself arrives shortly
  }

  refresh.onclick = () => {
    load()
    loadFolders()
  }
  loadFolders()
  // Live new-mail stream: one EventSource per mailbox view, shared
  // server-side with every other tab on the same mailbox. While it is
  // live the 30 s poll below stands down; when it drops (error, or a
  // reconnect after a network blip) the poll resumes and the stream
  // reconnects on its own. New arrivals surface as a notice with a
  // Show action instead of yanking the list mid-read.
  const openStream = () => {
    mailStream?.close()
    const es = new EventSource(`${base}/events`)
    mailStream = es
    es.addEventListener('hello', () => {
      streamLive = true
    })
    es.addEventListener('new-mail', (ev) => {
      const data = JSON.parse((ev as MessageEvent).data) as {
        new: number
        total: number
      }
      pendingNew += data.new
      toast(pendingNew === 1 ? '1 new message' : `${pendingNew} new messages`, {
        label: 'Show',
        run: () => {
          pendingNew = 0
          if (folder === 'inbox') {
            load()
            loadFolders()
          } else {
            location.hash = '#/'
          }
        },
      })
    })
    es.onerror = () => {
      streamLive = false
    }
  }
  openStream()
  // Fallback while the stream is down: the old 30 s poll.
  tempTimers.push(
    window.setInterval(() => {
      if (!document.hidden && !streamLive) {
        load()
        loadFolders()
      }
    }, 30_000),
  )
  if (all.length) {
    draw()
    load()
  } else await load()
}

// ----- folders, labels & filters page -----
const FILTER_FIELDS: [FilterRule['field'], string][] = [
  ['from', 'From'],
  ['to', 'To or Cc'],
  ['subject', 'Subject'],
]
const FILTER_ACTIONS: [FilterRule['action'], string][] = [
  ['move', 'Move to folder'],
  ['label', 'Add label'],
  ['star', 'Star it'],
  ['read', 'Mark as read'],
]

function describeFilter(f: FilterRule) {
  const field = FILTER_FIELDS.find(([k]) => k === f.field)?.[1] ?? f.field
  const then =
    f.action === 'move'
      ? `move to ${org.folders.find((x) => x.id === f.target)?.name ?? 'a deleted folder'}`
      : f.action === 'label'
        ? `add label “${f.target}”`
        : f.action === 'star'
          ? 'star it'
          : 'mark as read'
  return `If ${field} contains “${f.value}”, ${then}`
}

// ---------- Aliases and catch-all ----------
type MailAlias = {
  id: string
  address: string
  mailbox_id: string
  enabled: boolean
  created_at: string
}
type CatchAll = {
  domain: string
  target_address: string | null
  enabled: boolean
}

async function renderOrganize() {
  const { email, mb } = await ensureAccount()
  const base = `/api/v1/mailboxes/${mb}`
  setPage({
    title: 'Organize',
    description: 'Manage your IRIS folders, labels, filters and contacts.',
    path: '/',
    noindex: true,
  })
  let filters: FilterRule[] = []

  const back = h(
    'a',
    { href: '#/', className: 'btn btn-ghost btn-sm' },
    icon('back'),
    h('span', { className: 'btn-label' }, 'Back to mail'),
  )
  const topbar = h(
    'header',
    { className: 'topbar organize-top' },
    brand(location.hostname),
    back,
    h('div', { className: 'topbar-right' }, themeToggle(), accountChip(email)),
  )
  const folderList = h('ul', { className: 'org-list' })
  const labelList = h('ul', { className: 'org-list' })
  const filterList = h('ul', { className: 'org-list' })
  const row = (ic: string, text: string, ...actions: HTMLElement[]) =>
    h(
      'li',
      { className: 'org-row' },
      icon(ic, 'icon icon-sm'),
      h('span', { className: 'org-name' }, text),
      h('span', { className: 'org-actions' }, ...actions),
    )
  const empty = (text: string) =>
    h('li', { className: 'org-empty muted' }, text)

  const drawFolders = () => {
    const custom = customFolders()
    folderList.replaceChildren(
      ...(custom.length
        ? custom.map((f) =>
            row(
              'folder',
              `${f.name}${f.total ? ` · ${f.total}` : ''}`,
              btn('btn btn-ghost btn-sm', 'Rename', 'pen', {
                onclick: () => renameFolder(f),
              }),
              btn('btn btn-ghost btn-sm', 'Delete', 'trash', {
                onclick: () => deleteFolder(f),
              }),
            ),
          )
        : [empty('No folders yet. Folders hold messages you move into them.')]),
    )
  }
  const drawLabels = () => {
    labelList.replaceChildren(
      ...(org.labels.length
        ? org.labels.map((l) =>
            row(
              'tag',
              l,
              btn('btn btn-ghost btn-sm', 'Delete', 'trash', {
                onclick: () => deleteLabel(l),
              }),
            ),
          )
        : [empty('No labels yet. A message can have several labels.')]),
    )
  }
  const drawFilters = () => {
    filterList.replaceChildren(
      ...(filters.length
        ? filters.map((f) =>
            row(
              'filter',
              describeFilter(f),
              btn('btn btn-ghost btn-sm', 'Delete', 'trash', {
                onclick: () => deleteFilter(f),
              }),
            ),
          )
        : [
            empty(
              'No filters yet. Add one below to sort new mail automatically.',
            ),
          ]),
    )
    drawForm()
  }

  // Contacts: the address book behind compose autocomplete. The add form
  // doubles as the edit form: Edit fills it and switches the button.
  const contactList = h('ul', { className: 'org-list' })
  let contacts: Contact[] = []
  let editing: Contact | null = null
  const drawContacts = () => {
    const sorted = [...contacts].sort(
      (a, b) => a.name.localeCompare(b.name) || a.email.localeCompare(b.email),
    )
    contactList.replaceChildren(
      ...(sorted.length
        ? sorted.map((c) =>
            row(
              'account',
              `${c.name} · ${c.email}`,
              btn('btn btn-ghost btn-sm', 'Edit', 'pen', {
                onclick: () => editContact(c),
              }),
              btn('btn btn-ghost btn-sm', 'Delete', 'trash', {
                onclick: () => deleteContact(c),
              }),
            ),
          )
        : [
            empty(
              'No contacts yet. Add people you email often and they will show up as suggestions in To, Cc and Bcc.',
            ),
          ]),
    )
    if (contacts.length >= 100)
      contactList.append(
        h(
          'li',
          { className: 'org-empty muted' },
          'Showing the first 100 contacts.',
        ),
      )
  }
  const contactName = h('input', {
    id: 'ct-name',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'Ada Lovelace',
  }) as HTMLInputElement
  const contactEmail = h('input', {
    id: 'ct-email',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'ada@example.com',
  }) as HTMLInputElement
  const contactError = h('div', { className: 'form-error', role: 'alert' })
  const contactSave = h(
    'button',
    { type: 'submit', className: 'btn btn-primary' },
    icon('plus'),
    h('span', { className: 'btn-label' }, 'Add contact'),
  ) as HTMLButtonElement
  const contactCancel = h(
    'button',
    { type: 'button', className: 'btn btn-ghost btn-sm', hidden: true },
    'Cancel editing',
  )
  const contactForm = h(
    'form',
    { className: 'org-form' },
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'ct-name' }, 'Name'),
      contactName,
    ),
    h(
      'div',
      { className: 'field org-grow org-span-2' },
      h('label', { htmlFor: 'ct-email' }, 'Email'),
      contactEmail,
    ),
    h('div', { className: 'org-submit' }, contactSave, contactCancel),
    contactError,
  )
  const resetContactForm = () => {
    editing = null
    contactName.value = ''
    contactEmail.value = ''
    ;(contactSave.querySelector('.btn-label') as HTMLElement).textContent =
      'Add contact'
    contactCancel.hidden = true
    contactError.replaceChildren()
  }
  const editContact = (c: Contact) => {
    editing = c
    contactName.value = c.name
    contactEmail.value = c.email
    ;(contactSave.querySelector('.btn-label') as HTMLElement).textContent =
      'Save changes'
    contactCancel.hidden = false
    contactError.replaceChildren()
    contactName.focus()
  }
  contactCancel.onclick = resetContactForm
  contactForm.onsubmit = async (e) => {
    e.preventDefault()
    contactError.replaceChildren()
    const name = contactName.value.trim()
    const email = contactEmail.value.trim()
    if (!name || !email) {
      contactError.append(h('span', {}, 'Enter a name and an email address.'))
      return
    }
    const restore = busy(contactSave, 'Saving…')
    try {
      if (editing) {
        const { contact } = await api<{ contact: Contact }>(
          `/api/v1/contacts/${encodeURIComponent(editing.id)}`,
          { method: 'PATCH', body: JSON.stringify({ name, email }) },
        )
        contacts = contacts.map((x) => (x.id === contact.id ? contact : x))
        toast('Contact saved')
      } else {
        const { contact } = await api<{ contact: Contact }>(
          '/api/v1/contacts',
          { method: 'POST', body: JSON.stringify({ name, email }) },
        )
        contacts = [...contacts, contact]
        toast('Contact added')
      }
      restore()
      resetContactForm()
      drawContacts()
    } catch (err) {
      restore()
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      contactError.replaceChildren(icon('alert'), h('span', {}, orgError(err)))
    }
  }
  const deleteContact = async (c: Contact) => {
    if (
      !(await confirmDialog(
        `Delete “${c.name}”?`,
        'The contact is removed from your address book.',
        'Delete contact',
      ))
    )
      return
    try {
      await api(`/api/v1/contacts/${encodeURIComponent(c.id)}`, {
        method: 'DELETE',
      })
      contacts = contacts.filter((x) => x.id !== c.id)
      if (editing?.id === c.id) resetContactForm()
      drawContacts()
      toast('Contact deleted')
    } catch (err) {
      toast(orgError(err))
    }
  }

  const renameFolder = (f: FolderInfo) =>
    promptDialog({
      title: 'Rename folder',
      label: 'Folder name',
      value: f.name,
      confirm: 'Rename',
      submit: async (v) => {
        try {
          await api(`${base}/folders/${encodeURIComponent(f.id)}`, {
            method: 'PATCH',
            body: JSON.stringify({ name: v }),
          })
          f.name = v.trim()
          drawFolders()
          drawFilters()
          return null
        } catch (err) {
          return orgError(err)
        }
      },
    })
  const deleteFolder = async (f: FolderInfo) => {
    if (
      !(await confirmDialog(
        `Delete “${f.name}”?`,
        'Only empty folders can be deleted. Messages are never deleted with a folder.',
        'Delete folder',
      ))
    )
      return
    try {
      await api(`${base}/folders/${encodeURIComponent(f.id)}`, {
        method: 'DELETE',
      })
      org.folders = org.folders.filter((x) => x.id !== f.id)
      drawFolders()
      toast('Folder deleted')
    } catch (err) {
      toast(orgError(err))
    }
  }
  const deleteLabel = async (l: string) => {
    if (
      !(await confirmDialog(
        `Delete label “${l}”?`,
        'The label is removed from every message. The messages themselves stay.',
        'Delete label',
      ))
    )
      return
    try {
      await api(`${base}/labels/${encodeURIComponent(l)}`, { method: 'DELETE' })
      org.labels = org.labels.filter((x) => x !== l)
      drawLabels()
      drawForm()
      toast('Label deleted')
    } catch (err) {
      toast(orgError(err))
    }
  }
  const deleteFilter = async (f: FilterRule) => {
    try {
      await api(`${base}/filters/${encodeURIComponent(f.id)}`, {
        method: 'DELETE',
      })
      filters = filters.filter((x) => x.id !== f.id)
      drawFilters()
      toast('Filter deleted')
    } catch (err) {
      toast(orgError(err))
    }
  }

  // Add-filter form.
  const select = (id: string, options: [string, string][]) =>
    h(
      'select',
      { id, className: 'org-select' },
      ...options.map(([v, l]) => h('option', { value: v }, l)),
    ) as HTMLSelectElement
  const field = select('f-field', FILTER_FIELDS)
  const value = h('input', {
    id: 'f-value',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'e.g. newsletter@shop.com',
  }) as HTMLInputElement
  const action = select('f-action', FILTER_ACTIONS)
  const target = h('select', {
    id: 'f-target',
    className: 'org-select',
  }) as HTMLSelectElement
  const targetRow = h(
    'div',
    { className: 'field' },
    h('label', { htmlFor: 'f-target' }, 'Target'),
    target,
  )
  const formError = h('div', { className: 'form-error', role: 'alert' })
  const add = h(
    'button',
    { type: 'submit', className: 'btn btn-primary' },
    icon('plus'),
    h('span', { className: 'btn-label' }, 'Add filter'),
  ) as HTMLButtonElement
  const drawForm = () => {
    const kind = action.value
    const opts: [string, string][] =
      kind === 'move'
        ? org.folders
            .filter(
              (f) =>
                f.role === 'archive' ||
                f.role === 'trash' ||
                f.role === 'custom',
            )
            .map((f) => [f.id, f.name])
        : kind === 'label'
          ? org.labels.map((l) => [l, l])
          : []
    const keep = target.value
    target.replaceChildren(
      ...opts.map(([v, l]) => h('option', { value: v }, l)),
    )
    if (opts.some(([v]) => v === keep)) target.value = keep
    targetRow.hidden = kind !== 'move' && kind !== 'label'
    ;(targetRow.querySelector('label') as HTMLLabelElement).textContent =
      kind === 'move' ? 'Folder' : 'Label'
    add.disabled = !targetRow.hidden && !opts.length
    formError.replaceChildren(
      ...(!targetRow.hidden && !opts.length
        ? [
            h(
              'span',
              {},
              kind === 'label'
                ? 'Create a label first.'
                : 'Create a folder first.',
            ),
          ]
        : []),
    )
  }
  action.onchange = drawForm
  value.oninput = () => value.removeAttribute('aria-invalid')
  const form = h(
    'form',
    { className: 'org-form' },
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'f-field' }, 'If'),
      field,
    ),
    h(
      'div',
      { className: 'field org-grow' },
      h('label', { htmlFor: 'f-value' }, 'Contains'),
      value,
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'f-action' }, 'Then'),
      action,
    ),
    targetRow,
    h('div', { className: 'org-submit' }, add),
    formError,
  )
  form.onsubmit = async (e) => {
    e.preventDefault()
    formError.replaceChildren()
    if (!value.value.trim()) {
      value.setAttribute('aria-invalid', 'true')
      value.focus()
      formError.append(h('span', {}, 'Enter the text to look for.'))
      return
    }
    const restore = busy(add, 'Saving…')
    try {
      const body = {
        field: field.value,
        value: value.value,
        action: action.value,
        target: targetRow.hidden ? null : target.value,
      }
      const { filter } = await api<{ filter: FilterRule }>(`${base}/filters`, {
        method: 'POST',
        body: JSON.stringify(body),
      })
      filters = [...filters, filter]
      value.value = ''
      restore()
      drawFilters()
      toast('Filter added')
    } catch (err) {
      restore()
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      formError.replaceChildren(icon('alert'), h('span', {}, orgError(err)))
    }
  }

  const section = (
    heading: string,
    text: string,
    list: HTMLElement,
    ...extra: HTMLElement[]
  ) =>
    h(
      'section',
      { className: 'org-section' },
      h('h2', {}, heading),
      h('p', { className: 'muted' }, text),
      list,
      ...extra,
    )

  // Signature: the sign-off the composer appends to new messages. The
  // editor has the same plain/rich modes as the composer; saving one
  // form derives the other on the server.
  const sigText = h('textarea', {
    className: 'sig-text',
    ariaLabel: 'Signature (plain text)',
    placeholder: 'Best regards,\nAda',
  }) as HTMLTextAreaElement
  const sigRich = makeRichEditor('', () => {
    sigStatus.textContent = ''
  })
  let sigHtmlMode = false
  const sigPlainBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-ghost btn-sm',
      'aria-pressed': 'true',
    },
    'Plain',
  ) as HTMLButtonElement
  const sigRichBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-ghost btn-sm',
      'aria-pressed': 'false',
    },
    'Rich',
  ) as HTMLButtonElement
  const setSigMode = (richMode: boolean) => {
    if (richMode === sigHtmlMode) return
    sigHtmlMode = richMode
    if (richMode) sigRich.setHtml(textToHtml(sigText.value))
    else sigText.value = htmlToText(sigRich.getHtml())
    sigText.hidden = richMode
    sigRich.wrap.hidden = !richMode
    sigPlainBtn.setAttribute('aria-pressed', String(!richMode))
    sigRichBtn.setAttribute('aria-pressed', String(richMode))
  }
  sigPlainBtn.onclick = () => setSigMode(false)
  sigRichBtn.onclick = () => setSigMode(true)
  sigRich.wrap.hidden = true
  const sigStatus = h('span', { className: 'compose-status' })
  const sigError = h('div', { className: 'form-error', role: 'alert' })
  const sigSave = h(
    'button',
    { type: 'button', className: 'btn btn-primary' },
    icon('plus'),
    h('span', { className: 'btn-label' }, 'Save signature'),
  ) as HTMLButtonElement
  sigSave.onclick = async () => {
    sigError.replaceChildren()
    const restore = busy(sigSave, 'Saving…')
    try {
      const saved = await api<Signature>(`${base}/signature`, {
        method: 'PUT',
        body: JSON.stringify(
          sigHtmlMode
            ? { text: '', html: sigRich.getHtml() }
            : { text: sigText.value, html: '' },
        ),
      })
      signatureCache.set(base, saved)
      sigText.value = saved.text
      sigRich.setHtml(saved.html)
      restore()
      sigStatus.textContent = 'Saved'
      toast('Signature saved')
    } catch (err) {
      restore()
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      sigError.replaceChildren(icon('alert'), h('span', {}, orgError(err)))
    }
  }
  const sigModeRow = h(
    'div',
    { className: 'compose-mode', role: 'group', ariaLabel: 'Signature format' },
    sigPlainBtn,
    sigRichBtn,
  )
  const sigBox = h(
    'div',
    { className: 'sig-editor' },
    sigModeRow,
    sigRich.wrap,
    sigText,
    sigError,
  )
  // ---------- Aliases ----------
  let aliases: MailAlias[] = []
  let aliasesAvailable = true
  const boxes = () => account?.boxes ?? []
  const aliasList = h('ul', { className: 'org-list' })
  const aliasLocal = h('input', {
    className: 'input',
    type: 'text',
    placeholder: 'name',
    autocomplete: 'off',
    'aria-label': 'Alias name',
  }) as HTMLInputElement
  const aliasMailbox = h('select', {
    className: 'input',
    'aria-label': 'Deliver into mailbox',
  }) as HTMLSelectElement
  const aliasHint = h(
    'p',
    { className: 'muted' },
    'Mail to the alias lands in the selected mailbox.',
  )
  const aliasAdd = btn(
    'btn btn-primary btn-sm',
    'Add alias',
    'plus',
  ) as HTMLButtonElement
  const aliasForm = h(
    'div',
    { className: 'org-form-row' },
    aliasLocal,
    h('span', { className: 'muted' }, '@'),
    aliasMailbox,
    aliasAdd,
  )
  const aliasSection = section(
    'Aliases',
    'Extra addresses on your own domains that deliver into one of your mailboxes.',
    aliasList,
    aliasForm,
    aliasHint,
  )
  const drawAliases = () => {
    aliasForm.style.display = aliasesAvailable ? '' : 'none'
    aliasHint.style.display = aliasesAvailable ? '' : 'none'
    const keepMailbox = aliasMailbox.value
    aliasMailbox.replaceChildren(
      ...boxes().map((b) => h('option', { value: b.id }, b.email_address)),
    )
    if (keepMailbox && boxes().some((b) => b.id === keepMailbox))
      aliasMailbox.value = keepMailbox
    if (!aliasesAvailable) {
      aliasList.replaceChildren(
        h(
          'li',
          { className: 'muted' },
          'Alias management is not configured on this server.',
        ),
      )
      return
    }
    const rows: Node[] = aliases.map((a) => {
      const mb = boxes().find((b) => b.id === a.mailbox_id)
      const del = btn(
        'btn btn-ghost btn-sm danger',
        'Delete',
        'trash',
      ) as HTMLButtonElement
      del.addEventListener('click', async () => {
        if (
          !(await confirmDialog(
            'Delete alias',
            `Delete ${a.address}? This alias's route is removed. If the domain has a catch-all enabled, mail to it may still be delivered to the catch-all mailbox.`,
            'Delete alias',
          ))
        )
          return
        const restore = busy(del, 'Deleting…')
        try {
          await api(`/api/v1/aliases/${a.id}`, { method: 'DELETE' })
          toast('Alias deleted')
          await loadAliases()
        } catch (err) {
          toast(orgError(err))
        } finally {
          restore()
        }
      })
      return h(
        'li',
        { className: 'org-item' },
        h('span', { className: 'org-item-title' }, a.address),
        h('span', { className: 'muted' }, mb ? `→ ${mb.email_address}` : ''),
        del,
      )
    })
    if (rows.length === 0)
      rows.push(h('li', { className: 'muted' }, 'No aliases yet.'))
    aliasList.replaceChildren(...rows)
  }
  const loadAliases = async () => {
    try {
      const res = await api<{ aliases: MailAlias[] }>('/api/v1/aliases')
      aliases = res.aliases
      aliasesAvailable = true
    } catch (err) {
      const status = (err as HttpError).status
      if (status === 401) throw err
      if (status === 503 || status === 404) {
        aliases = []
        aliasesAvailable = false
      } else toast(orgError(err))
    }
    drawAliases()
  }
  aliasAdd.addEventListener('click', async () => {
    const local = aliasLocal.value.trim()
    const mb = boxes().find((b) => b.id === aliasMailbox.value)
    if (!local || !mb) return
    const domain = mb.email_address.split('@')[1]
    const restore = busy(aliasAdd, 'Adding…')
    try {
      await api('/api/v1/aliases', {
        method: 'POST',
        body: JSON.stringify({
          address: `${local}@${domain}`,
          mailbox_id: mb.id,
        }),
      })
      aliasLocal.value = ''
      toast('Alias added')
      await loadAliases()
    } catch (err) {
      toast(orgError(err))
    } finally {
      restore()
    }
  })

  // ---------- Catch-all ----------
  const catchAlls = new Map<string, CatchAll>()
  let catchAllAvailable = true
  // Domains whose catch-all endpoint 404s: the domain is missing on the
  // server, not the feature as a whole. Domains listed by GET /api/v1/domains.
  const catchAllMissing = new Set<string>()
  let catchAllDomains: string[] = []
  // Domains with a Set/Disable PUT in flight: a second click is ignored and
  // both buttons stay disabled until the request settles, so an older
  // response cannot overwrite newer state.
  const catchAllPending = new Set<string>()
  // Unsaved target picks, keyed by domain: a redraw (after another
  // domain's Set/Disable, or a failed load) rebuilds every row from
  // the saved target only, which would silently discard a pick the
  // user made but has not Set yet. Drafts are reapplied on redraw
  // and cleared when their domain's Set succeeds.
  const catchAllDrafts = new Map<string, string>()
  // Generation counter for catch-all state: bumped on every
  // successful Set/Disable. A load that started before the bump
  // must not apply its snapshot afterwards — the Set/Disable
  // already wrote newer state, and the load's response predates
  // it. A stale load schedules one fresh load after it settles
  // instead of overwriting.
  let catchAllSeq = 0
  let catchAllStaleReload = false
  // Domains whose catch-all could not be read (the batch load failed
  // for a reason other than 401/503): their state is unknown, never
  // Off, and the row offers a retry instead of a wrong state.
  const catchAllFailed = new Set<string>()
  const catchAllList = h('ul', { className: 'org-list' })
  const catchAllSection = section(
    'Catch-all',
    'Any address on a domain with no mailbox or alias of its own lands in one mailbox. Only enable this on a domain you control: it catches typos, spam, and anything else sent to the domain.',
    catchAllList,
  )
  // Disables a domain's catch-all (PUT target null). Disabling needs
  // no target address, so it works even for a domain with no mailbox
  // on it, where no target can be offered. (The Set path below lives
  // in putCatchAll because it also drives the target select.)
  const disableCatchAll = async (domain: string, offBtn: HTMLButtonElement) => {
    if (catchAllPending.has(domain)) return
    catchAllPending.add(domain)
    offBtn.disabled = true
    const restore = busy(offBtn, 'Saving…')
    let ok = false
    try {
      const res = await api<CatchAll>(
        `/api/v1/domains/${encodeURIComponent(domain)}/catch-all`,
        { method: 'PUT', body: JSON.stringify({ target_address: null }) },
      )
      ok = true
      catchAlls.set(domain, res)
      catchAllSeq++
      toast(`Catch-all for ${domain} disabled`)
      // The pending key comes off before the redraw: the new row is
      // built from it, and a key still present would leave the live
      // buttons disabled with nothing left to re-enable them.
      catchAllPending.delete(domain)
      drawCatchAll()
    } catch (err) {
      toast(orgError(err))
    } finally {
      catchAllPending.delete(domain)
      restore()
      // On failure no redraw happened, so rebuild the row from the
      // current state: a concurrent redraw may have detached this
      // button, and the live row would otherwise stay disabled with
      // no way to retry.
      if (!ok) drawCatchAll()
    }
  }
  const drawCatchAll = () => {
    if (!catchAllAvailable) {
      catchAllList.replaceChildren(
        h(
          'li',
          { className: 'muted' },
          'Catch-all is not configured on this server.',
        ),
      )
      return
    }
    if (catchAllDomains.length === 0) {
      catchAllList.replaceChildren(
        h('li', { className: 'muted' }, 'No domains yet.'),
      )
      return
    }
    catchAllList.replaceChildren(
      ...catchAllDomains.map((domain) => {
        if (catchAllMissing.has(domain)) {
          return h(
            'li',
            { className: 'org-item' },
            h('span', { className: 'org-item-title' }, domain),
            h('span', { className: 'muted' }, 'Not on this server.'),
          )
        }
        if (catchAllFailed.has(domain)) {
          const retryBtn = btn(
            'btn btn-ghost btn-sm',
            'Retry',
            'refresh',
          ) as HTMLButtonElement
          retryBtn.addEventListener('click', () => {
            // Disabled until the load settles: a second click while a
            // batch load is running would start a concurrent load whose
            // completion overwrites shared state out of order. The
            // redraw at the end of the load replaces this button, so
            // there is nothing to re-enable.
            retryBtn.disabled = true
            // The promise is caught, not discarded: loadCatchAll
            // rethrows 401, and an unhandled rejection would leave the
            // user on a dead session instead of sending them to login.
            loadCatchAll().catch((err) => {
              if ((err as HttpError).status === 401) {
                account = null
                void renderLogin()
              }
            })
          })
          return h(
            'li',
            { className: 'org-item' },
            h('span', { className: 'org-item-title' }, domain),
            h('span', { className: 'muted' }, "Couldn't load catch-all."),
            retryBtn,
          )
        }
        const state = catchAlls.get(domain)
        const targets = boxes().filter((b) =>
          b.email_address.toLowerCase().endsWith(`@${domain}`),
        )
        if (targets.length === 0) {
          // No mailbox on this domain, so there is no target the server
          // would accept: PUT rejects a target address on another
          // domain, so a picker over the admin's other mailboxes would
          // only fail. Offer what the API does allow instead: disabling
          // a catch-all that is already set, and an honest pointer to
          // link a mailbox on this domain first. Enabling with a
          // mailbox from another domain needs a backend decision to
          // relax that same-domain validation.
          if (!state?.enabled) {
            return h(
              'li',
              { className: 'org-item' },
              h('span', { className: 'org-item-title' }, domain),
              h(
                'span',
                { className: 'muted' },
                'Catch-all needs a mailbox on this domain as its target. Link a mailbox on this domain first, then pick it here.',
              ),
            )
          }
          const offBtn = btn(
            'btn btn-ghost btn-sm',
            'Disable',
            'x',
          ) as HTMLButtonElement
          offBtn.disabled = catchAllPending.has(domain)
          offBtn.addEventListener('click', () => {
            void disableCatchAll(domain, offBtn)
          })
          return h(
            'li',
            { className: 'org-item' },
            h('span', { className: 'org-item-title' }, domain),
            h('span', { className: 'muted' }, `→ ${state.target_address}`),
            offBtn,
          )
        }
        const sel = h('select', {
          className: 'input',
          'aria-label': `Catch-all target for ${domain}`,
        }) as HTMLSelectElement
        // A pick the user made but has not Set yet survives redraws:
        // without the draft it would silently revert to the saved
        // target (or the first mailbox) whenever another domain's
        // update rebuilds the rows.
        const draft = catchAllDrafts.get(domain)
        const picked =
          draft && targets.some((t) => t.email_address === draft)
            ? draft
            : state?.target_address
        sel.replaceChildren(
          ...targets.map((t) =>
            h(
              'option',
              { value: t.email_address, selected: picked === t.email_address },
              t.email_address,
            ),
          ),
        )
        sel.addEventListener('change', () => {
          catchAllDrafts.set(domain, sel.value)
        })
        const setBtn = btn(
          'btn btn-primary btn-sm',
          'Set',
          'check',
        ) as HTMLButtonElement
        const offBtn = btn(
          'btn btn-ghost btn-sm',
          'Disable',
          'x',
        ) as HTMLButtonElement
        const pending = catchAllPending.has(domain)
        setBtn.disabled = pending
        offBtn.disabled = pending || !state?.enabled
        const putCatchAll = async (
          clicked: HTMLButtonElement,
          target: string | null,
        ) => {
          if (catchAllPending.has(domain)) return
          catchAllPending.add(domain)
          setBtn.disabled = true
          offBtn.disabled = true
          const restore = busy(clicked, 'Saving…')
          let ok = false
          try {
            const res = await api<CatchAll>(
              `/api/v1/domains/${encodeURIComponent(domain)}/catch-all`,
              {
                method: 'PUT',
                body: JSON.stringify({ target_address: target }),
              },
            )
            ok = true
            catchAlls.set(domain, res)
            catchAllSeq++
            // A Set just saved this pick, so it is no longer a draft —
            // but only if the draft still holds this target. The user
            // may have picked a different mailbox while the PUT was in
            // flight, and that newer pick must survive the redraw.
            // A Disable leaves the draft alone: the pick is still the
            // user's choice for a later Set.
            if (target !== null && catchAllDrafts.get(domain) === target)
              catchAllDrafts.delete(domain)
            toast(
              target === null
                ? `Catch-all for ${domain} disabled`
                : `Catch-all for ${domain} set`,
            )
            // The pending key comes off before the redraw: the new row
            // is built from it, and a key still present would leave
            // the live buttons disabled with nothing left to
            // re-enable them.
            catchAllPending.delete(domain)
            drawCatchAll()
          } catch (err) {
            toast(orgError(err))
          } finally {
            catchAllPending.delete(domain)
            restore()
            // On failure no redraw happened, so rebuild the row from
            // the current state: a concurrent redraw may have detached
            // these buttons, and the live row would otherwise stay
            // disabled with no way to retry.
            if (!ok) drawCatchAll()
          }
        }
        setBtn.addEventListener('click', () => {
          void putCatchAll(setBtn, sel.value)
        })
        offBtn.addEventListener('click', () => {
          void putCatchAll(offBtn, null)
        })
        return h(
          'li',
          { className: 'org-item' },
          h('span', { className: 'org-item-title' }, domain),
          h(
            'span',
            { className: 'muted' },
            state?.enabled ? `→ ${state.target_address}` : 'Off',
          ),
          sel,
          setBtn,
          offBtn,
        )
      }),
    )
  }
  // Domain list for the catch-all section. GET /api/v1/domains returns all
  // server domains for admins and the user's own mailbox domains otherwise.
  // Against an older server without the endpoint, fall back to the domains
  // of the current user's mailboxes.
  const loadDomains = async () => {
    try {
      const res = await api<{ domains: { name: string }[] }>('/api/v1/domains')
      catchAllDomains = res.domains.map((d) => d.name.toLowerCase()).sort()
    } catch (err) {
      const status = (err as HttpError).status
      if (status === 401) throw err
      if (status === 503) {
        catchAlls.clear()
        catchAllMissing.clear()
        catchAllAvailable = false
        catchAllDomains = []
      } else {
        if (status !== 404) toast(orgError(err))
        catchAllDomains = [
          ...new Set(
            boxes().map((b) => b.email_address.split('@')[1].toLowerCase()),
          ),
        ].sort()
      }
    }
  }
  // Per-domain reads, used only when the batch endpoint 404s: a 404
  // from the batch endpoint only proves the endpoint is missing (an
  // older server), not the domains. Each domain is read on its own —
  // four concurrent workers, outcomes applied in domain order — so a
  // per-domain 404 genuinely means that domain is missing, while
  // any other failure marks the domain failed instead of a wrong Off.
  // `seq` is the generation the calling load started at: if a
  // Set/Disable landed while these reads were in flight, the
  // outcomes are stale and must not overwrite that newer state.
  const loadCatchAllPerDomain = async (seq: number) => {
    const CONCURRENCY = 4
    const outcomes: { res?: CatchAll; err?: unknown }[] = new Array(
      catchAllDomains.length,
    )
    let next = 0
    let stopped = false
    const workers = Array.from(
      { length: Math.min(CONCURRENCY, catchAllDomains.length) },
      async () => {
        while (!stopped) {
          const i = next++
          if (i >= catchAllDomains.length) return
          const domain = catchAllDomains[i]
          try {
            outcomes[i] = {
              res: await api<CatchAll>(
                `/api/v1/domains/${encodeURIComponent(domain)}/catch-all`,
              ),
            }
          } catch (err) {
            outcomes[i] = { err }
            const status = (err as HttpError).status
            if (status === 401 || status === 503) stopped = true
          }
        }
      },
    )
    await Promise.all(workers)
    // A 401 still goes to the caller's sign-in recovery even when
    // the snapshot is stale: the session is dead either way.
    const authFailure = outcomes.find(
      (o) => o?.err && (o.err as HttpError).status === 401,
    )
    if (authFailure?.err) throw authFailure.err
    if (seq !== catchAllSeq) {
      catchAllStaleReload = true
      return
    }
    catchAlls.clear()
    catchAllMissing.clear()
    catchAllFailed.clear()
    for (let i = 0; i < catchAllDomains.length; i++) {
      const outcome = outcomes[i]
      if (!outcome) continue
      const domain = catchAllDomains[i]
      if (outcome.res) {
        catchAlls.set(domain, outcome.res)
        continue
      }
      const status = (outcome.err as HttpError).status
      if (status === 401) throw outcome.err
      if (status === 503) {
        catchAlls.clear()
        catchAllMissing.clear()
        catchAllFailed.clear()
        catchAllAvailable = false
        break
      }
      if (status === 404) {
        catchAllMissing.add(domain)
        continue
      }
      toast(orgError(outcome.err))
      catchAllFailed.add(domain)
    }
  }
  // The batch load in flight, if any: a retry clicked while a load
  // is running reuses it instead of starting a second batch load,
  // so two completions cannot overwrite shared state out of order.
  let catchAllInFlight: Promise<void> | null = null
  const loadCatchAll = (): Promise<void> => {
    if (catchAllInFlight) return catchAllInFlight
    const run = (async () => {
      // Generation at load start: a Set/Disable after this point
      // makes the snapshot below stale (see catchAllSeq above).
      const seq = catchAllSeq
      const stale = () => seq !== catchAllSeq
      // One request for every domain, backed by a single domain-catalog
      // read on the server (GET /api/v1/domains/catch-all). The old loop
      // GETed each domain in turn — four concurrent workers, still one
      // whole-catalog read per domain under `organize_lock` — and applied
      // the results in domain order, so a 503 on an early domain could
      // swallow a 401 on a later one, and a failed domain silently
      // rendered Off. A failed batch load leaves the previous state
      // alone and marks every domain failed, so the rows offer a retry
      // instead of a wrong Off. A 404 means an older server without the
      // endpoint, so the per-domain GETs run instead (see
      // loadCatchAllPerDomain): a per-domain 404 genuinely means that
      // domain is missing.
      try {
        const res = await api<{
          catch_alls: CatchAll[]
          missing: { name: string }[]
        }>('/api/v1/domains/catch-all')
        if (stale()) {
          // A Set/Disable landed while this load was in flight: its
          // own state update is newer than this snapshot. Skip
          // applying and reload once after settling instead.
          catchAllStaleReload = true
        } else {
          catchAlls.clear()
          catchAllMissing.clear()
          catchAllFailed.clear()
          // The batch enumerates every domain the caller may manage,
          // so it is the authority on which domains to display: a
          // domain outside the fallback list (an admin domain with a
          // catch-all but no mailbox) would otherwise be stored but
          // never drawn.
          catchAllDomains = [
            ...new Set([
              ...res.catch_alls.map((c) => c.domain.toLowerCase()),
              ...res.missing.map((m) => m.name.toLowerCase()),
            ]),
          ].sort()
          for (const c of res.catch_alls)
            catchAlls.set(c.domain.toLowerCase(), c)
          for (const m of res.missing) catchAllMissing.add(m.name.toLowerCase())
        }
      } catch (err) {
        const status = (err as HttpError).status
        if (status === 401) throw err
        if (status === 503) {
          if (stale()) catchAllStaleReload = true
          else {
            catchAlls.clear()
            catchAllMissing.clear()
            catchAllFailed.clear()
            catchAllAvailable = false
          }
        } else if (status === 404) {
          await loadCatchAllPerDomain(seq)
        } else {
          if (stale()) catchAllStaleReload = true
          else {
            toast(orgError(err))
            for (const domain of catchAllDomains) catchAllFailed.add(domain)
          }
        }
      }
      drawCatchAll()
    })()
    catchAllInFlight = run
    // Cleared on settle so a later retry starts a fresh load. Both
    // outcomes are observed here, so this derived promise never
    // rejects and the callers still see the original outcome. A load
    // that went stale reloads once here so a Retry click is not
    // wasted on a snapshot that was skipped; the reload's own 401
    // goes through the same sign-in recovery as a Retry.
    const settle = () => {
      if (catchAllInFlight === run) catchAllInFlight = null
      if (catchAllStaleReload) {
        catchAllStaleReload = false
        void loadCatchAll().catch((err) => {
          if ((err as HttpError).status === 401) {
            account = null
            void renderLogin()
          }
        })
      }
    }
    void run.then(settle, settle)
    return run
  }

  // Security: TOTP two-factor for this account. The secret and the
  // recovery codes are shown once by the server and never again.
  // Passkeys are not available yet; the row below says so plainly
  // instead of hiding the gap.
  type SecurityState = {
    totp_enabled: boolean
    totp_pending: boolean
    recovery_codes_remaining: number
    passkey_enabled: boolean
  }
  const securityBody = h('div', { className: 'org-security' })
  const securityError = h('div', { className: 'form-error', role: 'alert' })
  const securityErrors: Record<string, string> = {
    invalid_credentials: 'That password is not correct.',
    totp_invalid:
      'That code is not correct. Check the time on your authenticator and try again.',
    totp_already_enabled: 'Two-factor authentication is already on.',
    totp_not_enabled: 'Two-factor authentication is not on.',
    totp_not_pending: 'Start setup again, then confirm with a fresh code.',
    totp_enroll_expired:
      'That setup expired. Start setup again to get a new secret.',
    too_many_attempts: 'Too many attempts. Try again in 15 minutes.',
    invalid_request: 'Enter your password, then try again.',
  }
  const securityFail = (err: unknown) => {
    if (
      (err as HttpError).status === 401 &&
      (err as HttpError).code === 'unauthorized'
    ) {
      account = null
      void renderLogin()
      return
    }
    securityError.replaceChildren(
      icon('alert'),
      h(
        'span',
        {},
        securityErrors[(err as HttpError).code] ??
          'Something went wrong. Try again.',
      ),
    )
  }
  const copyRow = (label: string, value: string) => {
    const input = h('input', {
      className: 'input',
      type: 'text',
      readonly: true,
      value,
      autocomplete: 'off',
      spellcheck: false,
      'aria-label': label,
    }) as HTMLInputElement
    input.onclick = () => input.select()
    return h(
      'div',
      { className: 'org-form-row' },
      input,
      btn('btn btn-ghost btn-sm', 'Copy', 'copy', {
        onclick: async () => {
          try {
            await navigator.clipboard.writeText(value)
            toast('Copied.')
          } catch {
            toast('Copy failed. Select the text and copy it by hand.')
          }
        },
      }),
    )
  }
  const drawSecurity = (state: SecurityState) => {
    securityError.replaceChildren()
    const passkeyRow = h(
      'p',
      { className: 'muted' },
      'Passkeys are not available yet. Use an authenticator app for now.',
    )
    if (state.totp_enabled) {
      const password = h('input', {
        className: 'input',
        type: 'password',
        autocomplete: 'current-password',
        'aria-label': 'Your password',
      }) as HTMLInputElement
      const code = h('input', {
        className: 'input',
        type: 'text',
        autocomplete: 'one-time-code',
        inputMode: 'numeric',
        spellcheck: false,
        placeholder: '123456',
        'aria-label': 'Authentication code',
      }) as HTMLInputElement
      const off = btn(
        'btn btn-secondary btn-sm',
        'Turn off two-factor',
        'shield',
      ) as HTMLButtonElement
      off.onclick = async () => {
        if (
          !(await confirmDialog(
            'Turn off two-factor authentication?',
            'Sign-in will need only your password again. Your recovery codes stop working.',
            'Turn off',
          ))
        )
          return
        const restore = busy(off, 'Turning off...')
        try {
          await api('/api/v1/account/security/totp/disable', {
            method: 'POST',
            body: JSON.stringify({
              password: password.value,
              code: code.value.trim(),
            }),
          })
          toast('Two-factor authentication is off')
          await loadSecurity()
          await loadImportJobs()
        } catch (err) {
          restore()
          securityFail(err)
        }
      }
      securityBody.replaceChildren(
        h(
          'p',
          {},
          `Two-factor authentication is on. ${state.recovery_codes_remaining} recovery codes left.`,
        ),
        h(
          'p',
          { className: 'muted' },
          'To turn it off, enter your password and a current code. A recovery code works here too.',
        ),
        h('div', { className: 'org-form-row' }, password, code, off),
        passkeyRow,
        securityError,
      )
      return
    }
    const password = h('input', {
      className: 'input',
      type: 'password',
      autocomplete: 'current-password',
      'aria-label': 'Your password',
    }) as HTMLInputElement
    const setup = btn(
      'btn btn-primary btn-sm',
      'Set up two-factor',
      'shield',
    ) as HTMLButtonElement
    const setupBox = h('div', { className: 'org-security-setup' })
    setup.onclick = async () => {
      const restore = busy(setup, 'Starting...')
      try {
        const r = await api<{
          secret: string
          otpauth_url: string
          expires_at: string
        }>('/api/v1/account/security/totp/enroll', {
          method: 'POST',
          body: JSON.stringify({ password: password.value }),
        })
        restore()
        password.value = ''
        const code = h('input', {
          className: 'input',
          type: 'text',
          autocomplete: 'one-time-code',
          inputMode: 'numeric',
          spellcheck: false,
          placeholder: '123456',
          'aria-label': 'Authentication code',
        }) as HTMLInputElement
        const confirmBtn = btn(
          'btn btn-primary btn-sm',
          'Confirm and turn on',
          'check',
        ) as HTMLButtonElement
        confirmBtn.onclick = async () => {
          const restoreConfirm = busy(confirmBtn, 'Confirming...')
          try {
            const done = await api<{ recovery_codes: string[] }>(
              '/api/v1/account/security/totp/confirm',
              {
                method: 'POST',
                body: JSON.stringify({ code: code.value.trim() }),
              },
            )
            setupBox.replaceChildren(
              h(
                'p',
                {},
                'Two-factor authentication is on. Save these recovery codes now. Each code works once. They are not shown again.',
              ),
              h(
                'ul',
                { className: 'org-list' },
                ...done.recovery_codes.map((c) =>
                  h(
                    'li',
                    { className: 'org-row' },
                    h('span', { className: 'org-name' }, c),
                  ),
                ),
              ),
              btn('btn btn-secondary btn-sm', 'I saved them', undefined, {
                onclick: () => {
                  void loadSecurity()
                },
              }),
            )
            toast('Two-factor authentication is on')
          } catch (err) {
            restoreConfirm()
            securityFail(err)
          }
        }
        setupBox.replaceChildren(
          h(
            'p',
            {},
            'Add this secret to your authenticator app. It is shown once. Setup expires in 10 minutes.',
          ),
          copyRow('Two-factor secret', r.secret),
          h(
            'p',
            { className: 'muted' },
            'Or paste this setup link into the app:',
          ),
          copyRow('Two-factor setup link', r.otpauth_url),
          h(
            'p',
            { className: 'muted' },
            'Then enter the 6-digit code the app shows.',
          ),
          h('div', { className: 'org-form-row' }, code, confirmBtn),
        )
        code.focus()
      } catch (err) {
        restore()
        securityFail(err)
      }
    }
    securityBody.replaceChildren(
      h(
        'p',
        {},
        'Two-factor authentication is off. Turn it on to ask for a code from an authenticator app at sign-in, after your password.',
      ),
      h(
        'p',
        { className: 'muted' },
        'Enter your password to start setup. You also get recovery codes for a lost phone.',
      ),
      h('div', { className: 'org-form-row' }, password, setup),
      setupBox,
      passkeyRow,
      securityError,
    )
  }
  const loadSecurity = async () => {
    try {
      drawSecurity(await api<SecurityState>('/api/v1/account/security'))
    } catch (err) {
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      securityBody.replaceChildren(
        errorState('Security settings could not load.', () => {
          void loadSecurity()
        }),
      )
    }
  }
  const securitySection = section(
    'Security',
    'Protect sign-in to this account with a second factor.',
    securityBody,
  )

  // Agent access: scoped keys an AI agent uses to read one personal
  // mailbox. The agent API has no send and no delete route, so a key
  // can never send or delete mail, whatever scopes it holds. The
  // token is shown once at create/rotate; the server keeps a hash.
  const agentBody = h('div', { className: 'agent-body' })
  const agentList = h('ul', { className: 'org-list' })
  const agentTokenPanel = h('div', {
    className: 'agent-panel agent-token',
    hidden: true,
  })
  const agentRotatePanel = h('div', {
    className: 'agent-panel',
    hidden: true,
  })
  const agentLogPanel = h('div', { className: 'agent-panel', hidden: true })
  let agentKeys: AgentKey[] = []
  const agentFail = (err: unknown, target?: HTMLElement) => {
    if (
      (err as HttpError).status === 401 &&
      (err as HttpError).code === 'unauthorized'
    ) {
      account = null
      void renderLogin()
      return
    }
    const text = agentKeyErrorText((err as HttpError).code)
    if (target)
      target.replaceChildren(icon('alert'), h('span', {}, text))
    else toast(text)
  }
  const copyText = async (value: string, done: string) => {
    try {
      await navigator.clipboard.writeText(value)
      toast(done)
    } catch {
      toast('Copy failed. Select the text and copy it by hand.')
    }
  }
  // Shown once panel for a fresh token (create or rotate). Done
  // clears the token out of the page. The MCP example carries the
  // IRIS_AGENT_KEY name with a placeholder, never the real key.
  const showAgentToken = (token: string, note: string | null) => {
    const input = h('input', {
      className: 'agent-token-input',
      type: 'text',
      readonly: true,
      value: token,
      autocomplete: 'off',
      spellcheck: false,
      'aria-label': 'New agent key',
    }) as HTMLInputElement
    input.onclick = () => input.select()
    const example = mcpConfigExample(location.origin)
    agentTokenPanel.replaceChildren(
      h('h3', {}, 'Copy your agent key now'),
      h(
        'p',
        {},
        'This key is shown once. IRIS stores only a hash, so it cannot be shown again. Treat it like a password.',
      ),
      ...(note ? [h('p', { className: 'muted' }, note)] : []),
      h(
        'div',
        { className: 'agent-token-row' },
        input,
        btn('btn btn-secondary btn-sm', 'Copy key', 'copy', {
          onclick: () => void copyText(token, 'Agent key copied.'),
        }),
      ),
      h(
        'p',
        { className: 'muted' },
        'Use it with iris-mcp. Put the key in the IRIS_AGENT_KEY environment variable, never in a command line argument and never in a repo.',
      ),
      h('pre', { className: 'agent-code' }, example),
      h(
        'div',
        { className: 'agent-panel-actions' },
        btn('btn btn-ghost btn-sm', 'Copy config example', 'copy', {
          onclick: () => void copyText(example, 'Config example copied.'),
        }),
        btn('btn btn-primary btn-sm', 'Done, I saved it', 'check', {
          onclick: () => {
            input.value = ''
            agentTokenPanel.replaceChildren()
            agentTokenPanel.hidden = true
          },
        }),
      ),
    )
    agentTokenPanel.hidden = false
    agentTokenPanel.scrollIntoView({ block: 'nearest' })
    input.focus()
    input.select()
  }
  let agentLogSeq = 0
  const openAgentLog = async (key: AgentKey) => {
    const seq = ++agentLogSeq
    agentLogPanel.hidden = false
    agentLogPanel.replaceChildren(
      h('h3', {}, `Log for ${key.name}`),
      h('p', { className: 'muted' }, 'Loading log…'),
    )
    agentLogPanel.scrollIntoView({ block: 'nearest' })
    try {
      const { events } = await api<{ events: AgentKeyEvent[] }>(
        `/api/v1/agent-keys/${encodeURIComponent(key.key_id)}/log`,
      )
      if (seq !== agentLogSeq) return
      const rows = events.map((ev) => {
        const parts = [
          agentEventLabel(ev.event),
          ...(ev.endpoint ? [ev.endpoint] : []),
          ...(ev.scope ? [agentScopeLabel(ev.scope)] : []),
          ev.status,
          ...(ev.result_count != null
            ? [`${ev.result_count} result${ev.result_count === 1 ? '' : 's'}`]
            : []),
        ]
        return h(
          'li',
          { className: 'org-row agent-log-row' },
          h('span', { className: 'agent-log-time muted' }, fmtDate(ev.created_at)),
          h('span', { className: 'org-name' }, parts.join(' · ')),
        )
      })
      agentLogPanel.replaceChildren(
        h('h3', {}, `Log for ${key.name}`),
        h(
          'p',
          { className: 'muted' },
          'Times, endpoints and result counts only. The log holds no message content.',
        ),
        rows.length
          ? h('ul', { className: 'org-list' }, ...rows)
          : h('p', { className: 'muted' }, 'No events yet.'),
        h(
          'div',
          { className: 'agent-panel-actions' },
          btn('btn btn-ghost btn-sm', 'Close log', 'close', {
            onclick: () => {
              agentLogPanel.replaceChildren()
              agentLogPanel.hidden = true
            },
          }),
        ),
      )
    } catch (err) {
      if (seq !== agentLogSeq) return
      agentLogPanel.replaceChildren(
        h('h3', {}, `Log for ${key.name}`),
        errorState(agentKeyErrorText((err as HttpError).code), () => {
          void openAgentLog(key)
        }),
      )
      if (
        (err as HttpError).status === 401 &&
        (err as HttpError).code === 'unauthorized'
      )
        agentFail(err)
    }
  }
  const openAgentRotate = (key: AgentKey) => {
    const killNow = h('input', {
      type: 'checkbox',
      'aria-label': 'Stop the old key now',
    }) as HTMLInputElement
    const rotateError = h('div', { className: 'form-error', role: 'alert' })
    const confirm = btn(
      'btn btn-primary btn-sm',
      'Rotate key',
      'refresh',
    ) as HTMLButtonElement
    const cancel = btn(
      'btn btn-ghost btn-sm',
      'Cancel',
    ) as HTMLButtonElement
    cancel.onclick = () => {
      agentRotatePanel.replaceChildren()
      agentRotatePanel.hidden = true
    }
    confirm.onclick = async () => {
      rotateError.replaceChildren()
      cancel.disabled = true
      const restore = busy(confirm, 'Rotating…')
      try {
        const res = await api<{
          key: AgentKey
          token: string
          grace_until: string | null
        }>(`/api/v1/agent-keys/${encodeURIComponent(key.key_id)}/rotate`, {
          method: 'POST',
          body: JSON.stringify({ kill_now: killNow.checked }),
        })
        agentRotatePanel.replaceChildren()
        agentRotatePanel.hidden = true
        toast('Agent key rotated')
        await loadAgentKeys()
        showAgentToken(
          res.token,
          res.grace_until
            ? `The old key keeps working until ${fmtDate(res.grace_until)}. Revoke it in the list above to stop it sooner.`
            : 'The old key stopped working now.',
        )
      } catch (err) {
        restore()
        cancel.disabled = false
        agentFail(err, rotateError)
      }
    }
    agentRotatePanel.replaceChildren(
      h('h3', {}, `Rotate "${key.name}"?`),
      h(
        'p',
        { className: 'muted' },
        'A new key with the same mailbox, scopes and limits replaces this one. The new key is shown once.',
      ),
      h(
        'label',
        { className: 'agent-check' },
        killNow,
        h(
          'span',
          {},
          h('strong', {}, 'Stop the old key now'),
          h(
            'span',
            { className: 'agent-check-hint muted' },
            'Unchecked, the old key keeps working for 24 hours while you update the agent.',
          ),
        ),
      ),
      rotateError,
      h(
        'div',
        { className: 'agent-panel-actions' },
        cancel,
        confirm,
      ),
    )
    agentRotatePanel.hidden = false
    agentRotatePanel.scrollIntoView({ block: 'nearest' })
    cancel.focus()
  }
  const revokeAgentKey = async (key: AgentKey, button: HTMLButtonElement) => {
    if (
      !(await confirmDialog(
        `Revoke "${key.name}"?`,
        `The agent stops working at once. Mail it already read stays read, and drafts it already made stay in Drafts. This cannot be undone.`,
        'Revoke key',
      ))
    )
      return
    const restore = busy(button, 'Revoking…')
    try {
      await api(
        `/api/v1/agent-keys/${encodeURIComponent(key.key_id)}/revoke`,
        { method: 'POST', body: '{}' },
      )
      toast('Agent key revoked')
      await loadAgentKeys()
    } catch (err) {
      restore()
      agentFail(err)
    }
  }
  const drawAgentKeys = () => {
    if (!agentKeys.length) {
      agentList.replaceChildren(
        empty('No agent keys yet. Create one below.'),
      )
      return
    }
    agentList.replaceChildren(
      ...agentKeys.map((key) => {
        const meta = [
          key.mailbox_email,
          key.scopes.map(agentScopeLabel).join(', '),
        ].join(' · ')
        const limits = [
          `Expires ${fmtDate(key.expires_at)}`,
          key.last_used_at
            ? `Last used ${fmtDate(key.last_used_at)}`
            : 'Never used',
          `Daily limit ${key.daily_limit}`,
          key.folder_allowlist?.length
            ? `Folders: ${key.folder_allowlist.join(', ')}`
            : 'All folders',
          ...(key.max_age_days
            ? [`Mail from the last ${key.max_age_days} days only`]
            : []),
          ...(key.status === 'grace' && key.grace_until
            ? [`Old key works until ${fmtDate(key.grace_until)}`]
            : []),
        ].join(' · ')
        const actions: HTMLElement[] = [
          btn('btn btn-ghost btn-sm', 'View log', 'eye', {
            onclick: () => void openAgentLog(key),
          }),
        ]
        if (key.status === 'active')
          actions.push(
            btn('btn btn-ghost btn-sm', 'Rotate', 'refresh', {
              onclick: () => openAgentRotate(key),
            }),
          )
        if (key.status === 'active' || key.status === 'grace') {
          const revoke = btn(
            'btn btn-ghost btn-sm danger',
            'Revoke',
            'trash',
          ) as HTMLButtonElement
          revoke.onclick = () => void revokeAgentKey(key, revoke)
          actions.push(revoke)
        }
        return h(
          'li',
          { className: 'org-row agent-key-row' },
          h(
            'div',
            { className: 'agent-key-main' },
            h(
              'div',
              { className: 'agent-key-title' },
              h('strong', {}, key.name),
              h('span', { className: 'muted mono' }, `ending ${key.last4}`),
              h(
                'span',
                { className: 'agent-status', 'data-status': key.status },
                agentKeyStatusLabel(key.status),
              ),
            ),
            h('div', { className: 'muted agent-key-meta' }, meta),
            h('div', { className: 'muted agent-key-meta' }, limits),
          ),
          h('span', { className: 'org-actions' }, ...actions),
        )
      }),
    )
  }
  const loadAgentKeys = async () => {
    try {
      const { keys } = await api<{ keys: AgentKey[] }>('/api/v1/agent-keys')
      agentKeys = keys
      drawAgentKeys()
    } catch (err) {
      if (
        (err as HttpError).status === 401 &&
        (err as HttpError).code === 'unauthorized'
      ) {
        account = null
        void renderLogin()
        return
      }
      agentList.replaceChildren(
        h(
          'li',
          {},
          errorState('Agent keys could not load.', () => {
            void loadAgentKeys()
          }),
        ),
      )
    }
  }
  // Create form. Only own, unlocked, personal mailboxes can hold a
  // key: the server seals that mailbox credential into the key, so
  // a locked or shared mailbox is refused there too.
  const agentEligibleBoxes = () =>
    boxes().filter((b) => b.kind !== 'shared' && b.unlocked)
  const agentName = h('input', {
    id: 'agent-name',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'e.g. Claude on my laptop',
  }) as HTMLInputElement
  const agentMailbox = h('select', {
    id: 'agent-mailbox',
    className: 'org-select',
  }) as HTMLSelectElement
  const agentMailboxHint = h('p', { className: 'field-hint' })
  const agentCheck = (
    value: string,
    label: string,
    hint: string,
    checked: boolean,
  ) => {
    const input = h('input', {
      type: 'checkbox',
      value,
      checked,
    }) as HTMLInputElement
    const row = h(
      'label',
      { className: 'agent-check' },
      input,
      h(
        'span',
        {},
        h('strong', {}, label),
        h('span', { className: 'agent-check-hint muted' }, hint),
      ),
    )
    return { row, input }
  }
  const agentScopeChecks = AGENT_SCOPE_OPTIONS.map((o) =>
    agentCheck(o.value, o.label, o.hint, o.defaultChecked),
  )
  const organizeWarning = h(
    'p',
    { className: 'agent-warning', role: 'alert', hidden: true },
    'Organize lets the agent change this mailbox: mark read or unread, star, add labels and move messages. It still cannot send or delete mail.',
  )
  const organizeCheck =
    agentScopeChecks[AGENT_SCOPE_OPTIONS.findIndex((o) => o.value === 'mail:organize')]
  organizeCheck.input.onchange = () => {
    organizeWarning.hidden = !organizeCheck.input.checked
  }
  const agentFolderChecks = AGENT_FOLDER_OPTIONS.map((o) =>
    agentCheck(o.value, o.label, '', false),
  )
  const agentExtraAllowlist = h('input', {
    id: 'agent-allowlist-extra',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'label:receipts, label:travel',
  }) as HTMLInputElement
  const agentMaxAge = select('agent-max-age', [
    ['', 'No limit'],
    ['30', 'Last 30 days'],
    ['90', 'Last 90 days'],
    ['365', 'Last 365 days'],
  ])
  const agentExpires = select('agent-expires', [
    ['30', '30 days'],
    ['90', '90 days'],
    ['365', '365 days'],
  ])
  agentExpires.value = '90'
  const agentDaily = h('input', {
    id: 'agent-daily',
    type: 'number',
    min: '1',
    max: '100000',
    value: '1000',
    inputMode: 'numeric',
    autocomplete: 'off',
  }) as HTMLInputElement
  const agentRate = h('input', {
    id: 'agent-rate',
    type: 'number',
    min: '1',
    max: '600',
    value: '60',
    inputMode: 'numeric',
    autocomplete: 'off',
  }) as HTMLInputElement
  const agentFormError = h('div', { className: 'form-error', role: 'alert' })
  const agentCreate = h(
    'button',
    { type: 'submit', className: 'btn btn-primary' },
    icon('plus'),
    h('span', { className: 'btn-label' }, 'Create agent key'),
  ) as HTMLButtonElement
  const drawAgentMailboxOptions = () => {
    const eligible = agentEligibleBoxes()
    const keep = agentMailbox.value
    agentMailbox.replaceChildren(
      ...eligible.map((b) => h('option', { value: b.id }, b.email_address)),
    )
    if (eligible.some((b) => b.id === keep)) agentMailbox.value = keep
    else if (eligible.some((b) => b.id === account?.mb))
      agentMailbox.value = account!.mb
    agentCreate.disabled = !eligible.length
    agentMailboxHint.textContent = eligible.length
      ? 'Only your unlocked personal mailboxes are listed. Shared mailboxes cannot have agent keys yet.'
      : 'No unlocked personal mailbox. Unlock a personal mailbox first (mailbox switcher, top of the mail view), then come back. Shared mailboxes cannot have agent keys yet.'
  }
  const agentForm = h(
    'form',
    { className: 'org-form agent-form' },
    h(
      'div',
      { className: 'field agent-span-2' },
      h('label', { htmlFor: 'agent-name' }, 'Key name'),
      agentName,
    ),
    h(
      'div',
      { className: 'field agent-span-2' },
      h('label', { htmlFor: 'agent-mailbox' }, 'Mailbox'),
      agentMailbox,
      agentMailboxHint,
    ),
    h(
      'fieldset',
      { className: 'agent-fieldset agent-span-2' },
      h('legend', {}, 'What the agent may do'),
      h(
        'div',
        { className: 'agent-checks' },
        ...agentScopeChecks.map((c) => c.row),
      ),
      organizeWarning,
    ),
    h(
      'fieldset',
      { className: 'agent-fieldset agent-span-2' },
      h('legend', {}, 'Folders the agent may see'),
      h(
        'p',
        { className: 'field-hint' },
        'Leave every folder unchecked to allow all folders. Check folders, or add labels below, to limit the agent to that mail only.',
      ),
      h(
        'div',
        { className: 'agent-checks agent-checks-folders' },
        ...agentFolderChecks.map((c) => c.row),
      ),
      h(
        'div',
        { className: 'field' },
        h(
          'label',
          { htmlFor: 'agent-allowlist-extra' },
          'Labels or folder ids (optional)',
        ),
        agentExtraAllowlist,
        h(
          'p',
          { className: 'field-hint' },
          'Comma separated. Use label:<name> for a label. If you add labels here, the agent sees only the checked folders and mail with these labels.',
        ),
      ),
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'agent-max-age' }, 'Mail age'),
      agentMaxAge,
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'agent-expires' }, 'Key expires in'),
      agentExpires,
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'agent-daily' }, 'Daily limit'),
      agentDaily,
      h(
        'p',
        { className: 'field-hint' },
        'Quota units per day. Reading one message costs 5. Listing or searching costs 1 plus 1 per 10 summaries returned. Checking the key itself is free.',
      ),
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'agent-rate' }, 'Limit per minute'),
      agentRate,
    ),
    h('div', { className: 'org-submit' }, agentCreate),
    agentFormError,
  )
  let agentCreating = false
  agentForm.onsubmit = async (e) => {
    e.preventDefault()
    if (agentCreating) return
    agentFormError.replaceChildren()
    const { payload, error } = buildCreateAgentKeyPayload({
      name: agentName.value,
      mailboxId: agentMailbox.value,
      scopes: agentScopeChecks
        .filter((c) => c.input.checked)
        .map((c) => c.input.value),
      checkedFolders: agentFolderChecks
        .filter((c) => c.input.checked)
        .map((c) => c.input.value),
      extraAllowlistText: agentExtraAllowlist.value,
      maxAgeDays: agentMaxAge.value ? Number(agentMaxAge.value) : null,
      expiresDays: Number(agentExpires.value),
      dailyLimit: Number(agentDaily.value),
      ratePerMinute: Number(agentRate.value),
    })
    if (error || !payload) {
      agentFormError.replaceChildren(
        icon('alert'),
        h('span', {}, error ?? 'Something went wrong. Try again.'),
      )
      return
    }
    agentCreating = true
    const restore = busy(agentCreate, 'Creating…')
    try {
      const res = await api<{ key: AgentKey; token: string }>(
        '/api/v1/agent-keys',
        { method: 'POST', body: JSON.stringify(payload) },
      )
      agentName.value = ''
      restore()
      toast('Agent key created')
      await loadAgentKeys()
      showAgentToken(res.token, null)
    } catch (err) {
      restore()
      agentFail(err, agentFormError)
    } finally {
      agentCreating = false
    }
  }
  agentList.replaceChildren(empty('Loading agent keys…'))
  drawAgentMailboxOptions()
  agentBody.replaceChildren(
    h('h3', {}, 'Your agent keys'),
    agentList,
    agentRotatePanel,
    agentLogPanel,
    h('h3', {}, 'Create a key'),
    agentForm,
    agentTokenPanel,
  )
  const agentSection = section(
    'Agent access',
    'Create a key for an AI agent to read one of your mailboxes. The agent cannot send mail and cannot delete mail: there is no send or delete path for agent keys, and the mail credential behind each key is limited to reading and organizing this mailbox, with no send permission at all. You pick what it may do, and you can revoke the key at any time; revoking destroys its mail credential.',
    agentBody,
  )

  // Import mail: copy a source IMAP mailbox into this mailbox.
  // The app password is sent once to start the job and is never
  // stored by IRIS; the field clears as soon as the job starts.
  const importBody = h('div', { className: 'org-import' })
  const importError = h('div', { className: 'form-error', role: 'alert' })
  const importJobsBox = h('div', { className: 'org-import-jobs' })
  const importFail = (err: unknown) => {
    if (
      (err as HttpError).status === 401 &&
      (err as HttpError).code === 'unauthorized'
    ) {
      account = null
      void renderLogin()
      return
    }
    importError.replaceChildren(
      icon('alert'),
      h('span', {}, importErrorText((err as HttpError).code)),
    )
  }
  const provider = select('imp-provider', [
    ['gmail', 'Gmail'],
    ['other', 'Other IMAP server'],
  ])
  const impHost = h('input', {
    id: 'imp-host',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'imap.example.com',
  }) as HTMLInputElement
  const impPort = h('input', {
    id: 'imp-port',
    type: 'number',
    autocomplete: 'off',
    min: '1',
    max: '65535',
  }) as HTMLInputElement
  const impTls = select('imp-tls', [
    ['implicit', 'SSL/TLS (port 993)'],
    ['starttls', 'STARTTLS (port 143)'],
  ])
  const impUser = h('input', {
    id: 'imp-user',
    type: 'text',
    autocomplete: 'off',
    spellcheck: false,
    placeholder: 'you@gmail.com',
  }) as HTMLInputElement
  const impPass = h('input', {
    id: 'imp-pass',
    type: 'password',
    autocomplete: 'off',
    placeholder: 'App password',
  }) as HTMLInputElement
  const gmailGuide = h(
    'div',
    { className: 'org-import-guide' },
    h(
      'p',
      {},
      'Gmail needs an app password. Your Google password will not work.',
    ),
    h(
      'ol',
      {},
      h('li', {}, 'Turn on 2-Step Verification in your Google Account.'),
      h(
        'li',
        {},
        'Open myaccount.google.com/apppasswords and create an app password named IRIS.',
      ),
      h(
        'li',
        {},
        'Paste the 16 character password here. Spaces do not matter.',
      ),
      h(
        'li',
        {},
        'You can delete the app password in Google after the import.',
      ),
    ),
    h(
      'p',
      { className: 'muted' },
      'All Mail and Starred are skipped, because their mail also lives in real folders. A message in several labels is copied once, into the first folder that holds it.',
    ),
  )
  const drawProvider = () => {
    const gmail = provider.value === 'gmail'
    gmailGuide.hidden = !gmail
    if (gmail) {
      impHost.value = GMAIL_PRESET.host
      impPort.value = String(GMAIL_PRESET.port)
      impTls.value = GMAIL_PRESET.tls
    }
    impHost.disabled = gmail
    impPort.disabled = gmail
    impTls.disabled = gmail
  }
  provider.onchange = drawProvider
  const importStart = h(
    'button',
    { type: 'submit', className: 'btn btn-primary' },
    icon('download'),
    h('span', { className: 'btn-label' }, 'Start import'),
  ) as HTMLButtonElement
  const importForm = h(
    'form',
    { className: 'org-form' },
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'imp-provider' }, 'Source'),
      provider,
    ),
    h(
      'div',
      { className: 'field org-grow' },
      h('label', { htmlFor: 'imp-host' }, 'IMAP host'),
      impHost,
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'imp-port' }, 'Port'),
      impPort,
    ),
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: 'imp-tls' }, 'Security'),
      impTls,
    ),
    h(
      'div',
      { className: 'field org-grow' },
      h('label', { htmlFor: 'imp-user' }, 'Username'),
      impUser,
    ),
    h(
      'div',
      { className: 'field org-grow' },
      h('label', { htmlFor: 'imp-pass' }, 'App password'),
      impPass,
    ),
    h('div', { className: 'org-submit' }, importStart),
    importError,
  )
  let importPoll: number | undefined
  const drawImportJobs = (jobs: ImportJob[]) => {
    if (!jobs.length) {
      importJobsBox.replaceChildren(
        h('p', { className: 'muted' }, 'No imports yet.'),
      )
      return
    }
    importJobsBox.replaceChildren(
      ...jobs.map((job) => {
        const bar = h(
          'div',
          {
            className: 'org-import-bar',
            role: 'progressbar',
            'aria-valuemin': '0',
            'aria-valuemax': '100',
            'aria-valuenow': String(importProgressPercent(job)),
            'aria-label': 'Import progress',
          },
          h('div', { className: 'org-import-fill' }),
        )
        ;(bar.firstChild as HTMLElement).style.width =
          `${importProgressPercent(job)}%`
        const folderRows = job.folders.map((f) =>
          h(
            'li',
            { className: 'org-row' },
            icon('folder', 'icon icon-sm'),
            h(
              'span',
              { className: 'org-name' },
              f.status === 'skipped'
                ? `${f.source_name} (skipped view)`
                : `${f.source_name} to ${f.target_name}: ${f.imported} imported, ${f.skipped} skipped, ${f.failed} failed of ${f.total}`,
            ),
          ),
        )
        const cancel =
          importJobActive(job) && !job.cancel_requested
            ? btn('btn btn-ghost btn-sm', 'Cancel import', 'close', {
                onclick: async () => {
                  try {
                    await api(
                      `${base}/import/jobs/${encodeURIComponent(job.id)}/cancel`,
                      { method: 'POST', body: '{}' },
                    )
                    toast('Cancelling import')
                    await loadImportJobs()
                  } catch (err) {
                    importFail(err)
                  }
                },
              })
            : null
        return h(
          'div',
          { className: 'org-import-job' },
          h(
            'p',
            {},
            `${job.username} at ${job.host}. ${importStatusLine(job)}`,
          ),
          bar,
          ...(folderRows.length
            ? [h('ul', { className: 'org-list' }, ...folderRows)]
            : []),
          ...(cancel ? [cancel] : []),
        )
      }),
    )
  }
  const loadImportJobs = async () => {
    try {
      const { jobs } = await api<{ jobs: ImportJob[] }>(`${base}/import/jobs`)
      drawImportJobs(jobs)
      window.clearInterval(importPoll)
      if (jobs.some(importJobActive)) {
        importPoll = window.setInterval(() => {
          if (!importJobsBox.isConnected) {
            window.clearInterval(importPoll)
            return
          }
          void loadImportJobs()
        }, 3000)
      }
    } catch (err) {
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      importJobsBox.replaceChildren(
        errorState('Import history could not load.', () => {
          void loadImportJobs()
        }),
      )
    }
  }
  importForm.onsubmit = async (e) => {
    e.preventDefault()
    importError.replaceChildren()
    const restore = busy(importStart, 'Starting...')
    try {
      await api(`${base}/import/imap`, {
        method: 'POST',
        body: JSON.stringify({
          host: impHost.value.trim(),
          port: Number(impPort.value),
          tls: impTls.value,
          username: impUser.value.trim(),
          password: impPass.value,
        }),
      })
      impPass.value = ''
      restore()
      toast('Import started')
      await loadImportJobs()
    } catch (err) {
      restore()
      importFail(err)
    }
  }
  drawProvider()
  importBody.replaceChildren(
    h(
      'p',
      { className: 'muted' },
      'Copy mail from Gmail or another IMAP server into this mailbox. Import runs in the background, skips mail that is already here, and never changes flags on the source. Your app password is used only while the import runs. IRIS does not store it. Import goes to your own mailbox only, not a shared mailbox.',
    ),
    importForm,
    gmailGuide,
    importJobsBox,
  )
  const importSection = section(
    'Import mail',
    'Bring an old mailbox into IRIS.',
    importBody,
  )

  const sigSection = section(
    'Signature',
    'Added automatically to new messages. You can still edit or delete it in the composer.',
    sigBox,
    h('div', { className: 'org-submit' }, sigSave, sigStatus),
  )

  const remoteImagesToggle = h('input', {
    type: 'checkbox',
    checked: loadRemoteImages(),
    ariaLabel: 'Load remote images',
  }) as HTMLInputElement
  remoteImagesToggle.onchange = () =>
    setLoadRemoteImages(remoteImagesToggle.checked)
  const themeSeg = h('div', {
    className: 'theme-seg',
    role: 'group',
    ariaLabel: 'Theme',
  })
  const drawThemeSeg = () => {
    themeSeg.replaceChildren(
      ...(['system', 'light', 'dark'] as ThemeSetting[]).map((t) =>
        h(
          'button',
          {
            type: 'button',
            'aria-pressed': String(themeSetting === t),
            // applyThemeLive notifies listeners, this control
            // included; no explicit redraw (would double-draw).
            onclick: () => setThemeSetting(t),
          },
          t,
        ),
      ),
    )
  }
  drawThemeSeg()
  themeListeners.add(drawThemeSeg, () => themeSeg.isConnected)
  const appearanceSection = section(
    'Appearance',
    'System follows your device. Dark also darkens message bodies, like Gmail.',
    themeSeg,
  )
  const privacySection = section(
    'Privacy',
    'Images in mail load automatically. Senders can see when you open a message and the IP address you open it from. Turn this off to block remote images until you load them per message.',
    h(
      'label',
      { className: 'privacy-toggle' },
      remoteImagesToggle,
      h('span', {}, 'Load remote images'),
    ),
  )

  app.className = 'app-shell'
  app.replaceChildren(
    topbar,
    h(
      'main',
      { className: 'app-main organize' },
      h(
        'div',
        { className: 'organize-inner' },
        h('h1', { className: 'pane-title' }, 'Organize'),
        section(
          'Folders',
          'Your own folders, next to Inbox, Archive and Trash.',
          folderList,
          btn('btn btn-secondary btn-sm', 'New folder', 'plus', {
            onclick: async () => {
              if (await newFolderDialog(base)) drawFolders()
            },
          }),
        ),
        section(
          'Labels',
          'Tag messages without moving them. Starred is always available.',
          labelList,
          btn('btn btn-secondary btn-sm', 'New label', 'plus', {
            onclick: async () => {
              if (await newLabelDialog(base)) {
                drawLabels()
                drawForm()
              }
            },
          }),
        ),
        section(
          'Filters',
          'Filters run on the mail server as new mail arrives, even when IRIS is closed. Moves run last; the first matching move wins.',
          filterList,
          form,
        ),
        section(
          'Contacts',
          'People you email often. They show up as suggestions when you type in To, Cc or Bcc.',
          contactList,
          contactForm,
        ),
        aliasSection,
        catchAllSection,
        sigSection,
        appearanceSection,
        privacySection,
        securitySection,
        agentSection,
        importSection,
      ),
    ),
    mobileNav('organize', account?.is_admin === true),
  )
  folderList.replaceChildren(skeleton(2))
  void loadAgentKeys()
  try {
    const [, f, ct, sg] = await Promise.all([
      loadOrg(base),
      api<{ filters: FilterRule[] }>(`${base}/filters`),
      api<{ contacts: Contact[] }>('/api/v1/contacts?limit=100'),
      api<Signature>(`${base}/signature`),
    ])
    filters = f.filters
    contacts = ct.contacts
    sigText.value = sg.text
    sigRich.setHtml(sg.html)
    drawFolders()
    drawLabels()
    drawFilters()
    drawContacts()
    await loadAliases()
    await loadDomains()
    await loadCatchAll()
    await loadSecurity()
  } catch (err) {
    if ((err as HttpError).status === 401) {
      account = null
      clearMailCache(true) // session loss: no cached mail survives
      return renderLogin()
    }
    folderList.replaceChildren(
      errorState(orgError(err), () => {
        void renderOrganize()
      }),
    )
  }
}

// ---------- DMARC dashboard ----------
type DmarcDomainRow = {
  domain: string
  reports: number
  messages: number
  passed: number
  failed: number
  last_end: number
}
type DmarcOffender = {
  source_ip: string
  messages: number
  passed: number
  failed: number
}
type DmarcSummary = {
  reports: number
  domains: number
  messages: number
  passed: number
  failed: number
  first_begin: number | null
  last_end: number | null
  per_domain: DmarcDomainRow[]
  offenders: DmarcOffender[]
}
type DmarcReportRow = {
  id: string
  org_name: string
  report_id: string
  date_begin: number
  date_end: number
  total_messages: number
  passed_messages: number
  failed_messages: number
}
type DmarcSourceRow = {
  source_ip: string
  messages: number
  passed: number
  failed: number
}
type DmarcDomain = {
  domain: string
  reports: number
  messages: number
  passed: number
  failed: number
  report_list: DmarcReportRow[]
  sources: DmarcSourceRow[]
}

const fmtDay = (unix: number) =>
  new Date(unix * 1000).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  })
const pct = (part: number, total: number) =>
  total > 0 ? `${Math.round((part / total) * 100)}%` : 'n/a'

async function renderDmarc() {
  const { email, mb } = await ensureAccount()
  const base = `/api/v1/mailboxes/${mb}`
  setPage({
    title: 'DMARC reports',
    description: 'Aggregate DMARC reports for your domains.',
    path: '/#/dmarc',
    noindex: true,
  })

  const back = h(
    'a',
    { href: '#/', className: 'btn btn-ghost btn-sm' },
    icon('back'),
    h('span', { className: 'btn-label' }, 'Back to mail'),
  )
  const topbar = h(
    'header',
    { className: 'topbar organize-top' },
    brand(location.hostname),
    back,
    h('div', { className: 'topbar-right' }, themeToggle(), accountChip(email)),
  )
  const scanBtn = btn(
    'btn btn-primary btn-sm',
    'Scan inbox for reports',
    'refresh',
  ) as HTMLButtonElement
  const stats = h('div', { className: 'dmarc-stats' })
  const domainList = h('ul', { className: 'org-list' })
  const offenderList = h('ul', { className: 'org-list' })
  const section = (
    heading: string,
    text: string,
    list: HTMLElement,
    ...extra: HTMLElement[]
  ) =>
    h(
      'section',
      { className: 'org-section' },
      h('h2', {}, heading),
      h('p', { className: 'muted' }, text),
      list,
      ...extra,
    )

  let summary: DmarcSummary | null = null
  let expanded: string | null = null
  const details = new Map<string, DmarcDomain>()

  const stat = (value: string, label: string) =>
    h(
      'div',
      { className: 'dmarc-stat' },
      h('b', {}, value),
      h('span', {}, label),
    )

  const drawStats = () => {
    if (!summary) return
    stats.replaceChildren(
      stat(String(summary.reports), 'Reports'),
      stat(String(summary.domains), 'Domains'),
      stat(String(summary.messages), 'Messages checked'),
      stat(pct(summary.passed, summary.messages), 'DMARC pass'),
    )
  }

  const drawOffenders = () => {
    if (!summary) return
    offenderList.replaceChildren(
      ...(summary.offenders.length
        ? summary.offenders.map((o) =>
            h(
              'li',
              { className: 'org-row' },
              icon('shield', 'icon icon-sm'),
              h('span', { className: 'org-name mono' }, o.source_ip),
              h(
                'span',
                { className: 'org-actions muted' },
                `${o.messages} messages, ${o.failed} failed`,
              ),
            ),
          )
        : [
            h(
              'li',
              { className: 'org-empty muted' },
              'No failing sources. Every checked message passed DMARC.',
            ),
          ]),
    )
  }

  const drawDomains = () => {
    if (!summary) return
    if (!summary.per_domain.length) {
      domainList.replaceChildren(
        h(
          'li',
          { className: 'org-empty muted' },
          'No reports yet. Receiving servers send aggregate reports as attachments to your inbox; scan to import them.',
        ),
      )
      return
    }
    domainList.replaceChildren(
      ...summary.per_domain.map((d) => {
        const li = h('li', { className: 'dmarc-domain' })
        const isOpen = expanded === d.domain
        const row = h(
          'button',
          {
            type: 'button',
            className: 'dmarc-row',
            'aria-expanded': String(isOpen),
          },
          h('span', { className: 'dmarc-domain-name' }, d.domain),
          h(
            'span',
            { className: 'muted' },
            `${d.reports} report${d.reports === 1 ? '' : 's'}`,
          ),
          h('span', { className: 'muted' }, `${d.messages} messages`),
          h(
            'span',
            { className: d.failed > 0 ? 'dmarc-fail' : '' },
            `${pct(d.passed, d.messages)} pass`,
          ),
          h('span', { className: 'muted' }, `last ${fmtDay(d.last_end)}`),
        )
        row.onclick = () => {
          void toggleDomain(d.domain)
        }
        li.append(row)
        if (isOpen) {
          const detail = details.get(d.domain)
          const box = h('div', { className: 'dmarc-detail' })
          if (!detail) {
            box.replaceChildren(h('p', { className: 'muted' }, 'Loading…'))
          } else {
            const reports = h(
              'ul',
              { className: 'org-list' },
              ...detail.report_list.map((r) =>
                h(
                  'li',
                  { className: 'org-row' },
                  icon('mail', 'icon icon-sm'),
                  h(
                    'span',
                    { className: 'org-name' },
                    `${r.org_name} · ${fmtDay(r.date_begin)} to ${fmtDay(r.date_end)}`,
                  ),
                  h(
                    'span',
                    { className: 'org-actions muted' },
                    `${r.total_messages} messages, ${r.failed_messages} failed`,
                  ),
                ),
              ),
            )
            const sources = h(
              'ul',
              { className: 'org-list' },
              ...(detail.sources.length
                ? detail.sources.map((s) =>
                    h(
                      'li',
                      { className: 'org-row' },
                      icon('shield', 'icon icon-sm'),
                      h('span', { className: 'org-name mono' }, s.source_ip),
                      h(
                        'span',
                        { className: 'org-actions muted' },
                        `${s.messages} messages, ${s.failed} failed`,
                      ),
                    ),
                  )
                : [
                    h(
                      'li',
                      { className: 'org-empty muted' },
                      'No sources in these reports.',
                    ),
                  ]),
            )
            box.replaceChildren(
              h('h3', {}, 'Reports'),
              reports,
              h('h3', {}, 'Sources'),
              sources,
            )
          }
          li.append(box)
        }
        return li
      }),
    )
  }

  const toggleDomain = async (domain: string) => {
    if (expanded === domain) {
      expanded = null
      drawDomains()
      return
    }
    expanded = domain
    drawDomains()
    if (!details.has(domain)) {
      try {
        const { domain: d } = await api<{ domain: DmarcDomain }>(
          `${base}/dmarc/domains/${encodeURIComponent(domain)}`,
        )
        details.set(domain, d)
        drawDomains()
      } catch (err) {
        if ((err as HttpError).status === 401) {
          account = null
          return renderLogin()
        }
        toast('Could not load this domain.')
        expanded = null
        drawDomains()
      }
    }
  }

  const load = async () => {
    try {
      const { summary: s } = await api<{ summary: DmarcSummary }>(
        `${base}/dmarc/summary`,
      )
      summary = s
      drawStats()
      drawDomains()
      drawOffenders()
    } catch (err) {
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      domainList.replaceChildren(
        errorState('Could not load DMARC reports.', () => {
          void load()
        }),
      )
    }
  }

  scanBtn.onclick = async () => {
    const restore = busy(scanBtn, 'Scanning…')
    try {
      const r = await api<{
        scanned: number
        imported: number
        skipped: number
      }>(`${base}/dmarc/scan`, { method: 'POST' })
      restore()
      toast(
        r.imported > 0
          ? `Imported ${r.imported} new report${r.imported === 1 ? '' : 's'} from ${r.scanned} message${r.scanned === 1 ? '' : 's'}.`
          : 'No new reports found in your inbox.',
      )
      await load()
    } catch (err) {
      restore()
      if ((err as HttpError).status === 401) {
        account = null
        return renderLogin()
      }
      toast('Scan failed. Try again.')
    }
  }

  app.className = 'app-shell'
  app.replaceChildren(
    topbar,
    h(
      'main',
      { className: 'app-main organize' },
      h(
        'div',
        { className: 'organize-inner' },
        h('h1', { className: 'pane-title' }, 'DMARC reports'),
        h(
          'p',
          { className: 'muted' },
          'Aggregate reports show how receiving servers treat mail from your domains: how much passed DMARC, and which sources failed.',
        ),
        h('div', { className: 'org-submit' }, scanBtn),
        section('Totals', 'Across all imported reports.', stats),
        section(
          'By domain',
          'Open a domain to see its reports and the sources that sent mail for it.',
          domainList,
        ),
        section(
          'Worst offenders',
          'Sources with the most failed messages, across all domains.',
          offenderList,
        ),
      ),
    ),
    mobileNav('dmarc', account?.is_admin === true),
  )
  stats.replaceChildren()
  await load()
}

// ---------- Calendar ----------
// Month grid + agenda over /api/v1/calendars. Online only: calendar
// paths are outside the offline cache/queue scope (offline-cache.ts
// queues mailbox mutations only), so a failed request surfaces as an
// error instead of queueing. Recurrence expansion lives in
// calendar-dates.ts and tolerates both series masters and
// server-expanded occurrences.

const calendarErrors: Record<string, string> = {
  invalid_request: 'Check the event details and try again.',
  invalid_event: 'Check the event details and try again.',
  not_found: 'That calendar or event no longer exists. Reload and try again.',
  forbidden: 'You do not have access to that calendar.',
  unsupported_recurrence:
    'This event repeats on a custom rule IRIS cannot express. Change the repeat option to replace it, or leave the event untouched.',
  calendar_truncated:
    'This month has too many events to load completely. Narrow the view or remove some events.',
  mail_server_unavailable: errorText.mail_server_unavailable,
  mail_server_error: errorText.mail_server_error,
  database_unavailable: errorText.database_unavailable,
  network: errorText.network,
}
const calendarError = (err: unknown) =>
  calendarErrors[(err as HttpError).code] ||
  (err as HttpError).messageText ||
  'Something went wrong. Try again.'
const kindLabel = (c: CalendarInfo) =>
  c.kind === 'shared' ? 'Shared' : 'Personal'
const calendarLabel = (c: CalendarInfo) =>
  `${c.name} · ${kindLabel(c)} · ${c.email}`

async function renderCalendar() {
  const { email } = await ensureAccount()
  setPage({
    title: 'Calendar',
    description: 'Your IRIS calendar.',
    path: '/#/calendar',
    noindex: true,
  })

  let calendars: CalendarInfo[] = []
  let selected: CalendarInfo | null = null
  const now = new Date()
  let view = { year: now.getFullYear(), month: now.getMonth() }
  let selectedKey = todayKey()
  let byDay = new Map<string, Occurrence[]>()
  let loadSeq = 0
  let calendarsPartial = false

  const back = h(
    'a',
    { href: '#/', className: 'btn btn-ghost btn-sm' },
    icon('back'),
    h('span', { className: 'btn-label' }, 'Back to mail'),
  )
  const topbar = h(
    'header',
    { className: 'topbar organize-top' },
    brand(location.hostname),
    back,
    h('div', { className: 'topbar-right' }, themeToggle(), accountChip(email)),
  )

  const pickerWrap = h('div', { className: 'cal-picker' })
  const status = h('div', { className: 'cal-status' })
  const monthTitle = h('h2', { className: 'cal-month' })
  const grid = h('div', { className: 'cal-grid', role: 'group', ariaLabel: 'Month' })
  const agenda = h('div', { className: 'cal-agenda' })

  const newBtn = btn('btn btn-primary btn-sm cal-new', 'New event', 'plus', {
    onclick: () => openEventSheet(null, selectedKey),
  }) as HTMLButtonElement
  const prevBtn = btn('btn btn-ghost btn-icon-sm', 'Previous month', 'back', {
    onclick: () => moveMonth(-1),
  })
  const nextBtn = btn(
    'btn btn-ghost btn-icon-sm cal-next',
    'Next month',
    'back',
    { onclick: () => moveMonth(1) },
  )
  const todayBtn = btn('btn btn-secondary btn-sm', 'Today', undefined, {
    onclick: () => {
      const t = new Date()
      view = { year: t.getFullYear(), month: t.getMonth() }
      selectedKey = todayKey()
      drawGrid()
      void loadEvents()
    },
  })

  function moveMonth(delta: number) {
    view = addMonths(view.year, view.month, delta)
    // Keep the selected day-of-month, clamped into the new month.
    const day = parseDateKey(selectedKey)?.d ?? 1
    const last = monthGrid(view.year, view.month).filter((c) => c.inMonth)
    selectedKey = last[Math.min(day, last.length) - 1].key
    drawGrid()
    void loadEvents()
  }

  const drawPicker = () => {
    newBtn.disabled = !selected
    if (!calendars.length) {
      pickerWrap.replaceChildren()
      return
    }
    if (calendars.length === 1) {
      pickerWrap.replaceChildren(
        h('p', { className: 'muted cal-picker-label' }, calendarLabel(calendars[0])),
      )
      return
    }
    const sel = h(
      'select',
      { id: 'cal-picker', className: 'org-select', ariaLabel: 'Calendar' },
      ...calendars.map((c, i) => h('option', { value: String(i) }, calendarLabel(c))),
    ) as HTMLSelectElement
    sel.value = String(Math.max(0, calendars.indexOf(selected!)))
    sel.onchange = () => {
      selected = calendars[Number(sel.value)] ?? null
      void loadEvents()
    }
    pickerWrap.replaceChildren(
      h('label', { htmlFor: 'cal-picker', className: 'cal-picker-label' }, 'Calendar'),
      sel,
    )
  }

  const drawGrid = () => {
    monthTitle.textContent = monthLabel(view.year, view.month)
    const today = todayKey()
    grid.replaceChildren(
      ...monthGrid(view.year, view.month).map((cell) => {
        const count = byDay.get(cell.key)?.length ?? 0
        const dots = h(
          'span',
          { className: 'cal-dots', 'aria-hidden': 'true' },
          ...Array.from({ length: Math.min(count, 3) }, () =>
            h('span', { className: 'cal-dot' }),
          ),
          ...(count > 3 ? [h('span', { className: 'cal-more' }, `+${count - 3}`)] : []),
        )
        return h(
          'button',
          {
            type: 'button',
            className:
              'cal-day' +
              (cell.inMonth ? '' : ' is-outside') +
              (cell.key === today ? ' is-today' : '') +
              (cell.key === selectedKey ? ' is-selected' : ''),
            'aria-pressed': String(cell.key === selectedKey),
            ariaLabel:
              dayHeading(cell.key) +
              (count ? `, ${count} event${count === 1 ? '' : 's'}` : ''),
            onclick: () => {
              selectedKey = cell.key
              const p = parseDateKey(cell.key)!
              if (p.y !== view.year || p.m !== view.month) {
                view = { year: p.y, month: p.m }
                drawGrid()
                void loadEvents()
              } else {
                drawGrid()
                drawAgenda()
              }
            },
          },
          h('span', { className: 'cal-day-num' }, String(cell.day)),
          dots,
        )
      }),
    )
  }

  const shortDay = (key: string) => {
    const p = parseDateKey(key)
    return p ? `${p.d} ${MONTHS_ID[p.m].slice(0, 3)}` : key
  }
  const eventRow = (occ: Occurrence) => {
    const e = occ.event
    const startKey = occ.start.slice(0, 10)
    let endKey = occ.end.slice(0, 10)
    if (occ.end.slice(11, 16) === '00:00' && endKey > startKey)
      endKey = addDaysKey(endKey, -1)
    const meta = [
      ...(endKey > startKey ? [`${shortDay(startKey)} – ${shortDay(endKey)}`] : []),
      ...(e.location ? [e.location] : []),
      ...(hasForeignRecurrence(e)
        ? ['Repeats (custom rule)']
        : e.recurrence !== 'none'
          ? [`Repeats ${e.recurrence}`]
          : []),
      ...(e.attendees?.length ? [`${e.attendees.length} invited`] : []),
    ].join(' · ')
    return h(
      'button',
      {
        type: 'button',
        className: 'cal-event',
        onclick: () => openEventSheet(e, startKey),
      },
      h(
        'span',
        { className: 'cal-event-time' },
        e.all_day
          ? 'All day'
          : endKey > startKey
            ? occ.start.slice(11, 16)
            : `${occ.start.slice(11, 16)}–${occ.end.slice(11, 16)}`,
      ),
      h(
        'span',
        { className: 'cal-event-body' },
        h('span', { className: 'cal-event-title' }, e.title),
        ...(meta ? [h('span', { className: 'cal-event-meta' }, meta)] : []),
      ),
      icon('back', 'icon icon-sm cal-event-chevron'),
    )
  }

  const drawAgenda = () => {
    const list = byDay.get(selectedKey) ?? []
    agenda.replaceChildren(
      h('h3', { className: 'cal-agenda-title' }, dayHeading(selectedKey)),
      ...(list.length
        ? [h('div', { className: 'cal-event-list' }, ...list.map(eventRow))]
        : [
            h(
              'div',
              { className: 'cal-empty' },
              emptyState('calendar', 'No events', 'Nothing scheduled for this day.'),
            ),
          ]),
    )
  }

  const drawAll = () => {
    drawGrid()
    drawAgenda()
  }

  async function loadEvents(showSkeleton = true) {
    if (!selected) {
      byDay = new Map()
      drawAll()
      return
    }
    const seq = ++loadSeq
    const cal = selected
    grid.setAttribute('aria-busy', 'true')
    if (showSkeleton) agenda.replaceChildren(skeleton(2))
    try {
      const { after, before } = gridRange(view.year, view.month)
      // The API reads bounds as UTC; convert the local month
      // window so it does not shift with the server zone.
      const qs = new URLSearchParams(localWindowToUtc(after, before))
      const { events, partial, skipped } = await api<{
        events: CalendarEvent[]
        partial?: boolean
        skipped?: number
      }>(
        `/api/v1/calendars/${encodeURIComponent(cal.mailbox_id)}/${encodeURIComponent(cal.calendar_id)}/events?${qs}`,
      )
      if (seq !== loadSeq) return
      const cells = monthGrid(view.year, view.month)
      byDay = groupByDay(
        expandEvents(events ?? [], after, before),
        cells[0].key,
        addDaysKey(cells[41].key, 1),
      )
      const warnings = [
        ...(calendarsPartial
          ? ['Some mailboxes could not be loaded, so this list may be incomplete.']
          : []),
        ...(partial
          ? [
              `${skipped ?? 0} event${skipped === 1 ? '' : 's'} could not be read and ${skipped === 1 ? 'is' : 'are'} not shown.`,
            ]
          : []),
      ]
      status.replaceChildren(
        ...warnings.map((w) => h('p', { className: 'field-hint' }, w)),
      )
      drawAll()
    } catch (err) {
      if (seq !== loadSeq) return
      if ((err as HttpError).status === 401) {
        account = null
        clearMailCache(true)
        return renderLogin()
      }
      byDay = new Map()
      status.replaceChildren(
        errorState(calendarError(err), () => void loadEvents()),
      )
      drawAll()
    } finally {
      if (seq === loadSeq) grid.removeAttribute('aria-busy')
    }
  }

  async function load() {
    status.replaceChildren()
    agenda.replaceChildren(skeleton(3))
    try {
      const { calendars: list, partial } = await api<{
        calendars: CalendarInfo[]
        partial?: boolean
      }>('/api/v1/calendars')
      calendars = list ?? []
      calendarsPartial = partial === true
      selected =
        calendars.find(
          (c) =>
            selected &&
            c.mailbox_id === selected.mailbox_id &&
            c.calendar_id === selected.calendar_id,
        ) ?? pickDefaultCalendar(calendars)
      drawPicker()
      if (!selected) {
        byDay = new Map()
        status.replaceChildren(
          emptyState(
            'calendar',
            'No calendar yet',
            'No calendar is available for your mailboxes.',
          ),
        )
        drawAll()
        return
      }
      await loadEvents()
    } catch (err) {
      if ((err as HttpError).status === 401) {
        account = null
        clearMailCache(true)
        return renderLogin()
      }
      drawPicker()
      status.replaceChildren(errorState(calendarError(err), () => void load()))
      drawAll()
    }
  }

  // ----- create / edit sheet -----
  function openEventSheet(existing: CalendarEvent | null, dateKey: string) {
    if (!selected) return
    const cal = selected
    const resolvedTz =
      Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Jakarta'
    const nextHour = Math.min(new Date().getHours() + 1, 22)
    const draft: EventDraft = existing
      ? draftFromEvent(existing)
      : {
          title: '',
          startKey: dateKey,
          endKey: dateKey,
          startTime:
            dateKey === todayKey()
              ? `${String(nextHour).padStart(2, '0')}:00`
              : '09:00',
          endTime:
            dateKey === todayKey()
              ? `${String(nextHour + 1).padStart(2, '0')}:00`
              : '10:00',
          allDay: false,
          timezone: resolvedTz,
          location: '',
          description: '',
          attendees: [],
          recurrence: 'none',
          reminderMinutes: null,
        }

    const input = (
      id: string,
      type: string,
      value: string,
      extra: Props = {},
    ) =>
      h('input', {
        id,
        type,
        value,
        className: 'cal-input',
        autocomplete: 'off',
        ...extra,
      }) as HTMLInputElement
    const select = (id: string, options: [string, string][], value: string) => {
      // Keep an unknown server value selectable instead of silently
      // rewriting it to the first option on save.
      const opts = options.some(([v]) => v === value)
        ? options
        : [...options, [value, value] as [string, string]]
      const sel = h(
        'select',
        { id, className: 'org-select' },
        ...opts.map(([v, l]) => h('option', { value: v }, l)),
      ) as HTMLSelectElement
      sel.value = value
      return sel
    }
    const field = (id: string, label: string, control: HTMLElement, hint?: string) =>
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: id }, label),
        control,
        ...(hint ? [h('p', { className: 'field-hint' }, hint)] : []),
      )

    const title = input('cal-title', 'text', draft.title, {
      placeholder: 'Event title',
      maxlength: 200,
    })
    const startDate = input('cal-start-date', 'date', draft.startKey)
    const endDate = input('cal-end-date', 'date', draft.endKey)
    const startTime = input('cal-start-time', 'time', draft.startTime)
    const endTime = input('cal-end-time', 'time', draft.endTime)
    const allDay = h('input', {
      id: 'cal-all-day',
      type: 'checkbox',
      checked: draft.allDay,
    }) as HTMLInputElement
    const tzOptions = [
      ...new Set([
        resolvedTz,
        'Asia/Jakarta',
        'Asia/Makassar',
        'Asia/Jayapura',
        draft.timezone,
      ]),
    ].filter(Boolean)
    const timezone = select(
      'cal-timezone',
      tzOptions.map((z) => [z, z] as [string, string]),
      draft.timezone || resolvedTz,
    )
    const location = input('cal-location', 'text', draft.location, {
      placeholder: 'Place or link',
      maxlength: 200,
    })
    const description = h('textarea', {
      id: 'cal-description',
      className: 'cal-input cal-textarea',
      rows: 3,
      maxlength: 5000,
      placeholder: 'Notes',
    }) as HTMLTextAreaElement
    description.value = draft.description
    const attendees = input(
      'cal-attendees',
      'text',
      draft.attendees.join(', '),
      { placeholder: 'name@example.com, other@example.com', spellcheck: false },
    )
    const recurrence = select(
      'cal-recurrence',
      [
        ['none', 'Does not repeat'],
        ['daily', 'Daily'],
        ['weekly', 'Weekly'],
        ['monthly', 'Monthly'],
      ],
      draft.recurrence,
    )
    const reminder = select(
      'cal-reminder',
      [
        ['', 'No reminder'],
        ['0', 'At start time'],
        ['10', '10 minutes before'],
        ['30', '30 minutes before'],
        ['60', '1 hour before'],
        ['1440', '1 day before'],
      ],
      draft.reminderMinutes == null ? '' : String(draft.reminderMinutes),
    )
    const err = h('div', { className: 'form-error', role: 'alert' })
    const timeRow = h(
      'div',
      { className: 'cal-form-row' },
      field('cal-start-time', 'Start time', startTime),
      field('cal-end-time', 'End time', endTime),
    )
    const syncAllDay = () => {
      timeRow.hidden = allDay.checked
    }
    allDay.onchange = syncAllDay
    syncAllDay()
    startDate.onchange = () => {
      if (endDate.value < startDate.value) endDate.value = startDate.value
    }

    const save = h(
      'button',
      { type: 'submit', className: 'btn btn-primary' },
      h('span', { className: 'btn-label' }, existing ? 'Save changes' : 'Create event'),
    ) as HTMLButtonElement
    const cancel = btn('btn btn-secondary', 'Cancel')
    const deleteBtn = existing
      ? btn('btn btn-danger cal-delete', 'Delete', 'trash')
      : null
    const form = h(
      'form',
      { className: 'cal-form' },
      field('cal-title', 'Title', title),
      h(
        'div',
        { className: 'cal-form-row' },
        field('cal-start-date', 'Date', startDate),
        field('cal-end-date', 'End date', endDate),
      ),
      h(
        'label',
        { className: 'cal-check', htmlFor: 'cal-all-day' },
        allDay,
        h('span', {}, 'All day'),
      ),
      timeRow,
      h(
        'div',
        { className: 'cal-form-row' },
        field('cal-recurrence', 'Repeat', recurrence),
        field('cal-reminder', 'Reminder', reminder),
      ),
      field('cal-timezone', 'Timezone', timezone),
      field('cal-location', 'Location', location),
      field('cal-attendees', 'Attendees', attendees, 'Separate addresses with commas.'),
      field('cal-description', 'Description', description),
      ...(existing &&
      (existing.recurrence !== 'none' || hasForeignRecurrence(existing))
        ? [
            h(
              'p',
              { className: 'field-hint' },
              hasForeignRecurrence(existing)
                ? 'This event repeats on a custom rule. Saving or deleting changes the whole series; the custom rule is kept only while the repeat option stays untouched.'
                : existing.master_start
                  ? `This event repeats. Saving or deleting changes the whole series from its first occurrence on ${existing.master_start.slice(0, 10)}.`
                  : 'This event repeats. Saving or deleting changes the whole series.',
            ),
          ]
        : []),
      err,
      h(
        'div',
        { className: 'confirm-actions cal-actions' },
        ...(deleteBtn ? [deleteBtn] : []),
        h('span', { className: 'cal-actions-spacer' }),
        cancel,
        save,
      ),
    )
    const d = h(
      'dialog',
      { className: 'confirm calendar-dialog' },
      h('h2', {}, existing ? 'Edit event' : 'New event'),
      h('p', { className: 'muted cal-dialog-cal' }, calendarLabel(cal)),
      form,
    ) as HTMLDialogElement
    const close = () => {
      if (d.open) d.close()
      d.remove()
    }
    cancel.onclick = close
    d.addEventListener('cancel', (e) => {
      e.preventDefault()
      close()
    })

    const base = `/api/v1/calendars/${encodeURIComponent(cal.mailbox_id)}/${encodeURIComponent(cal.calendar_id)}/events`
    const afterChange = (focusKey: string) => {
      const p = parseDateKey(focusKey)
      if (p && (p.y !== view.year || p.m !== view.month))
        view = { year: p.y, month: p.m }
      selectedKey = focusKey
      drawGrid()
      void loadEvents(false)
    }
    const fail = (e: unknown) => {
      if ((e as HttpError).status === 401) {
        account = null
        clearMailCache(true)
        close()
        return renderLogin()
      }
      err.textContent = calendarError(e)
    }

    form.onsubmit = async (e) => {
      e.preventDefault()
      const next: EventDraft = {
        title: title.value,
        startKey: startDate.value,
        endKey: endDate.value,
        startTime: startTime.value,
        endTime: endTime.value,
        allDay: allDay.checked,
        timezone: timezone.value,
        location: location.value,
        description: description.value,
        attendees: parseAttendees(attendees.value),
        recurrence: recurrence.value as Recurrence,
        reminderMinutes: reminder.value === '' ? null : Number(reminder.value),
        recurrenceRule: draft.recurrenceRule,
        originalRecurrence: draft.originalRecurrence,
      }
      const problem = validateEventDraft(next)
      if (problem) {
        err.textContent = problem
        return
      }
      err.textContent = ''
      const restore = busy(save, 'Saving…')
      try {
        if (existing) {
          const r = await api<{ invite_sent?: boolean; partial?: boolean }>(
            `${base}/${encodeURIComponent(existing.series_id ?? existing.id)}`,
            {
              method: 'PATCH',
              body: JSON.stringify(eventPayload(next)),
            },
          )
          close()
          toast(
            r.partial
              ? 'Event saved, but attendee mail or reload did not finish. Check before retrying.'
              : r.invite_sent
                ? 'Event saved. Attendees notified.'
                : 'Event saved',
          )
        } else {
          const r = await api<{
            event: CalendarEvent
            invite_sent?: boolean
            partial?: boolean
          }>(base, {
            method: 'POST',
            body: JSON.stringify(eventPayload(next)),
          })
          close()
          toast(
            r.partial
              ? 'Event created, but invites or reload did not finish. Check before retrying.'
              : r.invite_sent
                ? 'Event created. Invites sent.'
                : 'Event created',
          )
        }
        afterChange(next.startKey)
      } catch (e2) {
        restore()
        fail(e2)
      }
    }

    if (deleteBtn && existing) {
      deleteBtn.onclick = async () => {
        const series =
          existing.recurrence !== 'none' || hasForeignRecurrence(existing)
        const ok = await confirmDialog(
          'Delete event?',
          series
            ? `“${existing.title}” repeats. Deleting removes the whole series.`
            : `“${existing.title}” will be deleted.`,
          'Delete',
        )
        if (!ok) return
        const restore = busy(deleteBtn as HTMLButtonElement, 'Deleting…')
        try {
          const r = await api<{ partial?: boolean } | null>(
            `${base}/${encodeURIComponent(existing.series_id ?? existing.id)}`,
            { method: 'DELETE' },
          )
          close()
          toast(
            r?.partial
              ? 'Event deleted, but the cancellation mail did not send.'
              : 'Event deleted',
          )
          afterChange(selectedKey)
        } catch (e2) {
          restore()
          fail(e2)
        }
      }
    }

    document.body.append(d)
    d.showModal()
    title.focus()
  }

  const booking = bookingPagesSection(
    () => calendars,
    () => selected,
  )
  app.className = 'app-shell'
  app.replaceChildren(
    topbar,
    h(
      'main',
      { className: 'app-main organize' },
      h(
        'div',
        { className: 'calendar-inner' },
        h('h1', { className: 'pane-title' }, 'Calendar'),
        pickerWrap,
        h(
          'section',
          { className: 'cal-card' },
          h(
            'div',
            { className: 'cal-toolbar' },
            prevBtn,
            monthTitle,
            nextBtn,
            todayBtn,
            newBtn,
          ),
          status,
          h(
            'div',
            { className: 'cal-weekdays', 'aria-hidden': 'true' },
            ...WEEKDAYS_ID.map((w, i) =>
              h('span', { className: i >= 5 ? 'is-weekend' : '' }, w),
            ),
          ),
          grid,
        ),
        agenda,
        booking,
      ),
    ),
    mobileNav('calendar', account?.is_admin === true),
  )
  drawGrid()
  await load()
}

// ---------- Booking pages (owner) + public booking ----------
// Owner CRUD sits under the agenda in the Calendar screen. Guests
// book at #/book/:slug with no account: the server returns open
// slots in UTC and the guest picks a display zone (grouping lives in
// booking-slots.ts). Booking paths are outside the offline
// cache/queue scope, so a failed request surfaces as an error.

const bookingErrors: Record<string, string> = {
  invalid_booking: 'Check the details and try again.',
  invalid_request: 'Check the details and try again.',
  slot_taken: 'That time was just taken. Pick another slot.',
  slug_taken: 'That slug is already in use. Pick another.',
  not_found: 'That booking page no longer exists. Reload and try again.',
  forbidden: 'You do not have access to that booking page.',
  too_many_attempts: 'Too many attempts. Wait a bit and try again.',
  booking_page_daily_limit:
    'This page has reached its booking limit for today. Try again tomorrow.',
  booking_guest_daily_limit:
    'That email address has reached its booking limit for today. Try again tomorrow.',
  booking_global_daily_limit:
    'Bookings are paused for today. Try again tomorrow.',
  booking_page_limit:
    'You have reached the booking page limit. Delete a page first.',
  turnstile_failed: errorText.turnstile_failed,
  turnstile_unavailable: errorText.turnstile_unavailable,
  mail_server_unavailable: errorText.mail_server_unavailable,
  mail_server_error: errorText.mail_server_error,
  database_unavailable: errorText.database_unavailable,
  network: errorText.network,
}
const bookingError = (err: unknown) =>
  bookingErrors[(err as HttpError).code] ||
  (err as HttpError).messageText ||
  'Something went wrong. Try again.'
const bookingLink = (slug: string) =>
  `${location.origin}${location.pathname}#/book/${slug}`
const bookingAuthLost = () => {
  account = null
  clearMailCache(true)
  renderLogin()
}

function bookingPagesSection(
  getCalendars: () => CalendarInfo[],
  getSelected: () => CalendarInfo | null,
) {
  let pages: BookingPage[] = []
  let editingId: string | null = null
  const bookingsByPage = new Map<string, Booking[]>()
  const openBookings = new Set<string>()
  const status = h('div', { className: 'cal-status' })
  const list = h('div', { className: 'booking-list' })
  const formWrap = h('div', { className: 'booking-form-wrap' })
  const newBtn = btn('btn btn-primary btn-sm', 'New booking page', 'plus', {
    onclick: () => openForm(null),
  })
  const section = h(
    'section',
    { className: 'cal-agenda booking-section', ariaLabel: 'Booking pages' },
    h(
      'div',
      { className: 'booking-head' },
      h('h3', { className: 'cal-agenda-title booking-title' }, 'Booking pages'),
      newBtn,
    ),
    h(
      'p',
      { className: 'muted booking-intro' },
      'Share a link and guests book a slot on your calendar. Guests need no account.',
    ),
    status,
    formWrap,
    list,
  )

  const fail = (err: unknown, retry?: () => void) => {
    if ((err as HttpError).status === 401) return bookingAuthLost()
    status.replaceChildren(errorState(bookingError(err), retry))
  }

  async function loadPages() {
    try {
      const r = await api<{ pages: BookingPage[] }>('/api/v1/booking/pages')
      pages = r.pages ?? []
      status.replaceChildren()
      drawList()
    } catch (err) {
      fail(err, () => void loadPages())
    }
  }

  function drawList() {
    if (!pages.length) {
      list.replaceChildren(
        emptyState(
          'calendar',
          'No booking pages yet',
          'Create one and share its link so guests can book time with you.',
        ),
      )
      return
    }
    list.replaceChildren(...pages.map(pageCard))
  }

  async function loadBookings(page: BookingPage, box: HTMLElement) {
    box.replaceChildren(h('p', { className: 'muted' }, 'Loading bookings…'))
    try {
      const r = await api<{ bookings: Booking[] }>(
        `/api/v1/booking/pages/${encodeURIComponent(page.id)}/bookings`,
      )
      bookingsByPage.set(page.id, r.bookings ?? [])
      drawBookings(page, box)
    } catch (err) {
      if ((err as HttpError).status === 401) return bookingAuthLost()
      box.replaceChildren(
        errorState(bookingError(err), () => void loadBookings(page, box)),
      )
    }
  }

  function drawBookings(page: BookingPage, box: HTMLElement) {
    const all = bookingsByPage.get(page.id) ?? []
    const upcoming = upcomingBookings(all)
    // Cancelled rows that still hold a calendar event (overlap
    // dedupe, failed cleanup) stay visible so the owner can remove
    // the leftover event; cancelling such a row deletes it.
    const leftovers = all.filter(
      (b) =>
        b.status === 'cancelled' && (b.event_id || b.cleanup_event_id),
    )
    if (!upcoming.length && !leftovers.length) {
      box.replaceChildren(
        h('p', { className: 'muted booking-none' }, 'No upcoming bookings.'),
      )
      return
    }
    box.replaceChildren(
      h(
        'div',
        { className: 'booking-rows' },
        ...leftovers.map((b) => {
          const when = formatBookingWhen(b.start_utc, b.end_utc, page.timezone)
          const cleanBtn = btn(
            'btn btn-ghost btn-sm',
            'Remove leftover event',
            undefined,
            {
              onclick: async () => {
                const restore = busy(
                  cleanBtn as HTMLButtonElement,
                  'Removing…',
                )
                try {
                  await api(
                    `/api/v1/booking/pages/${encodeURIComponent(page.id)}/bookings/${encodeURIComponent(b.id)}/cancel`,
                    { method: 'POST' },
                  )
                  toast('Leftover event removed')
                  await loadBookings(page, box)
                } catch (err) {
                  restore()
                  fail(err)
                }
              },
            },
          )
          return h(
            'div',
            { className: 'booking-row' },
            h(
              'div',
              { className: 'booking-row-body' },
              h('span', { className: 'booking-row-when' }, when),
              h(
                'span',
                { className: 'booking-row-guest' },
                `${b.guest_name} · cancelled${
                  b.cancel_reason ? ` (${b.cancel_reason})` : ''
                }, calendar event still present`,
              ),
            ),
            cleanBtn,
          )
        }),
        ...upcoming.map((b) => {
          const when = formatBookingWhen(b.start_utc, b.end_utc, page.timezone)
          const cancelBtn = btn('btn btn-ghost btn-sm', 'Cancel', undefined, {
            onclick: async () => {
              const ok = await confirmDialog(
                'Cancel booking?',
                `${b.guest_name} · ${when} (${page.timezone}) will be cancelled.`,
                'Cancel booking',
              )
              if (!ok) return
              const restore = busy(cancelBtn as HTMLButtonElement, 'Cancelling…')
              try {
                await api(
                  `/api/v1/booking/pages/${encodeURIComponent(page.id)}/bookings/${encodeURIComponent(b.id)}/cancel`,
                  { method: 'POST' },
                )
                toast('Booking cancelled')
                await loadBookings(page, box)
              } catch (err) {
                restore()
                fail(err)
              }
            },
          })
          return h(
            'div',
            { className: 'booking-row' },
            h(
              'div',
              { className: 'booking-row-body' },
              h('span', { className: 'booking-row-when' }, when),
              h(
                'span',
                { className: 'booking-row-guest' },
                `${b.guest_name} · ${b.guest_email}`,
              ),
              ...(b.note
                ? [h('span', { className: 'booking-row-note' }, b.note)]
                : []),
            ),
            cancelBtn,
          )
        }),
      ),
    )
  }

  function pageCard(page: BookingPage) {
    const bookingsBox = h('div', { className: 'booking-bookings' })
    const copyBtn = btn('btn btn-secondary btn-sm', 'Copy link', 'copy', {
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(bookingLink(page.slug))
          toast('Booking link copied')
        } catch {
          toast(bookingLink(page.slug))
        }
      },
    })
    const editBtn = btn('btn btn-ghost btn-sm', 'Edit', 'pen', {
      onclick: () => openForm(page),
    })
    const bookingsBtn = btn(
      'btn btn-ghost btn-sm',
      openBookings.has(page.id) ? 'Hide bookings' : 'Bookings',
      'calendar',
      {
        onclick: () => {
          if (openBookings.has(page.id)) {
            openBookings.delete(page.id)
            bookingsBox.replaceChildren()
            ;(bookingsBtn.querySelector('.btn-label') as HTMLElement).textContent =
              'Bookings'
          } else {
            openBookings.add(page.id)
            ;(bookingsBtn.querySelector('.btn-label') as HTMLElement).textContent =
              'Hide bookings'
            void loadBookings(page, bookingsBox)
          }
        },
      },
    )
    const deleteBtn = btn('btn btn-ghost btn-sm booking-delete', 'Delete', 'trash', {
      onclick: async () => {
        const ok = await confirmDialog(
          'Delete booking page?',
          `“${page.title}” and its public link will stop working. Existing bookings stay on your calendar.`,
          'Delete',
        )
        if (!ok) return
        const restore = busy(deleteBtn as HTMLButtonElement, 'Deleting…')
        try {
          await api(`/api/v1/booking/pages/${encodeURIComponent(page.id)}`, {
            method: 'DELETE',
          })
          pages = pages.filter((p) => p.id !== page.id)
          bookingsByPage.delete(page.id)
          openBookings.delete(page.id)
          if (editingId === page.id) {
            editingId = null
            formWrap.replaceChildren()
          }
          drawList()
          toast('Booking page deleted')
        } catch (err) {
          restore()
          fail(err)
        }
      },
    })
    if (openBookings.has(page.id)) void loadBookings(page, bookingsBox)
    return h(
      'article',
      { className: 'booking-card' },
      h(
        'div',
        { className: 'booking-card-head' },
        h('h4', { className: 'booking-card-title' }, page.title),
        h(
          'span',
          { className: `booking-badge${page.enabled ? '' : ' is-off'}` },
          page.enabled ? 'Live' : 'Off',
        ),
      ),
      h(
        'p',
        { className: 'booking-card-meta' },
        `${page.duration_minutes} min · ${page.timezone}` +
          (page.buffer_minutes ? ` · ${page.buffer_minutes} min buffer` : '') +
          ` · book ${page.min_notice_hours}h to ${page.max_days_ahead} days ahead`,
      ),
      h(
        'p',
        { className: 'booking-card-link' },
        h('a', { href: `#/book/${page.slug}`, className: 'link' }, bookingLink(page.slug)),
      ),
      h(
        'div',
        { className: 'booking-card-actions' },
        copyBtn,
        editBtn,
        bookingsBtn,
        deleteBtn,
      ),
      bookingsBox,
    )
  }

  function openForm(existing: BookingPage | null) {
    const calendars = getCalendars()
    if (!existing && !calendars.length) {
      status.replaceChildren(
        errorState(
          'No calendar is available yet, so there is nowhere to put bookings.',
        ),
      )
      return
    }
    editingId = existing?.id ?? null
    const hours: WorkingHours = existing
      ? normalizeWorkingHours(existing.working_hours)
      : defaultWorkingHours()

    const input = (id: string, type: string, value: string, extra: Props = {}) =>
      h('input', {
        id,
        type,
        value,
        className: 'cal-input',
        autocomplete: 'off',
        ...extra,
      }) as HTMLInputElement
    const select = (id: string, options: [string, string][], value: string) => {
      const opts = options.some(([v]) => v === value)
        ? options
        : [...options, [value, value] as [string, string]]
      const sel = h(
        'select',
        { id, className: 'org-select' },
        ...opts.map(([v, l]) => h('option', { value: v }, l)),
      ) as HTMLSelectElement
      sel.value = value
      return sel
    }
    const field = (id: string, label: string, control: HTMLElement, hint?: HTMLElement) =>
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: id }, label),
        control,
        ...(hint ? [hint] : []),
      )

    const title = input('booking-title', 'text', existing?.title ?? '', {
      placeholder: 'Konsultasi 30 menit',
      maxlength: 120,
    })
    const slug = input('booking-slug', 'text', existing?.slug ?? '', {
      placeholder: 'konsultasi',
      maxlength: 40,
      spellcheck: false,
      autocapitalize: 'off',
    })
    const slugPreview = h('p', { className: 'field-hint booking-slug-preview' })
    const drawSlugPreview = () => {
      slugPreview.textContent = `Public link: ${bookingLink(slug.value.trim() || 'your-slug')}`
    }
    let slugTouched = !!existing
    slug.addEventListener('input', () => {
      slugTouched = true
      drawSlugPreview()
    })
    title.addEventListener('input', () => {
      if (!slugTouched) {
        slug.value = slugify(title.value)
        drawSlugPreview()
      }
    })
    drawSlugPreview()

    const duration = select(
      'booking-duration',
      BOOKING_DURATIONS.map(
        (d) => [String(d), `${d} minutes`] as [string, string],
      ),
      String(existing?.duration_minutes ?? 30),
    )
    const timezone = select(
      'booking-timezone',
      BOOKING_TIMEZONES.map((z) => [z, z] as [string, string]),
      existing?.timezone ?? 'Asia/Jakarta',
    )
    const buffer = input('booking-buffer', 'number', String(existing?.buffer_minutes ?? 0), {
      min: 0,
      max: 120,
      step: 5,
      inputMode: 'numeric',
    })
    const minNotice = input(
      'booking-min-notice',
      'number',
      String(existing?.min_notice_hours ?? 4),
      { min: 0, max: 720, step: 1, inputMode: 'numeric' },
    )
    const maxDays = input(
      'booking-max-days',
      'number',
      String(existing?.max_days_ahead ?? 30),
      { min: 1, max: 90, step: 1, inputMode: 'numeric' },
    )
    const enabled = h('input', {
      id: 'booking-enabled',
      type: 'checkbox',
      checked: existing?.enabled ?? true,
    }) as HTMLInputElement

    // Calendar is fixed after creation (PATCH takes no mailbox/calendar),
    // so the picker only exists on the create form.
    let calendarSelect: HTMLSelectElement | null = null
    let calendarField: HTMLElement
    if (existing) {
      const cal = calendars.find(
        (c) =>
          c.mailbox_id === existing.mailbox_id &&
          c.calendar_id === existing.calendar_id,
      )
      calendarField = field(
        'booking-calendar',
        'Calendar',
        h(
          'p',
          { className: 'muted booking-calendar-fixed', id: 'booking-calendar' },
          cal ? calendarLabel(cal) : 'Calendar stays as set at creation.',
        ),
      )
    } else {
      calendarSelect = h(
        'select',
        { id: 'booking-calendar', className: 'org-select' },
        ...calendars.map((c, i) => h('option', { value: String(i) }, calendarLabel(c))),
      ) as HTMLSelectElement
      const sel = getSelected()
      calendarSelect.value = String(
        Math.max(0, sel ? calendars.indexOf(sel) : 0),
      )
      calendarField = field('booking-calendar', 'Calendar', calendarSelect)
    }

    const dayRows = WEEKDAY_KEYS.map((day) => {
      const win = hours[day]
      const on = h('input', {
        id: `booking-${day}-on`,
        type: 'checkbox',
        checked: !!win,
        ariaLabel: `${WEEKDAY_LABELS[day]} open for bookings`,
      }) as HTMLInputElement
      const start = input(`booking-${day}-start`, 'time', win?.[0] ?? '09:00', {
        ariaLabel: `${WEEKDAY_LABELS[day]} start`,
      })
      const end = input(`booking-${day}-end`, 'time', win?.[1] ?? '17:00', {
        ariaLabel: `${WEEKDAY_LABELS[day]} end`,
      })
      const sync = () => {
        start.disabled = !on.checked
        end.disabled = !on.checked
      }
      on.onchange = sync
      sync()
      const row = h(
        'div',
        { className: 'booking-day-row' },
        h(
          'label',
          { className: 'cal-check booking-day-name', htmlFor: `booking-${day}-on` },
          on,
          h('span', {}, WEEKDAY_LABELS[day]),
        ),
        start,
        h('span', { className: 'muted', 'aria-hidden': 'true' }, '–'),
        end,
      )
      return { day, on, start, end, row }
    })

    const err = h('div', { className: 'form-error', role: 'alert' })
    const save = h(
      'button',
      { type: 'submit', className: 'btn btn-primary' },
      h('span', { className: 'btn-label' }, existing ? 'Save changes' : 'Create booking page'),
    ) as HTMLButtonElement
    const cancel = btn('btn btn-secondary', 'Cancel', undefined, {
      onclick: () => {
        editingId = null
        formWrap.replaceChildren()
      },
    })
    const form = h(
      'form',
      { className: 'cal-form booking-form' },
      h('h4', { className: 'booking-form-title' }, existing ? 'Edit booking page' : 'New booking page'),
      field('booking-title', 'Title', title),
      field('booking-slug', 'Slug', slug, slugPreview),
      calendarField,
      h(
        'div',
        { className: 'cal-form-row' },
        field('booking-duration', 'Duration', duration),
        field('booking-timezone', 'Timezone', timezone),
      ),
      h(
        'div',
        { className: 'cal-form-row booking-num-row' },
        field('booking-buffer', 'Buffer (minutes)', buffer),
        field('booking-min-notice', 'Minimum notice (hours)', minNotice),
        field('booking-max-days', 'Bookable days ahead', maxDays),
      ),
      h(
        'label',
        { className: 'cal-check', htmlFor: 'booking-enabled' },
        enabled,
        h('span', {}, 'Page is live (guests can book)'),
      ),
      h(
        'div',
        { className: 'field' },
        h('span', { className: 'booking-hours-label' }, 'Working hours'),
        h('div', { className: 'booking-days' }, ...dayRows.map((r) => r.row)),
      ),
      err,
      h('div', { className: 'confirm-actions cal-actions' }, cancel, save),
    )
    form.onsubmit = async (e) => {
      e.preventDefault()
      const working_hours = {} as WorkingHours
      for (const r of dayRows)
        working_hours[r.day] = r.on.checked ? [r.start.value, r.end.value] : null
      const draft: BookingPageDraft = {
        slug: slug.value.trim(),
        title: title.value.trim(),
        duration_minutes: Number(duration.value),
        timezone: timezone.value,
        buffer_minutes: Number(buffer.value),
        min_notice_hours: Number(minNotice.value),
        max_days_ahead: Number(maxDays.value),
        enabled: enabled.checked,
        working_hours,
      }
      const problem = validateBookingPageDraft(draft)
      if (problem) {
        err.textContent = problem
        return
      }
      err.textContent = ''
      const restore = busy(save, 'Saving…')
      try {
        if (existing) {
          await api(`/api/v1/booking/pages/${encodeURIComponent(existing.id)}`, {
            method: 'PATCH',
            body: JSON.stringify(draft),
          })
          toast('Booking page saved')
        } else {
          const cal = calendars[Number(calendarSelect?.value ?? 0)]
          await api('/api/v1/booking/pages', {
            method: 'POST',
            body: JSON.stringify({
              mailbox_id: cal.mailbox_id,
              calendar_id: cal.calendar_id,
              ...draft,
            }),
          })
          toast('Booking page created')
        }
        editingId = null
        formWrap.replaceChildren()
        await loadPages()
      } catch (err2) {
        restore()
        if ((err2 as HttpError).status === 401) return bookingAuthLost()
        err.textContent = bookingError(err2)
      }
    }
    formWrap.replaceChildren(form)
    form.scrollIntoView({ block: 'nearest' })
    title.focus({ preventScroll: true })
  }

  list.replaceChildren(skeleton(2))
  void loadPages()
  return section
}

// Public guest page: #/book/:slug, no account. Mobile first: pick a
// slot chip, then the form appears under the days.
async function renderBook(slug: string) {
  setPage({
    title: 'Book a time',
    description: 'Pick a time that works for you.',
    path: `/#/book/${slug}`,
    noindex: true,
  })
  const card = h('section', { className: 'auth-card book-card' }, skeleton(3))
  simplePage('auth-main book-main', card)

  // Guest cancel stands alone: the token is the whole credential
  // and cancelling needs no availability scan, so the section
  // renders even when the page is disabled or slots fail to load.
  // `refreshSlots` is wired up only on the loaded view.
  let refreshSlots: (() => Promise<void>) | null = null
  const makeCancelSection = () => {
    const cancelTokenInput = h('input', {
      id: 'book-cancel-token',
      type: 'text',
      className: 'cal-input',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'Cancel token from your confirmation',
    }) as HTMLInputElement
    const cancelStatus = h('p', {
      className: 'muted book-cancel-status',
      role: 'status',
    })
    const cancelButton = h(
      'button',
      { type: 'button', className: 'btn btn-secondary' },
      h('span', { className: 'btn-label' }, 'Cancel my booking'),
    ) as HTMLButtonElement
    cancelButton.onclick = async () => {
      const token = cancelTokenInput.value.trim()
      if (!token) {
        cancelStatus.textContent = 'Enter the cancel token first.'
        return
      }
      const restore = busy(cancelButton, 'Cancelling…')
      try {
        await api(`/api/v1/book/${encodeURIComponent(slug)}/cancel`, {
          method: 'POST',
          body: JSON.stringify({ token }),
        })
      } catch (err) {
        cancelStatus.textContent =
          (err as HttpError).status === 404
            ? 'That cancel token does not match a booking on this page.'
            : bookingError(err)
        restore()
        return
      }
      cancelTokenInput.value = ''
      cancelStatus.textContent = 'Your booking is cancelled.'
      restore()
      // Refreshing the slot list is best effort: its failure
      // (page just disabled, network) must not replace the
      // cancellation success with an error.
      try {
        await refreshSlots?.()
      } catch {
        // Keep the success message; slots refresh on reload.
      }
    }
    return h(
      'div',
      { className: 'book-cancel' },
      h('h3', {}, 'Already booked?'),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'book-cancel-token' }, 'Cancel token'),
        cancelTokenInput,
      ),
      cancelButton,
      cancelStatus,
    )
  }

  let page: PublicBookingPage
  let slots: string[] = []
  try {
    const r = await api<{ page: PublicBookingPage; slots: string[] }>(
      `/api/v1/book/${encodeURIComponent(slug)}`,
    )
    page = r.page
    slots = r.slots ?? []
  } catch (err) {
    const gone = (err as HttpError).status === 404
    card.replaceChildren(
      emptyState(
        'calendar',
        gone ? 'This booking page is not available' : 'Could not load this page',
        gone
          ? 'The link may be wrong, or bookings are closed right now.'
          : bookingError(err),
      ),
      ...(gone
        ? []
        : [
            btn('btn btn-secondary', 'Try again', 'refresh', {
              onclick: () => void renderBook(slug),
            }),
          ]),
      makeCancelSection(),
    )
    return
  }
  const ownerLabel = page.owner_name || 'the host'
  setPage({
    title: `${page.title} · Book`,
    description: `Book ${page.duration_minutes} minutes with ${ownerLabel}.`,
    path: `/#/book/${slug}`,
    noindex: true,
  })

  let zone = guestTimeZoneOptions(page.timezone)[0] ?? page.timezone
  let selectedSlot: string | null = null
  const status = h('div', { className: 'form-error', role: 'alert' })
  const setStatus = (msg: string) =>
    status.replaceChildren(
      ...(msg ? [icon('alert'), h('span', {}, msg)] : []),
    )
  const daysWrap = h('div', { className: 'book-days' })
  const summary = h('p', { className: 'book-summary' })

  const zoneSelect = h(
    'select',
    { id: 'book-timezone', className: 'org-select', ariaLabel: 'Timezone' },
    ...guestTimeZoneOptions(page.timezone).map((z) =>
      h('option', { value: z }, z),
    ),
  ) as HTMLSelectElement
  zoneSelect.value = zone
  zoneSelect.onchange = () => {
    zone = zoneSelect.value
    drawDays()
    drawSummary()
  }

  const name = h('input', {
    id: 'book-name',
    type: 'text',
    className: 'cal-input',
    autocomplete: 'name',
    maxlength: 100,
    placeholder: 'Your name',
  }) as HTMLInputElement
  const email = h('input', {
    id: 'book-email',
    type: 'email',
    className: 'cal-input',
    autocomplete: 'email',
    inputMode: 'email',
    spellcheck: false,
    placeholder: 'you@example.com',
  }) as HTMLInputElement
  const note = h('textarea', {
    id: 'book-note',
    className: 'cal-input cal-textarea',
    rows: 3,
    maxlength: 1000,
    placeholder: 'Anything the host should know? (optional)',
  }) as HTMLTextAreaElement
  const turnstileSlot = h('div', { className: 'book-turnstile' })
  // Mounted lazily when the form first shows, so the widget never
  // renders inside a hidden container.
  let turnstile: ReturnType<typeof mountTurnstile> | null = null
  const ensureTurnstile = () => {
    if (!SITE.turnstileSiteKey || turnstile) return
    turnstile = mountTurnstile('booking', setStatus)
    turnstileSlot.replaceChildren(turnstile.box)
  }
  const submit = h(
    'button',
    { type: 'submit', className: 'btn btn-primary btn-block' },
    h('span', { className: 'btn-label' }, 'Confirm booking'),
  ) as HTMLButtonElement
  const bookField = (id: string, label: string, control: HTMLElement) =>
    h(
      'div',
      { className: 'field' },
      h('label', { htmlFor: id }, label),
      control,
    )
  const form = h(
    'form',
    { className: 'cal-form book-form' },
    summary,
    bookField('book-name', 'Name', name),
    bookField('book-email', 'Email', email),
    bookField('book-note', 'Note', note),
    turnstileSlot,
    status,
    submit,
  )
  form.hidden = true

  const drawSummary = () => {
    summary.textContent = selectedSlot
      ? `${formatBookingWhen(selectedSlot, null, zone)} (${zone}) · ${page.duration_minutes} minutes with ${ownerLabel}`
      : ''
  }
  function drawDays() {
    const days = groupSlotsByDay(slots, zone)
    if (!days.length) {
      daysWrap.replaceChildren(
        emptyState(
          'clock',
          'No open times',
          'There are no bookable slots right now. Check back later.',
        ),
      )
      return
    }
    daysWrap.replaceChildren(
      ...days.map((day) =>
        h(
          'div',
          { className: 'book-day' },
          h('h3', { className: 'book-day-title' }, day.heading),
          h(
            'div',
            { className: 'book-slots' },
            ...day.slots.map((slot) =>
              h(
                'button',
                {
                  type: 'button',
                  className:
                    'book-slot' +
                    (slot.startUtc === selectedSlot ? ' is-selected' : ''),
                  'aria-pressed': String(slot.startUtc === selectedSlot),
                  onclick: () => {
                    selectedSlot = slot.startUtc
                    setStatus('')
                    drawDays()
                    drawSummary()
                    form.hidden = false
                    ensureTurnstile()
                    form.scrollIntoView({ block: 'nearest' })
                    if (!name.value) name.focus({ preventScroll: true })
                  },
                },
                slot.timeLabel,
              ),
            ),
          ),
        ),
      ),
    )
  }

  form.onsubmit = async (e) => {
    e.preventDefault()
    setStatus('')
    if (!selectedSlot) {
      setStatus('Pick a time first.')
      return
    }
    if (!name.value.trim()) {
      setStatus('Enter your name.')
      name.focus()
      return
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value.trim())) {
      setStatus('That doesn’t look like an email address.')
      email.focus()
      return
    }
    if (SITE.turnstileSiteKey && !turnstile?.token) {
      setStatus(
        turnstile?.failed
          ? 'Verification could not load. Check your connection and refresh.'
          : 'Please wait for the verification to finish.',
      )
      return
    }
    const startUtc = selectedSlot
    const restore = busy(submit, 'Booking…')
    try {
      const r = await api<{
        booking: { start_utc: string; end_utc: string; cancel_token: string }
        confirmation_sent: boolean
      }>(`/api/v1/book/${encodeURIComponent(slug)}`, {
        method: 'POST',
        body: JSON.stringify({
          name: name.value.trim(),
          email: email.value.trim(),
          note: note.value.trim(),
          start_utc: startUtc,
          turnstile_token: turnstile?.token ?? undefined,
        }),
      })
      turnstile?.reset()
      const cancelNow = h(
        'button',
        { type: 'button', className: 'btn btn-secondary' },
        h('span', { className: 'btn-label' }, 'Cancel this booking'),
      ) as HTMLButtonElement
      // The booking form and its status element are replaced by
      // this confirmation view, so cancellation errors need a
      // status element that lives here.
      const cancelError = h('div', { className: 'form-error', role: 'alert' })
      cancelNow.onclick = async () => {
        cancelError.replaceChildren()
        const restoreCancel = busy(cancelNow, 'Cancelling…')
        try {
          await api(`/api/v1/book/${encodeURIComponent(slug)}/cancel`, {
            method: 'POST',
            body: JSON.stringify({ token: r.booking.cancel_token }),
          })
          card.replaceChildren(
            emptyState(
              'check',
              'Booking cancelled',
              `${page.title} with ${ownerLabel}`,
            ),
          )
        } catch (err) {
          restoreCancel()
          cancelError.replaceChildren(
            icon('alert'),
            h('span', {}, bookingError(err)),
          )
        }
      }
      card.replaceChildren(
        emptyState(
          'check',
          'You’re booked',
          `${page.title} with ${ownerLabel}`,
        ),
        h(
          'p',
          { className: 'book-success-when' },
          `${formatBookingWhen(r.booking.start_utc, r.booking.end_utc, zone)} (${zone})`,
        ),
        h(
          'p',
          { className: 'muted book-success-note' },
          r.confirmation_sent
            ? `A confirmation email is on its way to ${email.value.trim()}.`
            : 'No confirmation email was sent. Note the time above.',
        ),
        h(
          'p',
          { className: 'muted book-success-note' },
          'Save your cancel token. It is shown once here and in the confirmation email:',
        ),
        h('p', { className: 'book-cancel-token' }, r.booking.cancel_token),
        cancelNow,
        cancelError,
      )
      window.scrollTo(0, 0)
    } catch (err) {
      restore()
      turnstile?.reset()
      const code = (err as HttpError).code
      if (code === 'slot_taken') {
        // Refresh the open slots so the guest picks from what is
        // actually left; keep their typed details.
        selectedSlot = null
        drawSummary()
        let refreshed = true
        try {
          const r = await api<{ page: PublicBookingPage; slots: string[] }>(
            `/api/v1/book/${encodeURIComponent(slug)}`,
          )
          slots = r.slots ?? []
        } catch {
          refreshed = false
        }
        drawDays()
        setStatus(
          refreshed
            ? 'That time was just taken. Pick another slot above.'
            : 'That time was just taken, and the slot list could not refresh. Check your connection and reload the page before picking another slot.',
        )
        daysWrap.scrollIntoView({ block: 'nearest' })
        return
      }
      setStatus(bookingError(err))
    }
  }

  refreshSlots = async () => {
    const r = await api<{ page: PublicBookingPage; slots: string[] }>(
      `/api/v1/book/${encodeURIComponent(slug)}`,
    )
    slots = r.slots ?? []
    drawDays()
  }
  const cancelSection = makeCancelSection()

  card.replaceChildren(
    ...(page.owner_name
      ? [h('p', { className: 'book-owner' }, page.owner_name)]
      : []),
    h('h1', { className: 'book-title' }, page.title),
    h(
      'p',
      { className: 'muted book-meta' },
      `${page.duration_minutes} minutes · host timezone ${page.timezone}`,
    ),
    h(
      'div',
      { className: 'field book-zone' },
      h('label', { htmlFor: 'book-timezone' }, 'Times shown in'),
      zoneSelect,
    ),
    daysWrap,
    form,
    cancelSection,
  )
  drawDays()
}

// ---------- Temp inbox ----------
let tempTimers: number[] = []
let onVisible: (() => void) | null = null
// Live mailbox stream for the current view; closed on every route
// change (stopTemp) and on sign-out, so a dead tab never holds a
// stream open.
let mailStream: EventSource | null = null
document.addEventListener('visibilitychange', () => onVisible?.())
const stopTemp = () => {
  tempTimers.forEach(clearInterval)
  tempTimers = []
  onVisible = null
  mailStream?.close()
  mailStream = null
}
const TEMP_KEY = 'iris_temp_inbox'
const savedTemp = (): TempInbox | null => {
  try {
    return JSON.parse(sessionStorage.getItem(TEMP_KEY) ?? 'null')
  } catch {
    return null
  }
}
const saveTemp = (t: TempInbox | null) => {
  try {
    if (t) sessionStorage.setItem(TEMP_KEY, JSON.stringify(t))
    else sessionStorage.removeItem(TEMP_KEY)
  } catch {
    /* storage blocked */
  }
}

function simplePage(cls: string, ...kids: HTMLElement[]) {
  app.className = 'auth-shell'
  app.replaceChildren(
    h('header', { className: 'simple-top' }, brand('Meow Labs')),
    h('main', { className: cls }, ...kids),
    footerLinks(),
  )
}

async function renderTempStart(note = '') {
  stopTemp()
  setPage({
    title: 'Free temporary email',
    description:
      'Get a free disposable email address in one click. Receive-only, no sign-up, deleted automatically after 1 hour.',
    path: '/#/temp',
  })
  if (!account) {
    try {
      const s = await api<{ email: string; role?: string; is_admin?: boolean }>(
        '/api/v1/session',
      )
      account = {
        email: s.email,
        lifetime: nextAccountLifetime++,
        mb: '',
        role: s.role ?? (s.is_admin ? 'admin' : 'member'),
        is_admin: s.is_admin === true,
        boxes: [],
      }
    } catch {
      account = null
    }
  }
  const loggedIn = !!account
  const status = h(
    'div',
    { className: 'form-error', role: 'alert' },
    ...(note ? [icon('alert'), note] : []),
  )
  const create = btn(
    'btn btn-primary btn-block',
    'Create temporary address',
    'pen',
  ) as HTMLButtonElement
  create.onclick = async () => {
    status.replaceChildren()
    const restore = busy(create, 'Creating…')
    try {
      const inbox = await api<TempInbox>('/api/v1/temp-inboxes', {
        method: 'POST',
      })
      saveTemp(inbox)
      renderTempInbox(inbox, true)
    } catch (err) {
      status.replaceChildren(
        icon('alert'),
        h(
          'span',
          {},
          tempErrors[(err as HttpError).code] ??
            'Could not create an address. Please try again.',
        ),
      )
      restore()
    }
  }
  simplePage(
    'auth-main',
    h(
      'section',
      { className: 'auth-card' },
      h('div', { className: 'cat-peek' }, mascot('cat-peek')),
      h(
        'header',
        { className: 'auth-head' },
        h('p', { className: 'eyebrow' }, 'Temporary inbox'),
        h('h1', {}, 'Get a disposable address'),
        h('p', { className: 'muted' }, 'One click. Receive-only. No sign-up.'),
      ),
      h(
        'ul',
        { className: 'facts' },
        h(
          'li',
          {},
          icon('clock'),
          h('span', {}, 'Expires after 1 hour — messages are deleted with it.'),
        ),
        h(
          'li',
          {},
          icon('inbox'),
          h('span', {}, 'Receive only. You can’t send from it.'),
        ),
        h(
          'li',
          {},
          icon('shield'),
          h('span', {}, 'Not for sensitive or long-term mail.'),
        ),
      ),
      status,
      h('div', { className: 'sticky-cta' }, create),
      h(
        'p',
        { className: 'auth-alt' },
        loggedIn
          ? h('a', { href: '#/', className: 'link' }, 'Go to your mailbox →')
          : h(
              'span',
              {},
              'Have an account? ',
              h('a', { href: '#/', className: 'link' }, 'Sign in →'),
            ),
      ),
    ),
  )
  // Logged-in users get the section nav too: the temp start page is a
  // simple page with no sidebar, so without this the Temp tab is a dead
  // end on phones (only "Go to your mailbox" leads out).
  if (loggedIn) app.append(mobileNav('temp', account?.is_admin === true))
  create.focus({ preventScroll: true })
}

function renderTempExpired(inbox: TempInbox) {
  stopTemp()
  saveTemp(null)
  setPage({
    title: 'Address expired',
    description: 'This temporary address has expired.',
    path: '/#/temp',
    noindex: true,
  })
  const create = btn('btn btn-primary btn-block', 'Create new address', 'pen')
  create.onclick = () => renderTempStart()
  simplePage(
    'auth-main',
    h(
      'section',
      { className: 'auth-card expired' },
      mascot('cat-sleep', 'mascot expired-cat'),
      h('h1', {}, 'This address has expired.'),
      h('code', { className: 'temp-address strikethrough' }, inbox.address),
      h(
        'p',
        { className: 'muted' },
        `Its messages were deleted at ${fmtTime(new Date(inbox.expires_at))} and can’t be recovered.`,
      ),
      create,
    ),
  )
  create.focus()
}

function renderTempDeleted(inbox: TempInbox) {
  stopTemp()
  saveTemp(null)
  setPage({
    title: 'Address deleted',
    description: 'This temporary address was deleted.',
    path: '/#/temp',
    noindex: true,
  })
  const create = btn('btn btn-primary btn-block', 'Create new address', 'pen')
  create.onclick = () => renderTempStart()
  simplePage(
    'auth-main',
    h(
      'section',
      { className: 'auth-card expired' },
      mascot('cat-sleep', 'mascot expired-cat'),
      h('h1', {}, 'This address is deleted.'),
      h('code', { className: 'temp-address strikethrough' }, inbox.address),
      h(
        'p',
        { className: 'muted' },
        'Its messages were deleted and can’t be recovered.',
      ),
      create,
    ),
  )
  create.focus()
}

async function renderTempInbox(inbox: TempInbox, justCreated = false) {
  stopTemp()
  setPage({
    title: 'Your temporary inbox',
    description: 'Your disposable IRIS address.',
    path: '/#/temp',
    noindex: true,
  })
  // Resolve auth state so the topbar reflects a logged-in session instead of
  // always showing "Sign in" (issue: logged-in users saw "Sign in" on /#/temp).
  if (!account) {
    try {
      const s = await api<{ email: string; role?: string; is_admin?: boolean }>(
        '/api/v1/session',
      )
      account = {
        email: s.email,
        lifetime: nextAccountLifetime++,
        mb: '',
        role: s.role ?? (s.is_admin ? 'admin' : 'member'),
        is_admin: s.is_admin === true,
        boxes: [],
      }
    } catch {
      account = null
    }
  }
  const loggedIn = !!account
  const auth = { headers: { authorization: `Bearer ${inbox.access_token}` } }
  const base = `/api/v1/temp-inboxes/${inbox.id}`
  const expired = () => renderTempExpired(inbox)
  const discard = () => {
    saveTemp(null)
    renderTempStart()
  }

  // countdown (rail on wide screens, sticky bar below that)
  const countdownEl = h('span', { className: 'countdown', role: 'timer' })
  const stickyCount = h('span', { className: 'sticky-count', role: 'timer' })
  const expiryChip = h('span', { className: 'expiry-chip' })
  const expiryTime = h('div', { className: 'expiry-time' })
  const tickBar = h(
    'div',
    { className: 'tick-bar', 'aria-hidden': 'true' },
    ...Array.from({ length: 60 }, () => h('span', { className: 'tick' })),
  )
  const tick = () => {
    const s = Math.max(
      0,
      Math.floor((Date.parse(inbox.expires_at) - Date.now()) / 1000),
    )
    const t = [Math.floor(s / 3600), Math.floor((s % 3600) / 60), s % 60]
      .map((n) => String(n).padStart(2, '0'))
      .join(':')
    countdownEl.textContent = t
    stickyCount.textContent = `Expires in ${t.replace(/^00:/, '')}`
    expiryTime.textContent = `at ${fmtTime(new Date(inbox.expires_at))}`
    ;[countdownEl, stickyCount].forEach((el) => {
      el.classList.toggle('urgent', s <= 600)
      el.classList.toggle('danger', s <= 60)
    })
    expiryChip.classList.toggle('urgent', s <= 600)
    expiryChip.replaceChildren(
      icon('timer', 'icon icon-sm'),
      s <= 60
        ? 'Under a minute'
        : s <= 600
          ? `${Math.ceil(s / 60)} min left · expiring`
          : `${Math.ceil(s / 60)} min left`,
    )
    const remaining = Math.ceil((s / 3600) * 60)
    tickBar
      .querySelectorAll('.tick')
      .forEach((el, i) => el.classList.toggle('elapsed', i >= remaining))
    if (s === 0) expired()
  }

  const copyMain = copyButton(
    inbox.address,
    'Copy address',
    'btn btn-primary copy-btn',
    'Copy',
  )
  const addressCard = h(
    'div',
    { className: 'temp-card' },
    h('div', { className: 'cat-peek' }, mascot('cat-peek')),
    h(
      'span',
      { className: 'temp-label' },
      justCreated ? 'Ready — your temporary address' : 'Your temporary address',
    ),
    h('code', { className: 'temp-address' }, inbox.address),
    h(
      'p',
      { className: 'temp-caption' },
      'Receive-only · Not for sensitive mail',
    ),
    h('div', { className: 'temp-actions' }, copyMain, expiryChip),
  )

  const countLabel = h('span', { className: 'pane-count' })
  const listHead = h(
    'header',
    { className: 'temp-list-head' },
    h('h2', { className: 'temp-list-title' }, 'Messages'),
    countLabel,
    h(
      'span',
      { className: 'live-status' },
      h('span', { className: 'live-dot' }),
      'Live',
    ),
  )

  const newBtn = () =>
    btn('btn btn-secondary btn-block', 'New address', 'pen', {
      onclick: discard,
    })
  // Extend / delete: same Bearer token as every other temp call, so one
  // browser can only touch its own inbox.
  let extensionsLeft = inbox.extensions_left
  const extNote = h('p', { className: 'rail-note' })
  const extendBtn = btn(
    'btn btn-secondary btn-block',
    'Extend by 1 hour',
    'clock',
    {
      onclick: () => {
        void doExtend()
      },
    },
  ) as HTMLButtonElement
  const deleteBtn = btn('btn btn-ghost btn-block', 'Delete address', 'trash', {
    onclick: () => {
      void doDelete()
    },
  }) as HTMLButtonElement
  const updateExt = () => {
    extendBtn.disabled = extensionsLeft !== undefined && extensionsLeft <= 0
    extendBtn.title =
      extensionsLeft !== undefined && extensionsLeft <= 0
        ? 'No extensions left for this address.'
        : 'Add 1 hour to this address.'
    extNote.textContent =
      extensionsLeft === undefined
        ? ''
        : extensionsLeft <= 0
          ? 'No extensions left for this address.'
          : `${extensionsLeft} extension${extensionsLeft === 1 ? '' : 's'} left, 1 hour each.`
  }
  const doExtend = async () => {
    const restore = busy(extendBtn, 'Extending…')
    try {
      const updated = await api<TempInbox>(`${base}/extend`, {
        ...auth,
        method: 'POST',
      })
      inbox.expires_at = updated.expires_at
      inbox.extensions_left = updated.extensions_left
      extensionsLeft = updated.extensions_left
      saveTemp(inbox)
      updateExt()
      tick()
      toast('Address extended by 1 hour.')
    } catch (err) {
      if ([401, 404, 410].includes((err as HttpError).status)) return expired()
      if ((err as HttpError).code === 'extension_limit_reached') {
        extensionsLeft = 0
        updateExt()
      }
      toast(
        tempErrors[(err as HttpError).code] ?? 'Could not extend this address.',
      )
    } finally {
      restore()
    }
  }
  const doDelete = async () => {
    const ok = await confirmDialog(
      'Delete this address?',
      'The address stops working right away and its messages will be deleted. You cannot undo this.',
      'Delete address',
    )
    if (!ok) return
    const restore = busy(deleteBtn, 'Deleting…')
    try {
      await api(`${base}/delete`, { ...auth, method: 'POST' })
      renderTempDeleted(inbox)
    } catch (err) {
      if ([401, 404, 410].includes((err as HttpError).status)) return expired()
      toast('Could not delete this address. Please try again.')
    } finally {
      restore()
    }
  }
  updateExt()
  const rail = h(
    'aside',
    { className: 'expiry-rail', ariaLabel: 'Expiry' },
    h('div', { className: 'expiry-label' }, 'Expires in'),
    countdownEl,
    expiryTime,
    tickBar,
    extendBtn,
    extNote,
    deleteBtn,
    newBtn(),
    h(
      'p',
      { className: 'rail-note' },
      'Starting a new address forgets this one in this browser. Mail still arrives until it expires.',
    ),
  )
  const stickyBar = h(
    'div',
    { className: 'temp-sticky' },
    stickyCount,
    copyButton(inbox.address, 'Copy address', 'btn btn-primary btn-sm', 'Copy'),
  )

  const topbar = h(
    'header',
    { className: 'topbar' },
    brand('Temporary'),
    searchBox((q) => {
      query = q
      draw()
    }),
    h(
      'div',
      { className: 'topbar-right' },
      loggedIn
        ? accountChip(account!.email)
        : h(
            'a',
            { href: '#/', className: 'btn btn-ghost btn-sm' },
            icon('account'),
            h('span', { className: 'btn-label' }, 'Sign in'),
          ),
      themeToggle(),
      btn('btn btn-ghost btn-icon-sm', 'Discard address', 'close', {
        onclick: discard,
      }),
    ),
  )

  const ui = mailShell({
    topbar,
    nav: [
      navItem('#/', 'inbox', 'Mail'),
      navItem('#/temp', 'timer', 'Temp', true),
      footerLinks('sidebar-footer'),
    ],
    listTop: [addressCard, listHead],
    listBottom: stickyBar,
    idle: emptyState(
      'mail',
      'No message selected',
      'Messages sent to your temporary address open here.',
    ),
    rail,
  })

  let all: Summary[] = []
  let query = ''
  let current = ''
  let loaded = false
  const draw = () => {
    const shown = all.filter((m) => matches(m, query))
    countLabel.textContent = all.length ? String(all.length) : ''
    fillList(ui.list, shown, {
      current,
      compact: true,
      empty: query
        ? emptyState('search', 'No matches', `Nothing matches “${query}”.`)
        : emptyState(
            'send',
            'Waiting for mail',
            'Share the address above. New messages show up here automatically.',
          ),
      onOpen: (m, i) => {
        current = m.id
        ui.show()
        openMessageAt(
          `${base}/messages/${encodeURIComponent(m.id)}`,
          ui.readerBody,
          auth,
          expired,
          `${i + 1} of ${shown.length}`,
        )
      },
      onIntent: (m) =>
        prefetchMessage(`${base}/messages/${encodeURIComponent(m.id)}`, auth),
    })
  }
  const load = async () => {
    try {
      const { messages } = await api<{ messages: Summary[] }>(
        `${base}/messages`,
        auth,
      )
      // keep read state that was set locally
      const read = new Set(all.filter((m) => m.is_read).map((m) => m.id))
      all = messages.map((m) => ({
        ...m,
        is_read: m.is_read || read.has(m.id),
      }))
      loaded = true
      draw()
    } catch (err) {
      if ([401, 404, 410].includes((err as HttpError).status)) return expired()
      if (!loaded)
        ui.list.replaceChildren(
          errorState(
            tempErrors[(err as HttpError).code] ?? 'Could not load messages.',
            load,
          ),
        )
    }
  }
  // Sync the expiry and remaining extensions with the server once, so a
  // restored tab shows the truth instead of the saved snapshot.
  api<{ expires_at: string; extensions_left: number }>(base, auth)
    .then((st) => {
      inbox.expires_at = st.expires_at
      inbox.extensions_left = st.extensions_left
      extensionsLeft = st.extensions_left
      saveTemp(inbox)
      updateExt()
      tick()
    })
    .catch((err) => {
      if ([401, 404, 410].includes((err as HttpError).status)) expired()
    })
  tick()
  load()
  tempTimers = [
    window.setInterval(tick, 1000),
    window.setInterval(() => {
      if (!document.hidden) load()
    }, 5_000),
  ]
  onVisible = () => {
    if (!document.hidden) {
      tick()
      load()
    }
  }
  if (justCreated) copyMain.focus()
}

// ---------- Thank-you + 404 ----------
function renderSignedOut() {
  setPage({
    title: 'Signed out',
    description: 'You have been signed out of IRIS.',
    path: '/#/signed-out',
    noindex: true,
  })
  simplePage(
    'auth-main',
    h(
      'section',
      { className: 'auth-card center' },
      mascot('cat-sleep', 'mascot expired-cat'),
      h('h1', {}, 'You’re signed out.'),
      h(
        'p',
        { className: 'muted' },
        'Thanks for using IRIS. Your session and its mail-server password were removed from this device.',
      ),
      h(
        'a',
        { href: '#/', className: 'btn btn-ink btn-block' },
        h('span', { className: 'btn-label' }, 'Sign in again'),
      ),
      h(
        'a',
        { href: '#/temp', className: 'link' },
        'Or get a temporary inbox →',
      ),
    ),
  )
}

// ---------- Integration docs (public page, generated from docs/INTEGRATIONS.md) ----------
function renderIntegrationDocs() {
  setPage({
    title: 'Integration docs',
    description:
      'How companion apps send auth mail through the IRIS transactional email API.',
    path: '/#/docs/integrations',
    noindex: true,
  })
  const article = document.createElement('article')
  article.innerHTML = INTEGRATION_DOCS_HTML
  simplePage(
    'legal',
    h('p', {}, h('a', { href: '#/', className: 'link' }, '← Back to IRIS')),
    article,
  )
}

function renderNotFound() {
  setPage({
    title: 'Page not found',
    description: 'This page does not exist.',
    path: '/404',
    noindex: true,
  })
  simplePage(
    'auth-main',
    h(
      'section',
      { className: 'auth-card center' },
      h('p', { className: 'big-404', 'aria-hidden': 'true' }, '404'),
      h('h1', {}, 'This message got lost.'),
      h(
        'p',
        { className: 'muted' },
        'The page you’re looking for doesn’t exist or has moved.',
      ),
      h(
        'a',
        { href: '#/', className: 'btn btn-ink btn-block' },
        h('span', { className: 'btn-label' }, 'Go to inbox'),
      ),
      h('a', { href: '#/temp', className: 'link' }, 'Get a temporary inbox →'),
    ),
  )
}

// ---------- Invite / password-reset accept ----------

/** Public page behind an invite or reset link. The token rides in
 * the hash fragment, so it never reaches a server log. No session
 * is needed: the token is the credential. */
function renderAccept(purpose: 'invite' | 'password_reset', token: string) {
  const isInvite = purpose === 'invite'
  setPage({
    title: isInvite ? 'Set your password' : 'Reset your password',
    description: 'Set your IRIS company mailbox password.',
    path: isInvite ? '/#/invite' : '/#/reset-password',
    noindex: true,
  })
  const status = h('div', { className: 'form-error', role: 'alert' })
  const password = h('input', {
    type: 'password',
    id: 'accept-password',
    className: 'has-pw-toggle',
    autocomplete: 'new-password',
    autocapitalize: 'off',
    spellcheck: false,
  }) as HTMLInputElement
  const confirm = h('input', {
    type: 'password',
    id: 'accept-confirm',
    className: 'has-pw-toggle',
    autocomplete: 'new-password',
    autocapitalize: 'off',
    spellcheck: false,
  }) as HTMLInputElement
  const submit = h(
    'button',
    { type: 'submit', className: 'btn btn-ink btn-block' },
    h(
      'span',
      { className: 'btn-label' },
      isInvite ? 'Set password' : 'Reset password',
    ),
  ) as HTMLButtonElement
  // Live requirement state under each field, in words, shown
  // before submit. Inline errors sit under the wrong field.
  const pwHint = h('p', {
    className: 'field-hint',
    id: 'accept-password-hint',
    'aria-live': 'polite',
  })
  const cfHint = h('p', {
    className: 'field-hint',
    id: 'accept-confirm-hint',
    'aria-live': 'polite',
  })
  const pwF = field(
    'accept-password',
    'New password',
    'lock',
    password,
    createPasswordToggle(password),
    pwHint,
  )
  const cfF = field(
    'accept-confirm',
    'Repeat password',
    'lock',
    confirm,
    createPasswordToggle(confirm),
    cfHint,
  )
  // Strength meter, checklist, and guidance. State is in words
  // and check marks, never color alone.
  const meterSegs = [0, 1, 2, 3].map(() =>
    h('span', { className: 'pw-meter-seg' }),
  )
  const meterLabel = h(
    'span',
    { className: 'pw-meter-label' },
    'Password strength',
  )
  const meter = h(
    'div',
    {
      className: 'pw-meter',
      role: 'img',
      'aria-label': 'Password strength: not entered yet',
    },
    h(
      'div',
      { className: 'pw-meter-bar', 'aria-hidden': 'true' },
      ...meterSegs,
    ),
    meterLabel,
  )
  const checklist = h('ul', { className: 'pw-checks' })
  const guidance = h(
    'p',
    { className: 'field-hint', 'aria-live': 'polite' },
    'Use a passphrase of a few uncommon words plus a number. Example shape: three words you can picture, then a number only you know.',
  )
  const strengthBlock = h(
    'div',
    { className: 'pw-strength' },
    meter,
    checklist,
    guidance,
  )
  pwF.wrap.append(strengthBlock)
  const updateHints = () => {
    const len = passwordLengthState(password.value)
    pwHint.textContent = len.text
    pwHint.dataset.state = len.ok ? 'ok' : 'todo'
    const strength = passwordStrength(password.value)
    meterSegs.forEach((seg, i) => {
      seg.dataset.on = String(i < strength.score)
    })
    meter.dataset.score = String(strength.score)
    meterLabel.textContent = password.value
      ? `Password strength: ${strength.label}`
      : 'Password strength'
    meter.setAttribute(
      'aria-label',
      password.value
        ? `Password strength: ${strength.label}`
        : 'Password strength: not entered yet',
    )
    checklist.replaceChildren(
      ...strength.checks.map((check) =>
        h(
          'li',
          { className: 'pw-check', 'data-ok': String(check.ok) },
          h(
            'span',
            { className: 'pw-check-mark', 'aria-hidden': 'true' },
            check.ok ? '✓' : '○',
          ),
          h('span', {}, check.label),
          h(
            'span',
            { className: 'visually-hidden' },
            check.ok ? 'done' : 'not yet',
          ),
        ),
      ),
    )
    guidance.textContent = password.value
      ? strength.feedback
      : 'Use a passphrase of a few uncommon words plus a number. Example shape: three words you can picture, then a number only you know.'
    const match = passwordMatchState(password.value, confirm.value)
    cfHint.textContent = match.text
    cfHint.dataset.state =
      match.state === 'match'
        ? 'ok'
        : match.state === 'mismatch'
          ? 'bad'
          : 'todo'
    if (passwordStrength(password.value).acceptable) pwF.set('')
    if (match.state === 'match') cfF.set('')
  }
  password.addEventListener('input', () => {
    status.replaceChildren()
    updateHints()
  })
  confirm.addEventListener('input', () => {
    status.replaceChildren()
    updateHints()
  })
  updateHints()
  const form = h(
    'form',
    { className: 'login-form', noValidate: true },
    pwF.wrap,
    cfF.wrap,
    status,
    submit,
  )
  let submitting = false
  form.addEventListener('submit', async (e) => {
    e.preventDefault()
    if (submitting) return
    status.replaceChildren()
    const strength = passwordStrength(password.value)
    const pwMsg = strength.acceptable ? '' : strength.feedback
    const cfMsg =
      password.value === confirm.value ? '' : 'The passwords do not match.'
    pwF.set(pwMsg)
    cfF.set(cfMsg)
    if (pwMsg || cfMsg) {
      ;(pwMsg ? password : confirm).focus()
      return
    }
    submitting = true
    const restore = busy(submit, 'Saving…')
    try {
      const path = isInvite
        ? '/api/v1/auth/invite/accept'
        : '/api/v1/auth/password-reset/accept'
      await api(path, {
        method: 'POST',
        body: JSON.stringify({ token, password: password.value }),
      })
      // Drop the token from the address bar before moving on.
      // Clear any cached account and move the hash without firing
      // hashchange: setting location.hash would queue route(),
      // which reuses the previous account and replaces this
      // sign-in page with its mailbox.
      account = null
      history.replaceState(null, '', `${location.pathname}#/`)
      toast(
        isInvite
          ? 'Password set. Sign in with your company email.'
          : 'Password reset. Sign in again.',
      )
      renderLogin()
    } catch (err) {
      const code = (err as HttpError).code
      // Server-side failures (mail server refused or unreachable,
      // provisioning not configured, database down) do not burn
      // the link: say so, so the user retries instead of asking
      // for a new link or guessing at the password.
      const serverDown =
        code === 'company_unavailable' ||
        code === 'mail_server_unavailable' ||
        code === 'mail_server_error' ||
        code === 'database_unavailable' ||
        code === 'internal_error'
      if (code === 'weak_password') {
        // Server strength gate refused it. Show its reason
        // inline; the link still works.
        pwF.set(
          (err as HttpError).messageText ||
            'That password is too weak. Use a passphrase of a few uncommon words plus a number.',
        )
        password.focus()
        submitting = false
        restore()
        return
      }
      const text =
        code === 'invalid_token'
          ? 'This link is invalid, expired, or already used. Ask your admin for a new one.'
          : code === 'too_many_attempts'
            ? 'Too many attempts. Wait a minute and try again.'
            : serverDown
              ? 'The mail server could not save your password. Your link still works. Wait a minute and try again, or ask your admin if it keeps failing.'
              : 'Something went wrong. Your link still works. Try again, or ask your admin if it keeps failing.'
      status.replaceChildren(icon('alert'), h('span', {}, text))
      submitting = false
      restore()
    }
  })
  simplePage(
    'auth-main',
    h(
      'section',
      { className: 'auth-card center' },
      h('h1', {}, isInvite ? 'Set your password' : 'Reset your password'),
      h(
        'p',
        { className: 'muted' },
        isInvite
          ? 'Your company mailbox is ready. Choose a password to finish setting it up.'
          : 'Choose a new password. Your other sessions will be signed out.',
      ),
      form,
    ),
  )
  password.focus({ preventScroll: true })
}

// ---------- Admin dashboard ----------
type AdminUser = {
  id: string
  email: string
  display_name: string
  role: string
  status: string
  created_at: string
  mailboxes: { email_address: string; quota_bytes: number; status: string }[]
  active_sessions: number
  last_seen_at: string | null
  totp_enabled?: boolean
}
type CompanyPeople = {
  total: number
  truncated: boolean
  limit: number
  offset: number
  next_offset: number | null
  people: AdminUser[]
}
type SharedMember = {
  user_id: string
  email: string
  display_name: string
  role: string
  status: string
  access_role: string
}
type SharedMailbox = {
  id: string
  email_address: string
  display_name: string
  status: string
  quota_bytes: number
  members: SharedMember[]
}
type DnsRecord = {
  kind: string
  host: string
  type: string
  value: string
  ttl: number
  required: boolean
}
type DnsRecordCheck = DnsRecord & { status: string; found: string[] }
type CompanyDomain = {
  id: string
  name: string
  created_at: string
  last_checked_at: string | null
  last_check: {
    checked_at: string
    ready: boolean
    records: DnsRecordCheck[]
  } | null
}
let peopleSearch = ''
let peopleOffset = 0
// Records from a just-created domain, shown open after the
// admin page reloads. Cleared when another domain is added.
let openDomain: {
  id: string
  records: DnsRecord[]
  warning: string | null
} | null = null
const PEOPLE_PAGE_SIZE = 25
type IntegrationAppFull = {
  id: string
  host: string
  created_at: string
  templates: { id: string; subject: string; intro: string; closing: string }[]
}

type AdminSummary = {
  users: {
    total: number
    active: number
    disabled: number
    truncated: boolean
    list: AdminUser[]
  }
  quotas: {
    sends_per_hour: number
    reads: { max: number; window_minutes: number }
    temp_inbox: {
      domain: string
      default_expiry_hours: number
      creates_per_ip_per_hour: number
      active_per_client: number
      message_limit: number
    }
    compose: {
      max_recipients: number
      max_body_bytes: number
      max_attachments: number
      max_attachment_bytes: number
      max_total_attachment_bytes: number
    }
    organize: {
      max_labels: number
      max_custom_folders: number
      max_filters: number
    }
    integration_email_enabled: boolean
    relay_configured: boolean
    relay_providers: string[]
  }
  delivery: {
    transactional_last_24h: Record<string, number>
    transactional_last_7d: Record<string, number>
    transactional_per_app_last_7d: Record<string, Record<string, number>>
    transactional_recent: {
      id: string
      app_id: string
      template_id: string
      status: string
      provider: string | null
      provider_message_id: string | null
      error_message: string | null
      created_at: string
    }[]
    integration_keys: {
      key_id: string
      app_id: string
      status: string
      daily_send_limit: number
      last_used_at: string | null
      expires_at: string | null
    }[]
    integration_apps: { id: string; host: string; templates: string[] }[]
    user_sends_last_24h: number
  }
  temp_inboxes: {
    by_status: Record<
      string,
      { count: number; messages: number; bytes: number }
    >
    created_last_24h: number
    active_list: {
      id: string
      address: string
      created_at: string
      expires_at: string
      message_count: number
    }[]
  }
}

type AuditEvent = {
  id: string
  user_id: string | null
  actor_email: string
  action: string
  target_type: string | null
  target_id: string | null
  detail: Record<string, unknown>
  ip: string | null
  created_at: string
}
type AuditPage = { events: AuditEvent[]; next_before: string | null }

/** Admin dashboard: users, quotas, delivery status, and the actions
 * an admin can take on them. The server gates every admin endpoint,
 * so a non-admin only ever sees the "not an admin" notice below,
 * never the data. */
async function renderAdmin() {
  const myRender = ++renderSeq
  let email = account?.email ?? ''
  try {
    email = (await ensureAccount()).email
    await refreshSessionRole()
    email = account?.email ?? email
  } catch (err) {
    // Navigated away (or a newer Admin render started) while waiting:
    // do not paint Admin, a toast, or the login page over the new route.
    if (myRender !== renderSeq) return
    if ((err as HttpError).status === 401) {
      account = null
      return renderLogin()
    }
    if (!account) {
      toast('Could not load your account. Try again.')
      return
    }
    // A failed role refresh keeps the cached role for this render;
    // the server still gates every admin write.
    toast('Could not refresh your role. Showing the last known role.')
  }
  if (myRender !== renderSeq) return
  setPage({
    title: 'Admin',
    description: 'IRIS admin dashboard: users, quotas and delivery status.',
    path: '/',
    noindex: true,
  })
  const back = h(
    'a',
    { href: '#/', className: 'btn btn-ghost btn-sm' },
    icon('back'),
    h('span', { className: 'btn-label' }, 'Back to mail'),
  )
  const topbar = h(
    'header',
    { className: 'topbar organize-top' },
    brand(location.hostname),
    back,
    h('div', { className: 'topbar-right' }, themeToggle(), accountChip(email)),
  )
  const title = h('h1', { className: 'pane-title' }, 'Admin')
  const intro = h(
    'p',
    { className: 'muted' },
    'People, shared mailboxes and domains first. Stats, quotas and delivery status are below.',
  )
  const body = h('div', { className: 'admin-inner' })
  app.className = 'app-shell'
  app.replaceChildren(
    topbar,
    h('main', { className: 'app-main organize' }, body),
    mobileNav('admin', account?.is_admin === true),
  )
  body.replaceChildren(title, intro, skeleton(4))

  const stat = (label: string, value: string) =>
    h(
      'div',
      { className: 'admin-stat' },
      h('strong', {}, value),
      h('span', {}, label),
    )
  const countsText = (m: Record<string, number>) => {
    const parts = Object.entries(m)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k} ${v}`)
    return parts.length ? parts.join(' · ') : 'none yet'
  }
  const table = (headers: string[], rows: (string | HTMLElement)[][]) =>
    h(
      'div',
      { className: 'admin-scroll' },
      h(
        'table',
        { className: 'admin-table' },
        h(
          'thead',
          {},
          h('tr', {}, ...headers.map((x) => h('th', { scope: 'col' }, x))),
        ),
        h(
          'tbody',
          {},
          ...rows.map((r) => h('tr', {}, ...r.map((c) => h('td', {}, c)))),
        ),
      ),
    )
  const section = (heading: string, text: string, ...kids: HTMLElement[]) =>
    h(
      'section',
      { className: 'org-section' },
      h('h2', {}, heading),
      h('p', { className: 'muted' }, text),
      ...kids,
    )
  /** Friendly text for the error codes the admin actions can answer. */
  const adminError = (err: unknown) =>
    ({
      user_not_active: 'That user is already disabled.',
      user_not_disabled: 'That user is already active.',
      cannot_disable_self: 'You cannot disable your own account.',
      totp_not_enabled:
        'That person does not have two-factor authentication on.',
      cannot_reset_own_totp:
        'You cannot reset your own two-factor authentication here. Use Security in Organize.',
      step_up_required: 'Enter your password to confirm this reset.',
      invalid_credentials: 'That password is not correct.',
      totp_invalid: 'That code is not correct.',
      last_owner:
        'That is the last active owner. Make another person owner first.',
      invalid_role: 'That role is not valid. Choose owner, admin or member.',
      forbidden:
        'Your role does not allow that. Admins can only create and manage members.',
      role_changed:
        'That role just changed. Reload the page to see the latest state.',
      key_not_active: 'That key is already revoked.',
      temp_inbox_not_active: 'That inbox is already gone.',
      not_found:
        'That item no longer exists. Reload the page to see the latest state.',
      unknown_app:
        'That app no longer exists. Reload the page to see the latest state.',
      invalid_app: 'App names use lowercase letters, digits and hyphens.',
      unsupported_app: 'That app is not registered. Check the app name.',
      invalid_host: 'The host must be a bare hostname, no scheme or port.',
      invalid_templates:
        'Each app needs 1 to 4 templates with an id, subject, intro and closing.',
      duplicate_app: 'An app with that id is already registered.',
      duplicate_host: 'Another app already uses that host.',
      app_has_active_keys:
        'That app still has active keys. Revoke them first, then delete the app.',
      invalid_limits:
        'Expiry must be 1 to 365 days and the daily limit 1 to 10000.',
      invalid_scopes: 'Those scopes are not allowed for this app.',
      address_taken: 'That address is already in use.',
      unknown_domain:
        'That domain is not on this mail server yet. Add it in Domains below first.',
      invalid_domain:
        'That is not a valid public domain name. Use a name like company.id.',
      domain_taken: 'That domain is already added.',
      company_unavailable:
        'Company provisioning is not configured on this server.',
      user_not_pending: 'That person is not waiting for an invite.',
      invalid_quota: 'Quota must be between 1 byte and 10 TB.',
      no_mailbox: 'That person has no mailbox to set a quota on.',
      invalid_request: 'Check the name, email and quota, then try again.',
    })[(err as HttpError).code] ?? 'Something went wrong. Try again.'
  /** Confirm, run one admin action, toast the outcome, reload the page. */
  const adminAction = async (
    confirm: [string, string, string],
    path: string,
    done: string,
  ) => {
    if (!(await confirmDialog(confirm[0], confirm[1], confirm[2]))) return
    try {
      await api(path, { method: 'POST' })
      toast(done)
      void renderAdmin()
    } catch (err) {
      toast(adminError(err))
    }
  }

  try {
    const peopleParams = new URLSearchParams({
      limit: String(PEOPLE_PAGE_SIZE),
      offset: String(peopleOffset),
    })
    if (peopleSearch) peopleParams.set('q', peopleSearch)
    const [s, people, shared, domains, pickerPeople] = await Promise.all([
      api<AdminSummary>('/api/v1/admin/summary'),
      api<CompanyPeople>(`/api/v1/company/people?${peopleParams.toString()}`),
      api<{ shared_mailboxes: SharedMailbox[] }>(
        '/api/v1/company/shared-mailboxes',
      ),
      api<{ domains: CompanyDomain[] }>('/api/v1/company/domains'),
      // Every page, not just the first 100: the picker must be
      // able to add anyone in the company.
      fetchAllPeoplePages((offset) =>
        api<CompanyPeople>(
          `/api/v1/company/people?limit=${PICKER_PAGE_SIZE}&offset=${offset}`,
        ),
      ),
    ])
    const t24 = s.delivery.transactional_last_24h
    const tempActive = s.temp_inboxes.by_status.active?.count ?? 0
    const isOwner = account?.role === 'owner'
    // One-time invite/reset link box, shared by create, reissue and
    // reset. The token is shown once here; the server stores a hash.
    const linkBox = h('div', { className: 'admin-secret', hidden: true })
    const showLink = (label: string, link: string, expiresAt: string) => {
      const input = h('input', {
        type: 'text',
        readonly: true,
        value: link,
        autocomplete: 'off',
        spellcheck: false,
        'aria-label': label,
      }) as HTMLInputElement
      input.onclick = () => input.select()
      linkBox.hidden = false
      linkBox.replaceChildren(
        h(
          'p',
          {},
          `${label} Copy it now and send it to the person. It expires ${fmtDate(expiresAt)} and works once.`,
        ),
        h(
          'div',
          { className: 'admin-secret-row' },
          input,
          btn('btn btn-ghost btn-sm', 'Copy', undefined, {
            onclick: async () => {
              try {
                await navigator.clipboard.writeText(link)
                toast('Link copied.')
              } catch {
                toast('Copy failed. Select the link and copy it by hand.')
              }
            },
          }),
        ),
        btn('btn btn-ghost btn-sm', 'Done', undefined, {
          onclick: () => {
            void renderAdmin()
          },
        }),
      )
      linkBox.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }
    const inviteLink = (token: string) =>
      `${location.origin}${location.pathname}#/invite?token=${encodeURIComponent(token)}`
    const resetLink = (token: string) =>
      `${location.origin}${location.pathname}#/reset-password?token=${encodeURIComponent(token)}`
    // Single-flight per person: overlapping issuance can display
    // a link the later request already invalidated.
    const issuingLinks = new Set<string>()
    const issueLink = async (u: AdminUser, kind: 'invite' | 'reset') => {
      if (issuingLinks.has(u.id)) return
      issuingLinks.add(u.id)
      try {
        if (kind === 'invite') {
          const r = await api<{
            invite_token: string
            invite_expires_at: string
          }>(`/api/v1/company/people/${encodeURIComponent(u.id)}/invite`, {
            method: 'POST',
          })
          showLink(
            `New invite link for ${u.email}.`,
            inviteLink(r.invite_token),
            r.invite_expires_at,
          )
        } else {
          let issued: { reset_token: string; reset_expires_at: string } | null =
            null
          const confirmed = await promptDialog({
            title: `Reset password for ${u.email}?`,
            label: 'Your password',
            type: 'password',
            confirm: 'Create reset link',
            hint: 'A one-hour reset link is created. Their current password keeps working until they use it.',
            submit: async (password) => {
              if (!password) return 'Enter your password.'
              try {
                issued = await api<{
                  reset_token: string
                  reset_expires_at: string
                }>(
                  `/api/v1/company/people/${encodeURIComponent(u.id)}/password-reset`,
                  {
                    method: 'POST',
                    body: JSON.stringify({ password }),
                  },
                )
                return null
              } catch (err) {
                return adminError(err)
              }
            },
          })
          if (!confirmed || !issued) return
          const r = issued as { reset_token: string; reset_expires_at: string }
          showLink(
            `Password reset link for ${u.email}.`,
            resetLink(r.reset_token),
            r.reset_expires_at,
          )
        }
      } catch (err) {
        toast(adminError(err))
      } finally {
        issuingLinks.delete(u.id)
      }
    }
    const editQuota = async (u: AdminUser) => {
      // mailboxes[0] is the primary (oldest) mailbox, the one the
      // quota endpoint writes to; the server orders it first.
      const currentGb = u.mailboxes.length
        ? u.mailboxes[0].quota_bytes / 1073741824
        : 1
      await promptDialog({
        title: `Quota for ${u.email}`,
        label: 'Mailbox quota (GB)',
        value: String(Math.round(currentGb * 100) / 100),
        confirm: 'Save quota',
        submit: async (v) => {
          const gb = Number(v)
          if (!Number.isFinite(gb) || gb <= 0 || gb > 10240)
            return 'Enter a quota between 0 and 10240 GB.'
          try {
            await api(
              `/api/v1/company/people/${encodeURIComponent(u.id)}/quota`,
              {
                method: 'PATCH',
                body: JSON.stringify({
                  quota_bytes: Math.round(gb * 1073741824),
                }),
              },
            )
            toast(`Quota updated for ${u.email}`)
            void renderAdmin()
            return null
          } catch (err) {
            return adminError(err)
          }
        },
      })
    }
    const userRows = people.people.map((u) => {
      const actions =
        u.email === email
          ? h('span', { className: 'muted' }, 'This is you')
          : h(
              'span',
              { className: 'admin-actions' },
              ...(u.status === 'pending'
                ? [
                    btn('btn btn-ghost btn-sm', 'Invite link', undefined, {
                      onclick: () => void issueLink(u, 'invite'),
                    }),
                  ]
                : []),
              ...(u.status === 'active'
                ? [
                    btn('btn btn-ghost btn-sm', 'Reset password', undefined, {
                      onclick: () => void issueLink(u, 'reset'),
                    }),
                    btn('btn btn-ghost btn-sm', 'Disable', undefined, {
                      onclick: () =>
                        void adminAction(
                          [
                            `Disable ${u.email}?`,
                            'The account cannot sign in to IRIS until you enable it again.',
                            'Disable user',
                          ],
                          `/api/v1/company/people/${encodeURIComponent(u.id)}/disable`,
                          `${u.email} disabled`,
                        ),
                    }),
                  ]
                : u.status === 'disabled'
                  ? [
                      btn('btn btn-ghost btn-sm', 'Enable', undefined, {
                        onclick: () =>
                          void adminAction(
                            [
                              `Enable ${u.email}?`,
                              'The account can sign in again.',
                              'Enable user',
                            ],
                            `/api/v1/company/people/${encodeURIComponent(u.id)}/enable`,
                            `${u.email} enabled`,
                          ),
                      }),
                    ]
                  : []),
              ...(isOwner && u.totp_enabled
                ? [
                    btn('btn btn-ghost btn-sm', 'Reset 2FA', undefined, {
                      onclick: () =>
                        void promptDialog({
                          title: `Reset two-factor for ${u.email}?`,
                          label: 'Your password',
                          type: 'password',
                          confirm: 'Reset 2FA',
                          hint: 'Their authenticator and recovery codes stop working. They are signed out everywhere and sign in with the password alone until they set it up again.',
                          submit: async (password) => {
                            try {
                              await api(
                                `/api/v1/company/people/${encodeURIComponent(u.id)}/totp-reset`,
                                {
                                  method: 'POST',
                                  body: JSON.stringify({ password }),
                                },
                              )
                              toast(`Two-factor reset for ${u.email}`)
                              void renderAdmin()
                              return null
                            } catch (err) {
                              return adminError(err)
                            }
                          },
                        }),
                    }),
                  ]
                : []),
              btn('btn btn-ghost btn-sm', 'Quota', undefined, {
                onclick: () => void editQuota(u),
              }),
              // Nobody revokes an owner's sessions; a non-owner
              // admin cannot revoke a peer admin's either. Hide
              // the action the server would refuse.
              ...(u.role === 'owner' || (!isOwner && u.role === 'admin')
                ? []
                : [
                    btn('btn btn-ghost btn-sm', 'Revoke sessions', undefined, {
                      onclick: () =>
                        void adminAction(
                          [
                            `Revoke sessions for ${u.email}?`,
                            'The account is signed out everywhere at once.',
                            'Revoke sessions',
                          ],
                          `/api/v1/admin/users/${u.id}/revoke-sessions`,
                          `Sessions revoked for ${u.email}`,
                        ),
                    }),
                  ]),
            )
      const roleCell = isOwner
        ? (() => {
            const sel = h(
              'select',
              {
                className: 'org-select admin-role-select',
                'aria-label': `Role for ${u.email}`,
              },
              ...['owner', 'admin', 'member'].map((r) =>
                h('option', { value: r, selected: r === u.role }, r),
              ),
            ) as HTMLSelectElement
            sel.onchange = async () => {
              const next = sel.value
              sel.disabled = true
              try {
                if (
                  !(await confirmDialog(
                    `Change role for ${u.email}?`,
                    `Their company role changes from ${u.role} to ${next} at once.`,
                    'Change role',
                  ))
                ) {
                  sel.value = u.role
                  return
                }
                await api(
                  `/api/v1/company/people/${encodeURIComponent(u.id)}/role`,
                  { method: 'PATCH', body: JSON.stringify({ role: next }) },
                )
                u.role = next
                toast(`${u.email} is now ${next}`)
              } catch (err) {
                sel.value = u.role
                toast(adminError(err))
                return
              } finally {
                sel.disabled = false
              }
              // The role change already succeeded; a failed refresh
              // must not read as a failed change. renderAdmin handles
              // its own errors, this catch is the last resort.
              try {
                await renderAdmin()
              } catch {
                toast(
                  'Role changed, but the page could not refresh. Reload to see the latest state.',
                )
              }
            }
            return sel
          })()
        : u.role
      return [
        u.email,
        u.display_name,
        roleCell,
        u.status,
        u.mailboxes.length
          ? u.mailboxes
              .map((m) => `${m.email_address} (${fmtBytes(m.quota_bytes)})`)
              .join(', ')
          : '—',
        String(u.active_sessions),
        u.last_seen_at ? fmtDate(u.last_seen_at) : '—',
        fmtDate(u.created_at),
        actions,
      ]
    })
    const perAppRows = Object.entries(s.delivery.transactional_per_app_last_7d)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([app, c]) => [
        app,
        String(c.accepted ?? 0),
        String(c.failed ?? 0),
        String(c.sending ?? 0),
        String(c.unknown ?? 0),
      ])
    // Create-key form. Scopes follow the selected app: one per template
    // it owns, plus email:status. All are checked by default, which is
    // what the API does when scopes are omitted.
    const keyApps = s.delivery.integration_apps
    const keyApp = h(
      'select',
      { id: 'key-app', className: 'org-select' },
      ...keyApps.map((a) =>
        h('option', { value: a.id }, `${a.id} (${a.host})`),
      ),
    ) as HTMLSelectElement
    const keyExpires = h('input', {
      id: 'key-expires',
      type: 'number',
      min: '1',
      max: '365',
      value: '365',
      autocomplete: 'off',
      spellcheck: false,
    }) as HTMLInputElement
    const keyLimit = h('input', {
      id: 'key-limit',
      type: 'number',
      min: '1',
      max: '10000',
      value: '100',
      autocomplete: 'off',
      spellcheck: false,
    }) as HTMLInputElement
    const keyScopes = h('div', { className: 'admin-scopes' })
    const keyFormError = h('div', { className: 'form-error', role: 'alert' })
    const keySecret = h('div', { className: 'admin-secret', hidden: true })
    const drawKeyScopes = () => {
      const app = keyApps.find((a) => a.id === keyApp.value)
      const scopes = app
        ? [...app.templates.map((t) => `email:template:${t}`), 'email:status']
        : []
      keyScopes.replaceChildren(
        ...scopes.map((scope) => {
          const cb = h('input', {
            type: 'checkbox',
            value: scope,
            checked: true,
          }) as HTMLInputElement
          return h('label', { className: 'admin-scope' }, cb, ` ${scope}`)
        }),
      )
    }
    keyApp.onchange = drawKeyScopes
    drawKeyScopes()
    const keyForm = h(
      'form',
      { className: 'org-form' },
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'key-app' }, 'App'),
        keyApp,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'key-expires' }, 'Expires in (days, 1 to 365)'),
        keyExpires,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'key-limit' }, 'Daily limit (1 to 10000)'),
        keyLimit,
      ),
      h('div', { className: 'field' }, h('label', {}, 'Scopes'), keyScopes),
      keyFormError,
      h(
        'button',
        { type: 'submit', className: 'btn btn-primary' },
        h('span', { className: 'btn-label' }, 'Create integration key'),
      ),
    )
    keyForm.onsubmit = async (e) => {
      e.preventDefault()
      keyFormError.replaceChildren()
      const expires = Number(keyExpires.value)
      const limit = Number(keyLimit.value)
      if (
        !Number.isInteger(expires) ||
        expires < 1 ||
        expires > 365 ||
        !Number.isInteger(limit) ||
        limit < 1 ||
        limit > 10000
      ) {
        keyFormError.replaceChildren(
          h(
            'span',
            {},
            'Expiry must be 1 to 365 days and the daily limit 1 to 10000.',
          ),
        )
        return
      }
      const scopes = [...keyScopes.querySelectorAll('input:checked')].map(
        (cb) => (cb as HTMLInputElement).value,
      )
      if (!scopes.length) {
        keyFormError.replaceChildren(h('span', {}, 'Pick at least one scope.'))
        return
      }
      try {
        const created = await api<{
          key_id: string
          app: string
          secret: string
          expires_at: string
          daily_limit: number
          scopes: string[]
        }>('/api/v1/admin/integration-keys', {
          method: 'POST',
          body: JSON.stringify({
            app: keyApp.value,
            expires_days: expires,
            daily_limit: limit,
            scopes,
          }),
        })
        keyForm.hidden = true
        keySecret.hidden = false
        const secretInput = h('input', {
          type: 'text',
          readonly: true,
          value: created.secret,
          autocomplete: 'off',
          spellcheck: false,
          'aria-label': 'New integration key secret',
        }) as HTMLInputElement
        secretInput.onclick = () => secretInput.select()
        keySecret.replaceChildren(
          h(
            'p',
            {},
            'Key created. Copy the secret now, it will never be shown again.',
          ),
          h(
            'div',
            { className: 'admin-secret-row' },
            secretInput,
            btn('btn btn-ghost btn-sm', 'Copy', undefined, {
              onclick: async () => {
                try {
                  await navigator.clipboard.writeText(created.secret)
                  toast('Secret copied.')
                } catch {
                  toast('Copy failed. Select the secret and copy it by hand.')
                }
              },
            }),
          ),
          btn('btn btn-ghost btn-sm', 'Done', undefined, {
            onclick: () => {
              void renderAdmin()
            },
          }),
        )
      } catch (err) {
        keyFormError.replaceChildren(h('span', {}, adminError(err)))
      }
    }
    // Integration apps. The table reads the dedicated list endpoint
    // (full template text); the key form above reads the summary's
    // id-only list. Both refresh together when the page reloads.
    const appsList = await api<{ apps: IntegrationAppFull[] }>(
      '/api/v1/admin/integration-apps',
    )
    const appFormError = h('div', { className: 'form-error', role: 'alert' })
    const appId = h('input', {
      id: 'app-id',
      type: 'text',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'myapp',
    }) as HTMLInputElement
    const appHost = h('input', {
      id: 'app-host',
      type: 'text',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'myapp.example.com',
    }) as HTMLInputElement
    const templateRows = h('div', { className: 'admin-templates' })
    const appSubmit = h(
      'button',
      { type: 'submit', className: 'btn btn-primary' },
      h('span', { className: 'btn-label' }, 'Register app'),
    )
    const appCancel = h(
      'button',
      { type: 'button', className: 'btn btn-ghost', hidden: true },
      h('span', { className: 'btn-label' }, 'Cancel'),
    )
    const appFormTitle = h(
      'p',
      {},
      'Register a new app. It can send and take keys at once, no restart needed.',
    )
    type TemplateRow = {
      row: HTMLElement
      id: HTMLInputElement
      subject: HTMLInputElement
      intro: HTMLTextAreaElement
      closing: HTMLTextAreaElement
    }
    let templateRowList: TemplateRow[] = []
    let editingAppId: string | null = null
    const addTemplateRow = (t?: {
      id: string
      subject: string
      intro: string
      closing: string
    }) => {
      const id = h('input', {
        type: 'text',
        autocomplete: 'off',
        spellcheck: false,
        placeholder: 'auth.verify',
        value: t?.id ?? '',
      }) as HTMLInputElement
      const subject = h('input', {
        type: 'text',
        autocomplete: 'off',
        spellcheck: false,
        placeholder: 'Verify your email',
        value: t?.subject ?? '',
      }) as HTMLInputElement
      const intro = h(
        'textarea',
        {
          rows: '2',
          spellcheck: false,
          placeholder: 'Use this link to verify your email address.',
        },
        t?.intro ?? '',
      ) as HTMLTextAreaElement
      const closing = h(
        'textarea',
        {
          rows: '2',
          spellcheck: false,
          placeholder:
            'If you did not create this account, ignore this message.',
        },
        t?.closing ?? '',
      ) as HTMLTextAreaElement
      const row = h(
        'div',
        { className: 'admin-template' },
        h(
          'div',
          { className: 'admin-template-row' },
          h('div', { className: 'field' }, h('label', {}, 'Template id'), id),
          h('div', { className: 'field' }, h('label', {}, 'Subject'), subject),
        ),
        h('div', { className: 'field' }, h('label', {}, 'Intro'), intro),
        h('div', { className: 'field' }, h('label', {}, 'Closing'), closing),
        h(
          'div',
          {},
          btn('btn btn-ghost btn-sm', 'Remove template', undefined, {
            onclick: () => {
              if (templateRowList.length <= 1) return
              templateRowList = templateRowList.filter((r) => r.row !== row)
              row.remove()
            },
          }),
        ),
      )
      templateRowList.push({ row, id, subject, intro, closing })
      templateRows.append(row)
    }
    const resetAppForm = () => {
      editingAppId = null
      appId.value = ''
      appId.disabled = false
      appHost.value = ''
      templateRowList = []
      templateRows.replaceChildren()
      addTemplateRow()
      appSubmit.replaceChildren(
        h('span', { className: 'btn-label' }, 'Register app'),
      )
      appCancel.hidden = true
      appFormTitle.replaceChildren(
        'Register a new app. It can send and take keys at once, no restart needed.',
      )
      appFormError.replaceChildren()
    }
    const startEditApp = (a: IntegrationAppFull) => {
      editingAppId = a.id
      appId.value = a.id
      appId.disabled = true
      appHost.value = a.host
      templateRowList = []
      templateRows.replaceChildren()
      a.templates.forEach((t) => addTemplateRow(t))
      appSubmit.replaceChildren(
        h('span', { className: 'btn-label' }, 'Save changes'),
      )
      appCancel.hidden = false
      appFormTitle.replaceChildren(
        `Editing ${a.id}. The id cannot change; the host and templates are replaced.`,
      )
      appFormError.replaceChildren()
    }
    const deleteApp = async (a: IntegrationAppFull) => {
      if (
        !(await confirmDialog(
          `Delete ${a.id}?`,
          'The app and its templates are removed. This cannot be undone.',
          'Delete app',
        ))
      )
        return
      try {
        await api(
          `/api/v1/admin/integration-apps/${encodeURIComponent(a.id)}`,
          { method: 'DELETE' },
        )
        toast(`${a.id} deleted`)
        void renderAdmin()
      } catch (err) {
        toast(adminError(err))
      }
    }
    const appForm = h(
      'form',
      { className: 'admin-app-form' },
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'app-id' }, 'App id'),
        appId,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'app-host' }, 'Host'),
        appHost,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', {}, 'Templates'),
        templateRows,
        btn('btn btn-ghost btn-sm', 'Add template', undefined, {
          onclick: () => {
            addTemplateRow()
          },
        }),
      ),
      appFormError,
      h('div', { className: 'admin-actions' }, appSubmit, appCancel),
    )
    appCancel.onclick = () => resetAppForm()
    appForm.onsubmit = async (e) => {
      e.preventDefault()
      appFormError.replaceChildren()
      const id = appId.value.trim().toLowerCase()
      const host = appHost.value.trim().toLowerCase()
      const templates = templateRowList.map((r) => ({
        id: r.id.value.trim(),
        subject: r.subject.value.trim(),
        intro: r.intro.value.trim(),
        closing: r.closing.value.trim(),
      }))
      if (!id || !host) {
        appFormError.replaceChildren(
          h('span', {}, 'Fill in the app id and host.'),
        )
        return
      }
      if (
        !templates.length ||
        templates.some((t) => !t.id || !t.subject || !t.intro || !t.closing)
      ) {
        appFormError.replaceChildren(
          h(
            'span',
            {},
            'Each template needs an id, subject, intro and closing.',
          ),
        )
        return
      }
      try {
        if (editingAppId) {
          await api(
            `/api/v1/admin/integration-apps/${encodeURIComponent(editingAppId)}`,
            {
              method: 'PUT',
              body: JSON.stringify({ host, templates }),
            },
          )
          toast(`${editingAppId} updated`)
        } else {
          await api('/api/v1/admin/integration-apps', {
            method: 'POST',
            body: JSON.stringify({ id, host, templates }),
          })
          toast(`${id} registered`)
        }
        void renderAdmin()
      } catch (err) {
        appFormError.replaceChildren(h('span', {}, adminError(err)))
      }
    }
    resetAppForm()
    const appRows = appsList.apps.map((a) => [
      a.id,
      a.host,
      a.templates.map((t) => `${t.id} (${t.subject})`).join(', '),
      fmtDate(a.created_at),
      h(
        'span',
        { className: 'admin-actions' },
        btn('btn btn-ghost btn-sm', 'Edit', undefined, {
          onclick: () => startEditApp(a),
        }),
        btn('btn btn-ghost btn-sm', 'Delete', undefined, {
          onclick: () => void deleteApp(a),
        }),
      ),
    ])
    // Audit trail. Loads after the dashboard renders, so a failure
    // here never takes the whole page down; the section shows a note
    // instead. Filters are exact action names and actor emails (or
    // user ids); Load more follows the server cursor.
    let auditEvents: AuditEvent[] = []
    let auditNext: string | null = null
    const auditWrap = h('div', {})
    const auditAction = h('input', {
      type: 'text',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'login.success',
      'aria-label': 'Filter by action',
    }) as HTMLInputElement
    const auditUser = h('input', {
      type: 'text',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'actor email or user id',
      'aria-label': 'Filter by user',
    }) as HTMLInputElement
    const auditDetail = (d: Record<string, unknown>) => {
      const s = JSON.stringify(d)
      return s === '{}' ? '—' : s
    }
    const drawAudit = () => {
      auditWrap.replaceChildren(
        auditEvents.length
          ? table(
              ['Time', 'Actor', 'Action', 'Target', 'Detail'],
              auditEvents.map((e) => [
                fmtDate(e.created_at),
                e.actor_email,
                e.action,
                e.target_type && e.target_id
                  ? `${e.target_type} ${e.target_id}`
                  : '—',
                auditDetail(e.detail),
              ]),
            )
          : h('p', { className: 'muted' }, 'No audit events match.'),
        ...(auditNext
          ? [
              h(
                'div',
                { className: 'load-more' },
                h(
                  'span',
                  { className: 'load-more-count' },
                  `Showing ${auditEvents.length}`,
                ),
                btn('btn btn-secondary btn-sm', 'Load more', undefined, {
                  onclick: () => {
                    void loadAudit()
                  },
                }),
              ),
            ]
          : []),
      )
    }
    const loadAudit = async (reset = false) => {
      if (reset) {
        auditEvents = []
        auditNext = null
      }
      const params = new URLSearchParams({ limit: '50' })
      if (auditNext) params.set('before', auditNext)
      if (auditAction.value.trim())
        params.set('action', auditAction.value.trim())
      if (auditUser.value.trim()) params.set('user', auditUser.value.trim())
      try {
        const page = await api<AuditPage>(
          `/api/v1/admin/audit?${params.toString()}`,
        )
        auditEvents = [...auditEvents, ...page.events]
        auditNext = page.next_before
        drawAudit()
      } catch {
        auditWrap.replaceChildren(
          h(
            'p',
            { className: 'muted' },
            'Could not load the audit trail. Try again later.',
          ),
        )
      }
    }
    const auditFilters = h(
      'div',
      { className: 'org-form' },
      h('div', { className: 'field' }, h('label', {}, 'Action'), auditAction),
      h('div', { className: 'field' }, h('label', {}, 'User'), auditUser),
      btn('btn btn-secondary btn-sm', 'Filter', undefined, {
        onclick: () => {
          void loadAudit(true)
        },
      }),
    )
    // Create-person form. Admins create members only; the role
    // select only offers what the server will accept for this actor.
    const personName = h('input', {
      id: 'person-name',
      type: 'text',
      autocomplete: 'off',
      placeholder: 'Full name',
    }) as HTMLInputElement
    const personEmail = h('input', {
      id: 'person-email',
      type: 'email',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'name@company.id',
    }) as HTMLInputElement
    const personRole = h(
      'select',
      { id: 'person-role', className: 'org-select' },
      ...(isOwner ? ['member', 'admin', 'owner'] : ['member']).map((r) =>
        h('option', { value: r }, r),
      ),
    ) as HTMLSelectElement
    const personQuota = h('input', {
      id: 'person-quota',
      type: 'number',
      min: '0.1',
      max: '10240',
      step: 'any',
      value: '1',
      autocomplete: 'off',
    }) as HTMLInputElement
    const personError = h('div', { className: 'form-error', role: 'alert' })
    const personForm = h(
      'form',
      { className: 'org-form' },
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'person-name' }, 'Name'),
        personName,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'person-email' }, 'Email'),
        personEmail,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'person-role' }, 'Role'),
        personRole,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'person-quota' }, 'Quota (GB)'),
        personQuota,
      ),
      personError,
      h(
        'button',
        { type: 'submit', className: 'btn btn-primary' },
        h('span', { className: 'btn-label' }, 'Create person'),
      ),
    )
    personForm.onsubmit = async (e) => {
      e.preventDefault()
      personError.replaceChildren()
      const gb = Number(personQuota.value)
      if (
        !personName.value.trim() ||
        !personEmail.value.trim() ||
        !Number.isFinite(gb) ||
        gb <= 0 ||
        gb > 10240
      ) {
        personError.replaceChildren(
          h(
            'span',
            {},
            'Fill in name, email and a quota between 0 and 10240 GB.',
          ),
        )
        return
      }
      try {
        const created = await api<{
          email: string
          invite_token: string
          invite_expires_at: string
        }>('/api/v1/company/people', {
          method: 'POST',
          body: JSON.stringify({
            display_name: personName.value.trim(),
            email: personEmail.value.trim(),
            role: personRole.value,
            quota_bytes: Math.round(gb * 1073741824),
          }),
        })
        personForm.hidden = true
        showLink(
          `Invite link for ${created.email}.`,
          inviteLink(created.invite_token),
          created.invite_expires_at,
        )
      } catch (err) {
        personError.replaceChildren(h('span', {}, adminError(err)))
      }
    }
    const peopleControls = createPeopleSearchControls(
      peopleSearch,
      (query) => {
        peopleSearch = query
        peopleOffset = 0
        void renderAdmin()
      },
      () => {
        peopleSearch = ''
        peopleOffset = 0
        void renderAdmin()
      },
    )
    const peoplePager = h(
      'div',
      { className: 'load-more' },
      h(
        'span',
        { className: 'load-more-count' },
        people.total
          ? `Showing ${people.offset + 1} to ${people.offset + people.people.length} of ${people.total}`
          : 'No people match',
      ),
      btn('btn btn-secondary btn-sm', 'Previous', undefined, {
        disabled: people.offset === 0,
        onclick: () => {
          peopleOffset = Math.max(0, people.offset - PEOPLE_PAGE_SIZE)
          void renderAdmin()
        },
      }),
      btn('btn btn-secondary btn-sm', 'Next', undefined, {
        disabled: people.next_offset === null,
        onclick: () => {
          if (people.next_offset !== null) {
            peopleOffset = people.next_offset
            void renderAdmin()
          }
        },
      }),
    )

    // Shared mailboxes (Slice 3): team addresses with no shared
    // password. Members open them with their own login and send
    // as the shared address; the sent copy lands in the shared
    // Sent for the whole team.
    const sharedName = h('input', {
      id: 'shared-name',
      type: 'text',
      autocomplete: 'off',
      placeholder: 'Support',
    }) as HTMLInputElement
    const sharedEmail = h('input', {
      id: 'shared-email',
      type: 'email',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'support@company.id',
    }) as HTMLInputElement
    const sharedQuota = h('input', {
      id: 'shared-quota',
      type: 'number',
      min: '0.1',
      max: '10240',
      step: 'any',
      value: '1',
      autocomplete: 'off',
    }) as HTMLInputElement
    const sharedError = h('div', { className: 'form-error', role: 'alert' })
    const sharedForm = h(
      'form',
      { className: 'org-form' },
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'shared-name' }, 'Name'),
        sharedName,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'shared-email' }, 'Email'),
        sharedEmail,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'shared-quota' }, 'Quota (GB)'),
        sharedQuota,
      ),
      sharedError,
      h(
        'button',
        { type: 'submit', className: 'btn btn-primary' },
        h('span', { className: 'btn-label' }, 'Create shared mailbox'),
      ),
    )
    sharedForm.onsubmit = async (e) => {
      e.preventDefault()
      sharedError.replaceChildren()
      const gb = Number(sharedQuota.value)
      if (
        !sharedName.value.trim() ||
        !sharedEmail.value.trim() ||
        !Number.isFinite(gb) ||
        gb <= 0 ||
        gb > 10240
      ) {
        sharedError.replaceChildren(
          h(
            'span',
            {},
            'Fill in name, email and a quota between 0 and 10240 GB.',
          ),
        )
        return
      }
      try {
        await api('/api/v1/company/shared-mailboxes', {
          method: 'POST',
          body: JSON.stringify({
            display_name: sharedName.value.trim(),
            email: sharedEmail.value.trim(),
            quota_bytes: Math.round(gb * 1073741824),
          }),
        })
        toast('Shared mailbox created. Add members below.')
        void renderAdmin()
      } catch (err) {
        sharedError.replaceChildren(h('span', {}, adminError(err)))
      }
    }
    const sharedRows = shared.shared_mailboxes.map((mb) => {
      const memberIds = new Set(mb.members.map((m) => m.user_id))
      const candidates = pickerPeople.filter(
        (person) => person.status === 'active' && !memberIds.has(person.id),
      )
      const pick = h(
        'select',
        {
          className: 'org-select',
          'aria-label': `Add member to ${mb.email_address}`,
        },
        ...candidates.map((person) =>
          h(
            'option',
            { value: person.id },
            `${person.display_name} <${person.email}>`,
          ),
        ),
      ) as HTMLSelectElement
      // Grant role: viewer reads only, editor changes mail,
      // owner also manages booking pages and grants. Editor is
      // the default, matching the old member default.
      const rolePick = h(
        'select',
        {
          className: 'org-select',
          'aria-label': `Role in ${mb.email_address}`,
        },
        ...['viewer', 'editor', 'owner'].map((role) =>
          h('option', { value: role, selected: role === 'editor' }, role),
        ),
      ) as HTMLSelectElement
      const addBtn = btn('btn btn-secondary btn-sm', 'Add member', undefined, {
        disabled: candidates.length === 0,
        onclick: async () => {
          try {
            await api(
              `/api/v1/company/shared-mailboxes/${encodeURIComponent(mb.id)}/members`,
              {
                method: 'POST',
                body: JSON.stringify({
                  user_id: pick.value,
                  access_role: rolePick.value,
                }),
              },
            )
            toast('Member added.')
            void renderAdmin()
          } catch (err) {
            toast(adminError(err))
          }
        },
      })
      const memberCell = h(
        'span',
        { className: 'admin-actions' },
        ...(mb.members.length
          ? mb.members.flatMap((m) => {
              const roleSelect = h(
                'select',
                {
                  className: 'org-select',
                  'aria-label': `Role of ${m.email} in ${mb.email_address}`,
                },
                ...['viewer', 'editor', 'owner'].map((role) =>
                  h(
                    'option',
                    { value: role, selected: role === m.access_role },
                    role,
                  ),
                ),
              ) as HTMLSelectElement
              const removeBtn = btn('btn btn-ghost btn-sm', 'Remove', undefined, {
                onclick: async () => {
                  // Serialize with role changes for this member: a
                  // delayed role POST landing after removal would
                  // recreate the grant.
                  setMemberBusy(true)
                  try {
                    if (
                      !(await confirmDialog(
                        `Remove ${m.email} from ${mb.email_address}?`,
                        'They lose access to this shared mailbox right away. Their own mailbox is untouched.',
                        'Remove member',
                      ))
                    )
                      return
                    await api(
                      `/api/v1/company/shared-mailboxes/${encodeURIComponent(mb.id)}/members/${encodeURIComponent(m.user_id)}`,
                      { method: 'DELETE' },
                    )
                    toast('Member removed.')
                    void renderAdmin()
                  } catch (err) {
                    toast(adminError(err))
                  } finally {
                    setMemberBusy(false)
                  }
                },
              }) as HTMLButtonElement
              function setMemberBusy(busyNow: boolean) {
                roleSelect.disabled = busyNow
                removeBtn.disabled = busyNow
              }
              roleSelect.onchange = async () => {
                setMemberBusy(true)
                try {
                  await api(
                    `/api/v1/company/shared-mailboxes/${encodeURIComponent(mb.id)}/members`,
                    {
                      method: 'POST',
                      body: JSON.stringify({
                        user_id: m.user_id,
                        access_role: roleSelect.value,
                      }),
                    },
                  )
                  toast('Role updated.')
                  void renderAdmin()
                } catch (err) {
                  toast(adminError(err))
                  void renderAdmin()
                } finally {
                  setMemberBusy(false)
                }
              }
              return [
                h(
                  'span',
                  {},
                  `${m.display_name} <${m.email}> (${m.access_role})`,
                ),
                roleSelect,
                removeBtn,
              ]
            })
          : [h('span', { className: 'muted' }, 'No members yet.')]),
      )
      const editBtn = btn('btn btn-ghost btn-sm', 'Name & quota', undefined, {
        onclick: async () => {
          let newName = ''
          const named = await promptDialog({
            title: `Rename ${mb.email_address}`,
            label: 'Display name',
            value: mb.display_name,
            confirm: 'Continue',
            submit: async (v) => {
              if (!v.trim()) return 'Name cannot be empty.'
              newName = v.trim()
              return null
            },
          })
          if (!named) return
          await promptDialog({
            title: `Quota for ${mb.email_address}`,
            label: 'Quota (GB)',
            value: String(mb.quota_bytes / 1073741824),
            confirm: 'Save',
            submit: async (v) => {
              const gb = Number(v)
              if (!Number.isFinite(gb) || gb <= 0 || gb > 10240)
                return 'Quota must be between 0 and 10240 GB.'
              try {
                await api(
                  `/api/v1/company/shared-mailboxes/${encodeURIComponent(mb.id)}`,
                  {
                    method: 'PATCH',
                    body: JSON.stringify({
                      display_name: newName,
                      quota_bytes: Math.round(gb * 1073741824),
                    }),
                  },
                )
                toast('Shared mailbox updated.')
                void renderAdmin()
                return null
              } catch (err) {
                return adminError(err)
              }
            },
          })
        },
      })
      return [
        `${mb.display_name} <${mb.email_address}>`,
        fmtBytes(mb.quota_bytes),
        memberCell,
        h(
          'span',
          { className: 'admin-actions' },
          pick,
          rolePick,
          addBtn,
          editBtn,
        ),
      ]
    })

    // Domains (Slice 4): add a company domain, publish the
    // records Stalwart computed, check public DNS. IRIS never
    // writes the company DNS; it only reads and reports.
    const domainName = h('input', {
      id: 'domain-name',
      type: 'text',
      autocomplete: 'off',
      spellcheck: false,
      placeholder: 'company.id',
    }) as HTMLInputElement
    const domainError = h('div', { className: 'form-error', role: 'alert' })
    const domainForm = h(
      'form',
      { className: 'org-form' },
      h(
        'div',
        { className: 'field' },
        h('label', { htmlFor: 'domain-name' }, 'Domain'),
        domainName,
      ),
      domainError,
      h(
        'button',
        { type: 'submit', className: 'btn btn-primary' },
        h('span', { className: 'btn-label' }, 'Add domain'),
      ),
    )
    domainForm.onsubmit = async (e) => {
      e.preventDefault()
      domainError.replaceChildren()
      if (!domainName.value.trim()) {
        domainError.replaceChildren(
          h('span', {}, 'Enter a domain like company.id.'),
        )
        return
      }
      const submit = domainForm.querySelector<HTMLButtonElement>(
        'button[type="submit"]',
      )
      if (submit) submit.disabled = true
      try {
        const created = await api<{
          domain: CompanyDomain
          records: DnsRecord[]
          records_warning: string | null
        }>('/api/v1/company/domains', {
          method: 'POST',
          body: JSON.stringify({ name: domainName.value.trim() }),
        })
        openDomain = {
          id: created.domain.id,
          records: created.records,
          warning: created.records_warning,
        }
        toast(
          created.records_warning ??
            'Domain added. Publish the records below, then run the DNS check.',
        )
        // Navigated away while the POST ran: do not paint
        // Admin over the new route. openDomain keeps the
        // records for the next Admin visit.
        if (myRender === renderSeq) void renderAdmin()
      } catch (err) {
        domainError.replaceChildren(h('span', {}, adminError(err)))
      } finally {
        if (submit) submit.disabled = false
      }
    }
    const statusLabel = (status: string) =>
      ({
        ok: 'Correct',
        wrong: 'Wrong value',
        missing: 'Not found',
        error: 'Check failed',
      })[status] ?? status
    const domainBlocks = domains.domains.map((d) => {
      const detail = h('div', {})
      const showRecords = (
        records: DnsRecordCheck[] | DnsRecord[],
        checked: boolean,
      ) => {
        // Cards, not a wide table: on a phone the table squeezed host
        // names into one letter per line. Each record reads top to
        // bottom at any width.
        detail.replaceChildren(
          h(
            'div',
            { className: 'dns-records' },
            ...records.map((r) => {
              const check = r as DnsRecordCheck
              const kind =
                r.kind === 'ptr'
                  ? 'PTR (info)'
                  : `${r.kind.toUpperCase().replace('_', '-')}${r.required ? '' : ' (info)'}`
              const value =
                r.kind === 'ptr'
                  ? `Reverse DNS should answer ${r.value}. Set it with the IP provider, not in company DNS.`
                  : r.value
              return h(
                'article',
                { className: 'dns-record' },
                h(
                  'header',
                  { className: 'dns-record-head' },
                  h('strong', {}, kind),
                  ...(checked
                    ? [
                        h(
                          'span',
                          {
                            className: `dns-status dns-status-${check.status}`,
                          },
                          statusLabel(check.status),
                        ),
                      ]
                    : []),
                ),
                h(
                  'p',
                  { className: 'dns-record-host' },
                  `${r.host} · ${r.type} · TTL ${r.ttl}`,
                ),
                h('p', { className: 'dns-record-value' }, value),
                ...(checked
                  ? [
                      h(
                        'p',
                        { className: 'muted' },
                        `Found in DNS: ${check.found.length ? check.found.join(' | ') : 'nothing'}`,
                      ),
                    ]
                  : []),
                ...(r.kind === 'ptr'
                  ? []
                  : [
                      btn('btn btn-ghost btn-sm', 'Copy value', undefined, {
                        onclick: async () => {
                          try {
                            await navigator.clipboard.writeText(r.value)
                            toast('Record value copied.')
                          } catch {
                            toast(
                              'Copy failed. Select the value and copy it by hand.',
                            )
                          }
                        },
                      }),
                    ]),
              )
            }),
          ),
        )
      }
      if (openDomain && openDomain.id === d.id) {
        if (openDomain.warning) {
          detail.replaceChildren(
            h('p', { className: 'muted' }, openDomain.warning),
          )
        } else if (openDomain.records.length) {
          showRecords(openDomain.records, false)
        }
      } else if (d.last_check) showRecords(d.last_check.records, true)
      const summaryText = (ready: boolean, checkedAt: string) =>
        (ready ? 'DNS ready' : 'DNS not ready yet') +
        `, checked ${fmtDate(checkedAt)}`
      const summary = h(
        'p',
        { className: 'muted' },
        d.last_check
          ? summaryText(d.last_check.ready, d.last_check.checked_at)
          : 'DNS not checked yet',
      )
      const recordsBtn = btn(
        'btn btn-secondary btn-sm',
        'Show records to publish',
        undefined,
        {
          onclick: async (e: Event) => {
            const button = e.currentTarget as HTMLButtonElement
            button.disabled = true
            try {
              const r = await api<{ records: DnsRecord[] }>(
                `/api/v1/company/domains/${encodeURIComponent(d.id)}/dns-records`,
              )
              showRecords(r.records, false)
            } catch (err) {
              toast(adminError(err))
            } finally {
              button.disabled = false
            }
          },
        },
      )
      const checkBtn = btn(
        'btn btn-secondary btn-sm',
        'Check DNS now',
        undefined,
        {
          onclick: async (e: Event) => {
            const button = e.currentTarget as HTMLButtonElement
            button.disabled = true
            try {
              const r = await api<{
                check: {
                  checked_at: string
                  ready: boolean
                  records: DnsRecordCheck[]
                }
              }>(
                `/api/v1/company/domains/${encodeURIComponent(d.id)}/dns-check`,
                { method: 'POST' },
              )
              showRecords(r.check.records, true)
              summary.textContent = summaryText(
                r.check.ready,
                r.check.checked_at,
              )
              toast(
                r.check.ready
                  ? `${d.name} DNS is ready.`
                  : `${d.name} DNS is not ready yet. See the record status below.`,
              )
            } catch (err) {
              toast(adminError(err))
            } finally {
              button.disabled = false
            }
          },
        },
      )
      return h(
        'div',
        {},
        h('h3', {}, d.name),
        summary,
        h('span', { className: 'admin-actions' }, recordsBtn, checkBtn),
        detail,
      )
    })
    // Backup (Slice C): owner-only download of the IRIS database
    // and staged restore. The scope warning is part of the section
    // text so it cannot be missed: mailbox content is in Stalwart,
    // not in this file.
    const backupBody = h('div', {})
    const backupSection = section('Backup', BACKUP_SCOPE_WARNING, backupBody)
    if (!isOwner) {
      backupBody.append(
        h(
          'p',
          { className: 'muted' },
          'Only the company owner can download a backup or restore one.',
        ),
      )
    } else {
      const backupError = h('div', { className: 'form-error', role: 'alert' })
      const pendingBox = h('div', {})
      const reportBox = h('div', {})
      let backupFile: File | null = null
      let reportOk = false
      const csrfHeaders = async (): Promise<Record<string, string>> => {
        if (!csrfCookie())
          await fetch('/auth/csrf', { credentials: 'same-origin' }).catch(
            () => {},
          )
        return { 'x-csrf-token': csrfCookie() ?? '' }
      }
      const backupFetch = async (path: string, init: RequestInit = {}) => {
        const res = await fetch(path, {
          credentials: 'same-origin',
          ...init,
          headers: {
            ...(await csrfHeaders()),
            ...(init.headers as Record<string, string>),
          },
        })
        if (!res.ok) {
          const body = (await res.json().catch(() => ({}))) as {
            error?: string
          }
          throw new HttpError(res.status, body.error ?? 'request_failed')
        }
        return res
      }
      const showBackupError = (err: unknown) => {
        backupError.replaceChildren(
          h('span', {}, backupErrorText((err as HttpError).code ?? '')),
        )
      }
      const downloadBtn = btn(
        'btn btn-primary btn-sm',
        'Download IRIS database backup',
        undefined,
        {
          onclick: async (e: Event) => {
            const button = e.currentTarget as HTMLButtonElement
            button.disabled = true
            backupError.replaceChildren()
            try {
              const res = await backupFetch('/api/v1/company/backup/download', {
                method: 'POST',
              })
              const blob = await res.blob()
              const disposition = res.headers.get('content-disposition') ?? ''
              const name =
                disposition.match(/filename="([^"]+)"/)?.[1] ??
                'iris-backup.irisbak'
              const url = URL.createObjectURL(blob)
              const link = h('a', { href: url, download: name })
              document.body.append(link)
              link.click()
              link.remove()
              URL.revokeObjectURL(url)
              toast(
                'Backup downloaded. Store it like a password, and back up Stalwart separately.',
              )
            } catch (err) {
              showBackupError(err)
            } finally {
              button.disabled = false
            }
          },
        },
      )
      const fileInput = h('input', {
        type: 'file',
        accept: '.irisbak,application/octet-stream',
        'aria-label': 'Backup file to restore',
      }) as HTMLInputElement
      const confirmInput = h('input', {
        type: 'text',
        autocomplete: 'off',
        spellcheck: false,
        placeholder: RESTORE_CONFIRM_WORD,
        'aria-label': `Type ${RESTORE_CONFIRM_WORD} to confirm`,
      }) as HTMLInputElement
      const confirmBtn = btn(
        'btn btn-primary btn-sm',
        'Stage restore for next restart',
        undefined,
        {
          onclick: async (e: Event) => {
            if (!backupFile || !reportOk) return
            const button = e.currentTarget as HTMLButtonElement
            button.disabled = true
            backupError.replaceChildren()
            try {
              const res = await backupFetch(
                '/api/v1/company/backup/restore/confirm',
                {
                  method: 'POST',
                  headers: {
                    'content-type': 'application/octet-stream',
                    'x-iris-restore-confirm': confirmInput.value.trim(),
                  },
                  body: await backupFile.arrayBuffer(),
                },
              )
              const body = (await res.json()) as { pre_restore_backup: string }
              toast(
                `Restore staged. Restart IRIS to apply it. Every change made from now until that restart will be lost. Current database backed up as ${body.pre_restore_backup}.`,
              )
              if (myRender === renderSeq) void renderAdmin()
            } catch (err) {
              showBackupError(err)
              button.disabled = false
            }
          },
        },
      ) as HTMLButtonElement
      confirmBtn.disabled = true
      const refreshConfirm = () => {
        confirmBtn.disabled = !(
          reportOk && confirmInput.value.trim() === RESTORE_CONFIRM_WORD
        )
      }
      confirmInput.oninput = refreshConfirm
      fileInput.onchange = () => {
        backupFile = fileInput.files?.[0] ?? null
        reportOk = false
        reportBox.replaceChildren()
        refreshConfirm()
      }
      const dryRunBtn = btn(
        'btn btn-secondary btn-sm',
        'Check backup file (dry run)',
        undefined,
        {
          onclick: async (e: Event) => {
            if (!backupFile) {
              backupError.replaceChildren(
                h('span', {}, 'Pick a .irisbak backup file first.'),
              )
              return
            }
            const button = e.currentTarget as HTMLButtonElement
            button.disabled = true
            backupError.replaceChildren()
            reportOk = false
            refreshConfirm()
            try {
              const res = await backupFetch(
                '/api/v1/company/backup/restore/dry-run',
                {
                  method: 'POST',
                  headers: { 'content-type': 'application/octet-stream' },
                  body: await backupFile.arrayBuffer(),
                },
              )
              const report = (await res.json()) as RestoreReport
              reportOk = report.ok === true
              reportBox.replaceChildren(
                h('h3', {}, 'Dry-run report'),
                ...restoreReportLines(report).map((line) =>
                  h('p', { className: 'muted' }, line),
                ),
                h(
                  'p',
                  {},
                  `To stage this restore, type ${RESTORE_CONFIRM_WORD} below. IRIS backs up the current database first. The restore applies on the next restart, not at once, and every change made after you confirm, until that restart, will be lost.`,
                ),
              )
              refreshConfirm()
            } catch (err) {
              showBackupError(err)
            } finally {
              button.disabled = false
            }
          },
        },
      )
      backupBody.append(
        pendingBox,
        h('div', { className: 'admin-actions' }, downloadBtn),
        h('h3', {}, 'Restore from a backup file'),
        h(
          'p',
          { className: 'muted' },
          'Pick a backup file, run the dry run, read the report, then confirm. Nothing changes until IRIS restarts, but every change made after you confirm, until that restart, will be lost when the restore applies.',
        ),
        h(
          'div',
          { className: 'field' },
          h('label', {}, 'Backup file'),
          fileInput,
        ),
        h('div', { className: 'admin-actions' }, dryRunBtn),
        reportBox,
        h(
          'div',
          { className: 'field' },
          h('label', {}, `Type ${RESTORE_CONFIRM_WORD} to confirm`),
          confirmInput,
        ),
        h('div', { className: 'admin-actions' }, confirmBtn),
        backupError,
      )
      void (async () => {
        try {
          const status = await api<BackupStatus>(
            '/api/v1/company/backup/status',
          )
          if (myRender !== renderSeq || !status.pending_restore) return
          const pending = status.pending_restore
          pendingBox.replaceChildren(
            h(
              'p',
              {},
              `A restore is staged${pending.staged_by ? ` by ${pending.staged_by}` : ''}${pending.staged_at ? ` at ${fmtDate(pending.staged_at)}` : ''}. It applies on the next IRIS restart.`,
            ),
            h(
              'p',
              { className: 'form-error', role: 'alert' },
              pending.warning ?? PENDING_RESTORE_WARNING,
            ),
            btn('btn btn-ghost btn-sm', 'Cancel staged restore', undefined, {
              onclick: async () => {
                try {
                  await api('/api/v1/company/backup/restore/pending', {
                    method: 'DELETE',
                  })
                  toast('Staged restore cancelled.')
                  if (myRender === renderSeq) void renderAdmin()
                } catch (err) {
                  showBackupError(err)
                }
              },
            }),
          )
        } catch (err) {
          if (myRender === renderSeq) showBackupError(err)
        }
      })()
    }
    body.replaceChildren(
      title,
      intro,
      section(
        'People',
        `${people.total} matching people. ` +
          (isOwner
            ? 'You are the owner, so you can change roles. The last active owner cannot be demoted or disabled.'
            : 'Admins can create and manage members. Only the owner can change roles.'),
        personForm,
        linkBox,
        peopleControls,
        ...(userRows.length
          ? [
              table(
                [
                  'Email',
                  'Name',
                  'Role',
                  'Status',
                  'Mailboxes',
                  'Sessions',
                  'Last seen',
                  'Joined',
                  'Actions',
                ],
                userRows,
              ),
            ]
          : [h('p', { className: 'muted' }, 'No people match.')]),
        peoplePager,
      ),
      section(
        'Shared mailboxes',
        'Team addresses like support@ or billing@, with no shared password. Members open them with their own login, send as the shared address, and see the same Sent. ' +
          (isOwner
            ? 'You can add or remove anyone.'
            : 'Admins can add or remove members; only the owner manages owner/admin access.'),
        sharedForm,
        ...(sharedRows.length
          ? [
              table(
                ['Shared mailbox', 'Quota', 'Members', 'Add member'],
                sharedRows,
              ),
            ]
          : [h('p', { className: 'muted' }, 'No shared mailboxes yet.')]),
      ),
      section(
        'Domains',
        'Company domains on this mail server. Add a domain, publish the records at your DNS provider, then check DNS. IRIS only reads public DNS, it never changes your DNS. Publish DKIM records before people send mail from a new domain.',
        domainForm,
        ...(domainBlocks.length
          ? domainBlocks
          : [h('p', { className: 'muted' }, 'No domains yet.')]),
      ),
      backupSection,
      h(
        'div',
        { className: 'admin-stats' },
        stat('People', String(s.users.total)),
        stat('Active people', String(s.users.active)),
        stat('Transactional accepted, 24h', String(t24.accepted ?? 0)),
        stat('Transactional failed, 24h', String(t24.failed ?? 0)),
        stat('User sends, 24h', String(s.delivery.user_sends_last_24h)),
        stat('Active temp inboxes', String(tempActive)),
      ),
      section(
        'Quotas',
        'Limits in force for every user. Mailbox quotas are per mailbox, in the users table above.',
        table(
          ['Limit', 'Value'],
          [
            ['Sends', `${s.quotas.sends_per_hour} per hour`],
            [
              'Message reads',
              `${s.quotas.reads.max} per ${s.quotas.reads.window_minutes} minutes`,
            ],
            ['Temp inbox domain', s.quotas.temp_inbox.domain],
            [
              'Temp inbox lifetime',
              `${s.quotas.temp_inbox.default_expiry_hours} hour`,
            ],
            [
              'Temp inbox creates',
              `${s.quotas.temp_inbox.creates_per_ip_per_hour} per IP per hour`,
            ],
            [
              'Temp inboxes per browser',
              String(s.quotas.temp_inbox.active_per_client),
            ],
            [
              'Temp inbox message list',
              String(s.quotas.temp_inbox.message_limit),
            ],
            ['Compose recipients', String(s.quotas.compose.max_recipients)],
            ['Compose body', fmtBytes(s.quotas.compose.max_body_bytes)],
            [
              'Compose attachments',
              `${s.quotas.compose.max_attachments} files, ${fmtBytes(s.quotas.compose.max_attachment_bytes)} each, ${fmtBytes(s.quotas.compose.max_total_attachment_bytes)} total`,
            ],
            ['Labels', String(s.quotas.organize.max_labels)],
            ['Custom folders', String(s.quotas.organize.max_custom_folders)],
            ['Filters', String(s.quotas.organize.max_filters)],
            [
              'Transactional email',
              s.quotas.integration_email_enabled ? 'enabled' : 'disabled',
            ],
            [
              'Outbound relay',
              s.quotas.relay_providers.length
                ? s.quotas.relay_providers.join(', ')
                : 'not configured',
            ],
          ],
        ),
      ),
      section(
        'Delivery',
        'Transactional email is the API that lets companion apps send auth mail. User sends are counted in aggregate only; individual sends are not attributed.',
        h('p', { className: 'muted' }, `Last 24h: ${countsText(t24)}`),
        h(
          'p',
          { className: 'muted' },
          `Last 7 days: ${countsText(s.delivery.transactional_last_7d)}`,
        ),
        table(
          ['App', 'Accepted', 'Failed', 'Sending', 'Unknown'],
          perAppRows.length ? perAppRows : [['—', '0', '0', '0', '0']],
        ),
        table(
          [
            'Time',
            'App',
            'Template',
            'Status',
            'Provider',
            'Provider id',
            'Error',
          ],
          s.delivery.transactional_recent.map((r) => [
            fmtDate(r.created_at),
            r.app_id,
            r.template_id,
            r.status,
            r.provider ?? '—',
            r.provider_message_id ?? '—',
            r.error_message ?? '—',
          ]),
        ),
        table(
          ['App', 'Status', 'Daily limit', 'Last used', 'Expires', 'Actions'],
          s.delivery.integration_keys.map((k) => [
            k.app_id,
            k.status,
            String(k.daily_send_limit),
            k.last_used_at ? fmtDate(k.last_used_at) : '—',
            k.expires_at ? fmtDate(k.expires_at) : '—',
            k.status === 'active'
              ? btn('btn btn-ghost btn-sm', 'Revoke', undefined, {
                  onclick: () =>
                    void adminAction(
                      [
                        `Revoke the ${k.app_id} key?`,
                        'Apps using this key stop authenticating at once.',
                        'Revoke key',
                      ],
                      `/api/v1/admin/integration-keys/${k.key_id}/revoke`,
                      `Key revoked for ${k.app_id}`,
                    ),
                })
              : h('span', { className: 'muted' }, '—'),
          ]),
        ),
        h('h3', {}, 'Integration apps'),
        h(
          'p',
          { className: 'muted' },
          'Apps registered here can send transactional email and take keys. Changes take effect at once, no restart needed.',
        ),
        table(
          ['App', 'Host', 'Templates', 'Registered', 'Actions'],
          appRows.length
            ? appRows
            : [['—', '—', '—', '—', 'No apps registered yet.']],
        ),
        appFormTitle,
        appForm,
        h(
          'p',
          { className: 'muted' },
          'Setup guide for companion apps: ',
          h('a', { href: '#/docs/integrations' }, 'Integration docs'),
        ),
        h(
          'p',
          {},
          'Create an integration key for a companion app. The secret is shown once, copy it before you press Done.',
        ),
        keyForm,
        keySecret,
      ),
      section(
        'Temp inboxes',
        `${s.temp_inboxes.created_last_24h} created in the last 24 hours.`,
        table(
          ['Status', 'Inboxes', 'Messages', 'Bytes'],
          Object.entries(s.temp_inboxes.by_status)
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([status, c]) => [
              status,
              String(c.count),
              String(c.messages),
              fmtBytes(c.bytes),
            ]),
        ),
        ...(s.temp_inboxes.active_list.length
          ? [
              table(
                ['Address', 'Created', 'Expires', 'Messages', 'Actions'],
                s.temp_inboxes.active_list.map((t) => [
                  t.address,
                  fmtDate(t.created_at),
                  fmtDate(t.expires_at),
                  String(t.message_count),
                  btn('btn btn-ghost btn-sm', 'Delete', undefined, {
                    onclick: () =>
                      void adminAction(
                        [
                          `Delete ${t.address}?`,
                          'The address stops working right away and its messages will be deleted. You cannot undo this.',
                          'Delete address',
                        ],
                        `/api/v1/admin/temp-inboxes/${t.id}/delete`,
                        `${t.address} deleted`,
                      ),
                  }),
                ]),
              ),
            ]
          : [
              h(
                'p',
                { className: 'muted' },
                'No active temp inboxes right now.',
              ),
            ]),
      ),
      section(
        'Audit trail',
        'Who did what, when. Logins, sends, admin actions, key and mailbox changes. Reads are never recorded, and rows are kept forever.',
        auditFilters,
        auditWrap,
      ),
    )
    void loadAudit()
  } catch (err) {
    if ((err as HttpError).status === 401) {
      account = null
      return renderLogin()
    }
    if ((err as HttpError).status === 403) {
      body.replaceChildren(
        title,
        h(
          'p',
          { className: 'muted' },
          'This page is only for the company owner and admins. Your role does not allow it.',
        ),
      )
      return
    }
    // While a People search is active the error state must offer
    // Clear search: plain retry would resend the same query and
    // lock the dashboard on the same failure.
    body.replaceChildren(
      title,
      peopleSearch
        ? peopleSearchError(
            () => {
              peopleSearch = ''
              peopleOffset = 0
              void renderAdmin()
            },
            () => {
              void renderAdmin()
            },
          )
        : errorState('Could not load the dashboard. Try again.', () => {
            void renderAdmin()
          }),
    )
  }
}

// ---------- Router ----------
// Bumped on every navigation and every Admin render start. Admin
// captures it before its account awaits and abandons the render if
// it changed, so a slow Admin load cannot paint over the route the
// user moved to meanwhile.
let renderSeq = 0
function route() {
  renderSeq++
  stopTemp()
  window.scrollTo(0, 0)
  const r = location.hash.replace(/^#/, '') || '/'
  if (r.startsWith('/book/')) {
    // Public guest booking: no session needed, checked before the
    // signed-in routes so a shared link works logged out.
    let slug = r.slice(6)
    try {
      slug = decodeURIComponent(slug)
    } catch {
      /* malformed escape: server will 404 the raw slug */
    }
    return renderBook(slug)
  }
  if (r === '/temp') {
    const saved = savedTemp()
    if (saved) {
      renderTempInbox(saved).catch(() => {})
      return
    }
    return renderTempStart()
  }
  if (r.startsWith('/invite') || r.startsWith('/reset-password')) {
    const purpose = r.startsWith('/invite') ? 'invite' : 'password_reset'
    const token = new URLSearchParams(r.split('?')[1] ?? '').get('token') ?? ''
    return renderAccept(purpose, token)
  }
  if (r === '/signed-out') return renderSignedOut()
  if (r === '/docs/integrations') return renderIntegrationDocs()
  let view: MailView | undefined
  try {
    if (r === '/') view = { kind: 'role', role: 'inbox' }
    else if (r === '/starred') view = { kind: 'starred' }
    else if (r.startsWith('/folder/'))
      view = { kind: 'folder', id: decodeURIComponent(r.slice(8)) }
    else if (r.startsWith('/label/'))
      view = { kind: 'label', name: decodeURIComponent(r.slice(7)) }
    else {
      const role = FOLDERS.find((f) => `/${f.role}` === r)?.role
      if (role) view = { kind: 'role', role }
    }
  } catch {
    /* malformed escape in the hash */
  }
  const page =
    r === '/organize'
      ? renderOrganize()
      : r === '/calendar'
        ? renderCalendar()
        : r === '/dmarc'
          ? renderDmarc()
          : r === '/admin'
            ? renderAdmin()
            : view
              ? renderMailbox(view)
              : undefined
  if (!page) return renderNotFound()
  page.catch((err) => {
    if ((err as HttpError).status === 401) {
      account = null
      clearMailCache(true) // session loss: no cached mail survives
      return renderLogin()
    }
    setPage({
      title: 'Unavailable',
      description: 'IRIS is temporarily unavailable.',
      noindex: true,
    })
    simplePage(
      'auth-main',
      h(
        'section',
        { className: 'auth-card center' },
        h('h1', {}, 'IRIS is unavailable.'),
        errorState(
          errorText[(err as HttpError).code] ?? 'The service did not respond.',
          route,
        ),
      ),
    )
  })
}
window.addEventListener('hashchange', route)
initTheme()
initSite()
initOffline()
route()
