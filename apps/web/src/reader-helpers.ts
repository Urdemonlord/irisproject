// Pure helpers for the message reader: the srcdoc frame CSP and
// the registry that tells a reader its cache-first message is gone.
import { IMG_PROXY_PATH } from './remote-images'

// The frame's only same-origin images are the inline cid: parts of
// the message being read, rewritten to that message's attachment
// endpoint. A bare 'self' source would let sender HTML load any
// same-origin path as an image (authenticated GETs included) even
// with remote images blocked. CSP grammar cannot attach a path to
// the 'self' keyword, but a host-source can carry a path prefix, so
// the source is the app origin plus this message's attachments
// prefix. Anything that does not match the exact attachment-base
// shape contributes no same-origin source at all. Remote images
// are rewritten to the same-origin proxy (remote-images.ts), so
// allowRemote adds only the proxy path on this origin, never a
// bare https: source (which the inherited shell CSP would block
// anyway, and which would include every same-origin path).
const ATTACHMENT_BASE =
  /^\/api\/v1\/mailboxes\/[^/\s"'<>;]+\/messages\/[^/\s"'<>;]+$/
const ORIGIN = /^https?:\/\/[^/\s"'<>;]+$/

export function mailFrameImgSrc(
  origin: string,
  attachmentBase: string | undefined,
  allowRemote: boolean,
): string {
  const parts = ['data:', 'cid:']
  if (
    attachmentBase &&
    ATTACHMENT_BASE.test(attachmentBase) &&
    ORIGIN.test(origin)
  )
    parts.push(`${origin}${attachmentBase}/attachments/`)
  if (allowRemote && ORIGIN.test(origin))
    parts.push(`${origin}${IMG_PROXY_PATH}`)
  return parts.join(' ')
}

/** Meta CSP for the srcdoc message frame. Everything denied except
 * inline styles (real HTML mail relies on them) and the image
 * sources above. The 'none' directives restate what default-src
 * already enforces, so they stay 'none' even if default-src is
 * ever loosened. frame-ancestors/sandbox cannot be set via <meta>. */
export function mailFrameCsp(
  origin: string,
  attachmentBase: string | undefined,
  allowRemote: boolean,
): string {
  return (
    "default-src 'none'; script-src 'none'; object-src 'none'; " +
    "media-src 'none'; font-src 'none'; connect-src 'none'; " +
    "worker-src 'none'; manifest-src 'none'; frame-src 'none'; " +
    "base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; " +
    `img-src ${mailFrameImgSrc(origin, attachmentBase, allowRemote)}`
  )
}

/** Dark stylesheet injected into the mail frame when the app theme
 * is dark, Gmail-style: force a dark surface and light text over
 * sender light backgrounds and near-black text. Container
 * backgrounds go transparent so the dark canvas shows through;
 * link backgrounds are left alone so brand buttons keep their
 * color, and images are never inverted. Some sender designs will
 * look off; that is the accepted Gmail-like tradeoff. Light theme
 * injects nothing. Keep in step with DARK_MAIL_STYLE in
 * apps/api/src/html_body.rs (separate-origin mode). */
export function mailDarkStyle(dark: boolean): string {
  if (!dark) return ''
  return (
    '<style>html,body{background:#171310!important;color:#f2ede4!important}' +
    'body,table,tbody,thead,tfoot,tr,td,th,div,p,section,article,header,footer,main,center,ul,ol,li,span{border-color:#3a332b!important}' +
    'table,tbody,thead,tfoot,tr,td,th,div,p,section,article,header,footer,main,center{background-color:transparent!important}' +
    '*{color:#f2ede4!important}' +
    'a,a *{color:#e8786d!important}' +
    'blockquote{border-left:3px solid #3a332b!important;color:#bdb4a5!important}' +
    'pre,code{background:#100d0a!important}' +
    'hr{border-color:#3a332b!important}</style>'
  )
}

type GoneEntry = {
  reader: HTMLElement
  fn: () => void
  /** Connected when registered. Only such an entry is pruned when
   * it later disconnects; a reader registered before insertion is
   * kept until replace, fire, or clear. */
  wasConnected: boolean
}

/** Readers showing a cache-first message register here so a
 * revalidate that answers 404/403 can replace the painted copy
 * with a gone state instead of leaving a deleted message open.
 *
 * Cleanup is what keeps a long session bounded:
 * - the returned cleanup removes the entry and its per-url set
 *   when empty (replace in the same reader, reader close, error);
 * - registering prunes entries whose reader has since left the
 *   document (route change creates a new reader; the old entry
 *   would otherwise retain the detached reader DOM, mail included);
 * - fire/clear remove the whole per-url set;
 * - clearAll on logout/session loss drops every retained reader. */
export class MessageGoneRegistry {
  private map = new Map<string, Set<GoneEntry>>()

  /** Total live entries, for tests and leak checks. */
  get size(): number {
    let n = 0
    for (const set of this.map.values()) n += set.size
    return n
  }

  register(url: string, reader: HTMLElement, fn: () => void): () => void {
    this.prune()
    const entry: GoneEntry = { reader, fn, wasConnected: reader.isConnected }
    const set = this.map.get(url) ?? new Set<GoneEntry>()
    set.add(entry)
    this.map.set(url, set)
    let done = false
    return () => {
      if (done) return
      done = true
      set.delete(entry)
      // Only delete the map slot if it still holds this set: a
      // fire/clear may have replaced it with a newer registration.
      if (set.size === 0 && this.map.get(url) === set) this.map.delete(url)
    }
  }

  /** Message confirmed gone: notify live readers, drop the set. */
  fire(url: string): void {
    const set = this.map.get(url)
    this.map.delete(url)
    if (!set) return
    for (const e of set) if (e.reader.isConnected || !e.wasConnected) e.fn()
  }

  /** Revalidate settled without a gone answer: nobody needs the
   * registration any more. */
  clear(url: string): void {
    this.map.delete(url)
  }

  clearAll(): void {
    this.map.clear()
  }

  private prune(): void {
    for (const [url, set] of this.map) {
      for (const e of set)
        if (e.wasConnected && !e.reader.isConnected) set.delete(e)
      if (set.size === 0) this.map.delete(url)
    }
  }
}
