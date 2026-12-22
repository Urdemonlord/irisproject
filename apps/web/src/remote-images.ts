// Remote mail images load through the same-origin image proxy
// (GET /api/v1/img-proxy, apps/api/src/img_proxy.rs), Gmail-style.
// Direct https: loads cannot work in the srcdoc mail frame: the
// frame inherits the app shell's CSP, whose img-src 'self' data:
// intersects the frame's meta CSP and blocks every remote host.
// Rewriting to the proxy keeps the shell policy strict and hides
// the reader's IP from the sender's image host; the server fetches
// the bytes with its own SSRF guard. Only https: (and
// protocol-relative, upgraded to https:) sources are rewritten;
// http:, data: and cid: sources stay as they are.
//
// Covered loads: img src/srcset, picture source srcset, and
// input type=image src/srcset. A source src is media (video or
// audio), never an image load, so it is left alone.

/** Proxy path. The mail frame CSP (reader-helpers.ts) allows this
 * exact path on the app origin; both sides share this constant so
 * the policy and the rewritten URLs cannot drift apart. */
export const IMG_PROXY_PATH = '/api/v1/img-proxy'

export const imgProxyUrl = (url: string): string =>
  `${IMG_PROXY_PATH}?u=${encodeURIComponent(url)}`

const proxied = (url: string): string =>
  imgProxyUrl(url.startsWith('//') ? `https:${url}` : url)

// Attribute values in mail HTML escape & as &amp;; undo that before
// encoding, or the proxy would fetch a URL with literal "&amp;".
const unescapeAttr = (url: string): string => url.replace(/&amp;/gi, '&')

const isRemote = (url: string): boolean => /^(https:)?\/\//i.test(url)

/** Rewrite one src value, or return it unchanged. */
const rewriteSrcValue = (value: string): string => {
  const url = value.trim()
  return isRemote(url) ? proxied(unescapeAttr(url)) : value
}

/** Rewrite the remote candidates in a srcset value.
 * Candidates are parsed the way browsers parse srcset: a URL runs
 * to the next whitespace, so commas inside a URL (a data: URI, a
 * comma in a path or query) belong to the URL and never split a
 * candidate. A comma after the URL or its descriptor separates
 * candidates. Descriptors and non-remote candidates are kept
 * byte for byte. */
export function rewriteSrcsetValue(value: string): string {
  let out = ''
  let i = 0
  while (i < value.length) {
    // Separators between candidates: whitespace and commas.
    const sepStart = i
    while (i < value.length && /[\s,]/.test(value[i])) i++
    out += value.slice(sepStart, i)
    if (i >= value.length) break
    // URL: everything up to the next whitespace, commas included.
    const urlStart = i
    while (i < value.length && !/\s/.test(value[i])) i++
    let url = value.slice(urlStart, i)
    // Trailing commas are the separator, not part of the URL, and
    // such a candidate carries no descriptor.
    const trailing = url.match(/,+$/)?.[0] ?? ''
    if (trailing) url = url.slice(0, -trailing.length)
    out += rewriteSrcValue(url) + trailing
    if (trailing) continue
    // Descriptor: up to the separating comma or the end.
    const descStart = i
    while (i < value.length && value[i] !== ',') i++
    out += value.slice(descStart, i)
  }
  return out
}

type Attr = {
  name: string
  /** Value without quotes, or null for a valueless attribute. */
  value: string | null
  valueStart: number
  valueEnd: number
}

// One attribute at a sticky position: name, optional = value with
// double quotes, single quotes, or unquoted.
const ATTR = /[\s/]+([^\s=/>]+)(\s*=\s*("[^"]*"|'[^']*'|[^\s>]*))?/gy

/** Attributes of one tag string, with value spans for splicing.
 * Parsing stops at the first shape it cannot read; the rest of
 * the tag is then left untouched. */
function parseAttrs(tag: string, from: number): Attr[] {
  const attrs: Attr[] = []
  ATTR.lastIndex = from
  for (;;) {
    const m = ATTR.exec(tag)
    if (!m) break
    const raw = m[3]
    if (raw == null) {
      attrs.push({
        name: m[1].toLowerCase(),
        value: null,
        valueStart: 0,
        valueEnd: 0,
      })
      continue
    }
    const quote = raw.startsWith('"') || raw.startsWith("'") ? 1 : 0
    // The value is the tail of the match, inside any quotes.
    const valueEnd = ATTR.lastIndex - quote
    const valueStart = valueEnd - (raw.length - quote * 2)
    attrs.push({
      name: m[1].toLowerCase(),
      value: tag.slice(valueStart, valueEnd),
      valueStart,
      valueEnd,
    })
  }
  return attrs
}

// A whole img, source, or input tag. Quoted attribute values may
// contain >, so they are matched as units.
const IMAGE_TAG = /<(img|source|input)\b(?:[^>"']|"[^"]*"|'[^']*')*>/gi

/** Rewrite remote https: image sources to the proxy. */
export function rewriteRemoteImages(html: string): string {
  return html.replace(IMAGE_TAG, (tag, name: string) => {
    const kind = name.toLowerCase()
    const attrs = parseAttrs(tag, kind.length + 1)
    if (kind === 'input') {
      // Only type=image loads an image; every other input keeps
      // its src exactly as written.
      const type = attrs.find((a) => a.name === 'type')?.value
      if (type?.trim().toLowerCase() !== 'image') return tag
    }
    // Splice from the last attribute backwards so earlier spans
    // stay valid.
    let out = tag
    for (const attr of [...attrs].reverse()) {
      if (attr.value == null) continue
      let next: string | null = null
      if (attr.name === 'srcset') next = rewriteSrcsetValue(attr.value)
      else if (attr.name === 'src' && kind !== 'source')
        next = rewriteSrcValue(attr.value)
      if (next != null && next !== attr.value)
        out = out.slice(0, attr.valueStart) + next + out.slice(attr.valueEnd)
    }
    return out
  })
}
