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

export const imgProxyUrl = (url: string): string =>
  `/api/v1/img-proxy?u=${encodeURIComponent(url)}`

const proxied = (url: string): string =>
  imgProxyUrl(url.startsWith('//') ? `https:${url}` : url)

// Attribute values in mail HTML escape & as &amp;; undo that before
// encoding, or the proxy would fetch a URL with literal "&amp;".
const unescapeAttr = (url: string): string => url.replace(/&amp;/gi, '&')

const IMG_SRC = /(<img\b[^>]*?\bsrc\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+)/gi
const IMG_SRCSET = /(<img\b[^>]*?\bsrcset\s*=\s*)("[^"]*"|'[^']*')/gi
const SRCSET_CANDIDATE = /(^|,)\s*(https:\/\/[^\s,]+|\/\/[^\s,]+)/gi

const rewriteSrcset = (value: string): string =>
  value.replace(
    SRCSET_CANDIDATE,
    (_m, sep: string, url: string) =>
      `${sep}${sep ? ' ' : ''}${proxied(unescapeAttr(url))}`,
  )

/** Rewrite remote https: img src/srcset values to the proxy. */
export function rewriteRemoteImages(html: string): string {
  const withSrc = html.replace(IMG_SRC, (m, prefix: string, raw: string) => {
    const quote = raw.startsWith('"') || raw.startsWith("'") ? raw[0] : ''
    const url = (quote ? raw.slice(1, -1) : raw).trim()
    if (!/^(https:)?\/\//i.test(url)) return m
    return `${prefix}${quote}${proxied(unescapeAttr(url))}${quote}`
  })
  return withSrc.replace(IMG_SRCSET, (m, prefix: string, raw: string) => {
    const quote = raw[0]
    const value = raw.slice(1, -1)
    if (!/(https:)?\/\//i.test(value)) return m
    return `${prefix}${quote}${rewriteSrcset(value)}${quote}`
  })
}
