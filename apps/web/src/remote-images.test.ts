import { describe, expect, it } from 'vitest'
import {
  IMG_PROXY_PATH,
  imgProxyUrl,
  rewriteRemoteImages,
} from './remote-images'
import { mailFrameImgSrc } from './reader-helpers'

// Literal proxy URLs, written out in full: expectations built
// with imgProxyUrl itself would pass even if the URL shape broke.
const PROXY_A = '/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fa.png'
const PROXY_B = '/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fb.png'

describe('img proxy URL shape and CSP path (trust fix)', () => {
  it('locks the literal proxy URL shape', () => {
    expect(IMG_PROXY_PATH).toBe('/api/v1/img-proxy')
    expect(imgProxyUrl('https://cdn.example.com/a.png')).toBe(PROXY_A)
    expect(imgProxyUrl('https://cdn.example.com/a.png?x=1&y=2')).toBe(
      '/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fa.png%3Fx%3D1%26y%3D2',
    )
  })

  it('CSP img-src prefix is the proxy path the rewriter emits', () => {
    const origin = 'https://mail.example.com'
    const csp = mailFrameImgSrc(origin, undefined, true)
    expect(csp).toBe(`data: cid: ${origin}/api/v1/img-proxy`)
    expect(csp).toContain(`${origin}${IMG_PROXY_PATH}`)
    expect(imgProxyUrl('https://cdn.example.com/a.png')).toBe(
      `${IMG_PROXY_PATH}?u=https%3A%2F%2Fcdn.example.com%2Fa.png`,
    )
  })
})

describe('rewriteRemoteImages', () => {
  it('rewrites https img src to the same-origin proxy', () => {
    const html = '<p>hi</p><img src="https://cdn.example.com/a.png" alt="a">'
    expect(rewriteRemoteImages(html)).toBe(
      `<p>hi</p><img src="${PROXY_A}" alt="a">`,
    )
  })

  it('handles single-quoted, unquoted and protocol-relative src', () => {
    expect(
      rewriteRemoteImages("<img src='https://cdn.example.com/a.png'>"),
    ).toContain(`src='${PROXY_A}'`)
    expect(
      rewriteRemoteImages('<img src=https://cdn.example.com/a.png>'),
    ).toContain(`src=${PROXY_A}>`)
    expect(
      rewriteRemoteImages('<img src="//cdn.example.com/a.png">'),
    ).toContain(PROXY_A)
    expect(
      rewriteRemoteImages('<img src = "https://cdn.example.com/a.png" >'),
    ).toBe(`<img src = "${PROXY_A}" >`)
  })

  it('unescapes &amp; in the URL before encoding', () => {
    const out = rewriteRemoteImages(
      '<img src="https://cdn.example.com/a.png?x=1&amp;y=2">',
    )
    expect(out).toContain(
      '/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fa.png%3Fx%3D1%26y%3D2',
    )
  })

  it('decodes numeric character references in the URL before encoding', () => {
    for (const ref of ['&#38;', '&#x26;']) {
      expect(
        rewriteRemoteImages(
          `<img src="https://cdn.example.com/a.png?x=1${ref}y=2">`,
        ),
      ).toBe(
        '<img src="/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fa.png%3Fx%3D1%26y%3D2">',
      )
    }
    // Non-remote values stay byte for byte.
    expect(rewriteRemoteImages('<img src="cid:logo&#38;x">')).toBe(
      '<img src="cid:logo&#38;x">',
    )
  })

  it('tab and newline references do not hide a remote source', () => {
    // Browsers strip tab/newline from URLs, so these all fetch as
    // the plain https URL and must rewrite like it.
    for (const html of [
      '<img src="ht&#9;tps://cdn.example.com/a.png">',
      '<img src="https:&#10;//cdn.example.com/a.png">',
      '<img src="/&#13;/cdn.example.com/a.png">',
      '<img src="ht&#x9;tps://cdn.example.com/a.png">',
    ])
      expect(rewriteRemoteImages(html)).toBe(`<img src="${PROXY_A}">`)
    expect(
      rewriteRemoteImages(
        '<img srcset="ht&#9;tps://cdn.example.com/a.png 1x">',
      ),
    ).toBe(`<img srcset="${PROXY_A} 1x">`)
    // Non-remote values stay byte for byte.
    const cid = '<img src="ci&#9;d:logo">'
    expect(rewriteRemoteImages(cid)).toBe(cid)
  })

  it('rewrites srcset candidates and keeps descriptors', () => {
    const out = rewriteRemoteImages(
      '<img srcset="https://cdn.example.com/a.png 1x, https://cdn.example.com/b.png 2x">',
    )
    expect(out).toContain(`${PROXY_A} 1x`)
    expect(out).toContain(`${PROXY_B} 2x`)
  })

  it('leaves cid, data, http and relative sources untouched', () => {
    const html =
      '<img src="cid:logo@x"><img src="data:image/png;base64,AAAA">' +
      '<img src="http://cdn.example.com/a.png"><img src="/local.png">' +
      '<a href="https://example.com/">link</a>'
    expect(rewriteRemoteImages(html)).toBe(html)
  })

  it('keeps commas inside srcset URLs in one candidate', () => {
    // A comma in the path or query belongs to the URL. Splitting
    // on it would proxy a truncated URL and leave the rest raw.
    expect(
      rewriteRemoteImages(
        '<img srcset="https://cdn.example.com/a,b.png 1x, https://cdn.example.com/b.png 2x">',
      ),
    ).toBe(
      '<img srcset="/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fa%2Cb.png 1x, ' +
        `${PROXY_B} 2x">`,
    )
    expect(
      rewriteRemoteImages(
        '<img srcset="https://cdn.example.com/a.png?x=1,2 480w">',
      ),
    ).toContain(
      '/api/v1/img-proxy?u=https%3A%2F%2Fcdn.example.com%2Fa.png%3Fx%3D1%2C2 480w',
    )
  })

  it('a data URI candidate does not swallow the next candidate', () => {
    const out = rewriteRemoteImages(
      '<img srcset="data:image/png;base64,AAAA 1x, https://cdn.example.com/a.png 2x">',
    )
    expect(out).toBe(
      `<img srcset="data:image/png;base64,AAAA 1x, ${PROXY_A} 2x">`,
    )
  })

  it('rewrites candidates without descriptors', () => {
    expect(
      rewriteRemoteImages(
        '<img srcset="https://cdn.example.com/a.png, https://cdn.example.com/b.png">',
      ),
    ).toBe(`<img srcset="${PROXY_A}, ${PROXY_B}">`)
  })

  it('rewrites picture source srcset, leaves source src alone', () => {
    const html =
      '<picture><source srcset="https://cdn.example.com/a.png 1x, https://cdn.example.com/b.png 2x">' +
      '<img src="https://cdn.example.com/a.png"></picture>'
    expect(rewriteRemoteImages(html)).toBe(
      `<picture><source srcset="${PROXY_A} 1x, ${PROXY_B} 2x">` +
        `<img src="${PROXY_A}"></picture>`,
    )
    // A source src is video or audio media, not an image load.
    const video = '<video><source src="https://cdn.example.com/v.mp4"></video>'
    expect(rewriteRemoteImages(video)).toBe(video)
  })

  it('rewrites input type=image src and srcset only', () => {
    expect(
      rewriteRemoteImages(
        '<input type="image" src="https://cdn.example.com/a.png" alt="go">',
      ),
    ).toBe(`<input type="image" src="${PROXY_A}" alt="go">`)
    // Attribute order and case do not matter.
    expect(
      rewriteRemoteImages(
        '<input src="https://cdn.example.com/a.png" TYPE="IMAGE">',
      ),
    ).toBe(`<input src="${PROXY_A}" TYPE="IMAGE">`)
    expect(
      rewriteRemoteImages(
        '<input type=image srcset="https://cdn.example.com/a.png 1x">',
      ),
    ).toBe(`<input type=image srcset="${PROXY_A} 1x">`)
    for (const html of [
      '<input type="text" src="https://cdn.example.com/a.png">',
      '<input type="submit" src="https://cdn.example.com/a.png">',
      '<input src="https://cdn.example.com/a.png">',
    ])
      expect(rewriteRemoteImages(html)).toBe(html)
  })

  it('does not rewrite data-src or src text inside other attributes', () => {
    const html =
      '<img data-src="https://cdn.example.com/a.png" alt="src=https://cdn.example.com/b.png">'
    expect(rewriteRemoteImages(html)).toBe(html)
    expect(
      rewriteRemoteImages(
        '<img alt="a > b" src="https://cdn.example.com/a.png">',
      ),
    ).toBe(`<img alt="a > b" src="${PROXY_A}">`)
  })
})
