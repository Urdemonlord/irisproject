import { describe, expect, it } from 'vitest'
import { imgProxyUrl, rewriteRemoteImages } from './remote-images'

describe('rewriteRemoteImages', () => {
  it('rewrites https img src to the same-origin proxy', () => {
    const html = '<p>hi</p><img src="https://cdn.example.com/a.png" alt="a">'
    expect(rewriteRemoteImages(html)).toBe(
      `<p>hi</p><img src="${imgProxyUrl('https://cdn.example.com/a.png')}" alt="a">`,
    )
  })

  it('handles single-quoted, unquoted and protocol-relative src', () => {
    expect(
      rewriteRemoteImages("<img src='https://cdn.example.com/a.png'>"),
    ).toContain(`src='${imgProxyUrl('https://cdn.example.com/a.png')}'`)
    expect(
      rewriteRemoteImages('<img src=https://cdn.example.com/a.png>'),
    ).toContain(`src=${imgProxyUrl('https://cdn.example.com/a.png')}>`)
    expect(
      rewriteRemoteImages('<img src="//cdn.example.com/a.png">'),
    ).toContain(imgProxyUrl('https://cdn.example.com/a.png'))
  })

  it('unescapes &amp; in the URL before encoding', () => {
    const out = rewriteRemoteImages(
      '<img src="https://cdn.example.com/a.png?x=1&amp;y=2">',
    )
    expect(out).toContain(imgProxyUrl('https://cdn.example.com/a.png?x=1&y=2'))
  })

  it('rewrites srcset candidates and keeps descriptors', () => {
    const out = rewriteRemoteImages(
      '<img srcset="https://cdn.example.com/a.png 1x, https://cdn.example.com/b.png 2x">',
    )
    expect(out).toContain(`${imgProxyUrl('https://cdn.example.com/a.png')} 1x`)
    expect(out).toContain(`${imgProxyUrl('https://cdn.example.com/b.png')} 2x`)
  })

  it('leaves cid, data, http and relative sources untouched', () => {
    const html =
      '<img src="cid:logo@x"><img src="data:image/png;base64,AAAA">' +
      '<img src="http://cdn.example.com/a.png"><img src="/local.png">' +
      '<a href="https://example.com/">link</a>'
    expect(rewriteRemoteImages(html)).toBe(html)
  })
})
