// Smoke test for the site-wide helpers in ./site (footer, cookie banner,
// page meta). Pure client-side DOM behaviour, no backend needed.
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { footerLinks, setPage, showCookieBanner } from './site'

describe('footerLinks', () => {
  it('renders legal links and the current year', () => {
    const footer = footerLinks()
    expect(footer.tagName).toBe('FOOTER')
    expect(footer.textContent).toContain(
      `© ${new Date().getFullYear()} Meow Labs`,
    )
    const hrefs = [...footer.querySelectorAll('a')].map((a) =>
      a.getAttribute('href'),
    )
    expect(hrefs).toContain('/privacy/')
    expect(hrefs).toContain('/terms/')
  })
})

describe('showCookieBanner', () => {
  beforeEach(() => {
    localStorage.clear()
    document.body.innerHTML = ''
  })
  afterEach(() => {
    localStorage.clear()
    document.body.innerHTML = ''
  })

  it('shows the banner when no consent is stored', () => {
    showCookieBanner()
    const banner = document.querySelector('.cookie-banner')
    expect(banner).not.toBeNull()
    expect(banner?.textContent).toContain('essential cookies')
  })

  it('stores the choice and removes the banner after clicking', () => {
    showCookieBanner()
    document
      .querySelector<HTMLButtonElement>(
        '.cookie-banner button[data-c="denied"]',
      )
      ?.click()
    expect(localStorage.getItem('iris_consent')).toBe('denied')
    expect(document.querySelector('.cookie-banner')).toBeNull()
  })

  it('stays hidden when consent is already stored', () => {
    localStorage.setItem('iris_consent', 'granted')
    showCookieBanner()
    expect(document.querySelector('.cookie-banner')).toBeNull()
  })
})

describe('setPage', () => {
  it('sets the document title and description meta', () => {
    setPage({ title: 'Inbox', description: 'Your inbox' })
    expect(document.title).toBe('Inbox · IRIS')
    expect(
      document
        .querySelector('meta[name="description"]')
        ?.getAttribute('content'),
    ).toBe('Your inbox')
  })
})
