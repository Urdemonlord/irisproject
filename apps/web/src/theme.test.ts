import { describe, expect, it } from 'vitest'
import css from './styles.css?raw'
import {
  MailBodyThemeRefresh,
  ThemeListeners,
  applyTheme,
  buildFrameForCurrentTheme,
  isStaleFrameBuild,
  loadThemeSetting,
  parseThemeSetting,
  resolveTheme,
  saveThemeSetting,
  THEME_KEY,
} from './theme'

describe('theme setting', () => {
  it('parses stored values, defaults to system', () => {
    expect(parseThemeSetting('dark')).toBe('dark')
    expect(parseThemeSetting('light')).toBe('light')
    expect(parseThemeSetting('system')).toBe('system')
    expect(parseThemeSetting(null)).toBe('system')
    expect(parseThemeSetting('sepia')).toBe('system')
  })

  it('resolves system from the OS preference, pins otherwise', () => {
    expect(resolveTheme('system', true)).toBe('dark')
    expect(resolveTheme('system', false)).toBe('light')
    expect(resolveTheme('dark', false)).toBe('dark')
    expect(resolveTheme('light', true)).toBe('light')
  })

  it('round-trips through storage and survives storage failure', () => {
    const store = new Map<string, string>()
    const storage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
    }
    saveThemeSetting(storage, 'dark')
    expect(store.get(THEME_KEY)).toBe('dark')
    expect(loadThemeSetting(storage)).toBe('dark')
    const broken = {
      getItem: () => {
        throw new Error('denied')
      },
      setItem: () => {
        throw new Error('denied')
      },
    }
    expect(loadThemeSetting(broken)).toBe('system')
    expect(() => saveThemeSetting(broken, 'light')).not.toThrow()
  })

  it('applies data-theme and meta tags', () => {
    document.head.innerHTML =
      '<meta name="theme-color" content="#B83232">' +
      '<meta name="color-scheme" content="light">'
    expect(applyTheme(document, 'system', true)).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(
      document
        .querySelector('meta[name="theme-color"]')
        ?.getAttribute('content'),
    ).toBe('#171310')
    expect(
      document
        .querySelector('meta[name="color-scheme"]')
        ?.getAttribute('content'),
    ).toBe('dark')
    expect(applyTheme(document, 'light', true)).toBe('light')
    expect(document.documentElement.dataset.theme).toBe('light')
  })
})

describe('theme control listeners', () => {
  it('notify redraws connected controls, prunes detached ones', () => {
    const listeners = new ThemeListeners()
    let headerDraws = 0
    let segDraws = 0
    let headerConnected = true
    listeners.add(
      () => headerDraws++,
      () => headerConnected,
    )
    listeners.add(
      () => segDraws++,
      () => true,
    )
    // OS change under System reaches the same notify path.
    listeners.notify()
    expect(headerDraws).toBe(1)
    expect(segDraws).toBe(1)
    // Route change discards the header DOM; the next notify drops
    // its closure instead of redrawing detached nodes forever.
    headerConnected = false
    listeners.notify()
    expect(headerDraws).toBe(1)
    expect(segDraws).toBe(2)
    expect(listeners.size).toBe(1)
  })

  it('add prunes stale entries, keeps not-yet-appended controls', () => {
    const listeners = new ThemeListeners()
    let staleConnected = true
    listeners.add(
      () => {},
      () => staleConnected,
    )
    listeners.notify()
    staleConnected = false
    // A fresh topbar render registers before its DOM is appended;
    // the stale entry prunes on add, the new one survives notify
    // until it first connects, then draws and prunes normally.
    let draws = 0
    let connected = false
    listeners.add(
      () => draws++,
      () => connected,
    )
    expect(listeners.size).toBe(1)
    listeners.notify()
    expect(draws).toBe(0)
    expect(listeners.size).toBe(1)
    connected = true
    listeners.notify()
    expect(draws).toBe(1)
    connected = false
    listeners.notify()
    expect(draws).toBe(1)
    expect(listeners.size).toBe(0)
  })
})

describe('open mail body theme refresh', () => {
  it('refreshes only on an effective change while connected', () => {
    const registry = new MailBodyThemeRefresh()
    let refreshes = 0
    let connected = true
    registry.register(
      false,
      () => refreshes++,
      () => connected,
    )
    registry.themeChanged(false)
    expect(refreshes).toBe(0)
    registry.themeChanged(true)
    expect(refreshes).toBe(1)
    registry.themeChanged(true)
    expect(refreshes).toBe(1)
    connected = false
    registry.themeChanged(false)
    expect(refreshes).toBe(1)
    // The skipped change is not recorded: reconnecting the same
    // body and re-reporting the theme still refreshes it.
    connected = true
    registry.themeChanged(false)
    expect(refreshes).toBe(2)
  })

  it('a new registration replaces the old, cleanup only clears its own', () => {
    const registry = new MailBodyThemeRefresh()
    let first = 0
    let second = 0
    const clearFirst = registry.register(
      false,
      () => first++,
      () => true,
    )
    const clearSecond = registry.register(
      false,
      () => second++,
      () => true,
    )
    clearFirst()
    registry.themeChanged(true)
    expect(first).toBe(0)
    expect(second).toBe(1)
    clearSecond()
    registry.themeChanged(false)
    expect(second).toBe(1)
  })

  it('initial build rebuilds when the theme flips during the mint', async () => {
    let dark = false
    const builds: boolean[] = []
    const built = await buildFrameForCurrentTheme(
      async (d) => {
        builds.push(d)
        // Theme flips while the first mint is in flight.
        if (builds.length === 1) dark = true
        return `frame-${d ? 'dark' : 'light'}`
      },
      () => dark,
    )
    expect(builds).toEqual([false, true])
    expect(built).toEqual({ frame: 'frame-dark', dark: true })
  })

  it('initial build runs once when the theme holds still', async () => {
    let builds = 0
    const built = await buildFrameForCurrentTheme(
      async (d) => {
        builds++
        return d
      },
      () => true,
    )
    expect(builds).toBe(1)
    expect(built).toEqual({ frame: true, dark: true })
  })

  it('a build superseded during its mint is stale, the newest is not', () => {
    // Load-images click captures generation 1; a theme refresh
    // starting during its mint bumps to 2 and owns the frame.
    let generation = 0
    const loadGen = ++generation
    const refreshGen = ++generation
    expect(isStaleFrameBuild(loadGen, generation, true)).toBe(true)
    expect(isStaleFrameBuild(refreshGen, generation, true)).toBe(false)
    // A disconnected body is stale even with the newest generation.
    expect(isStaleFrameBuild(refreshGen, generation, false)).toBe(true)
  })
})

// Contrast guard: parse the dark token block out of styles.css so
// the numbers track the shipped values, not a copy.
const darkBlock = css.match(/:root\[data-theme='dark'\] \{([^}]*)\}/)?.[1] ?? ''
const token = (name: string): string => {
  const m = darkBlock.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`))
  if (!m) throw new Error(`dark token ${name} missing`)
  return m[1]
}
const luminance = (hex: string): number => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
  const lin = c.map((x) =>
    x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4,
  )
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
}
const ratio = (a: string, b: string): number => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

describe('dark token contrast', () => {
  const bg = token('--iris-cream')
  const surface = token('--iris-cream-raised')
  it('text and secondary clear 4.5:1 on bg and surface', () => {
    for (const fg of ['--iris-ink', '--iris-graphite']) {
      expect(ratio(token(fg), bg)).toBeGreaterThanOrEqual(4.5)
      expect(ratio(token(fg), surface)).toBeGreaterThanOrEqual(4.5)
    }
  })
  it('accent button text clears 4.5:1', () => {
    // on-accent resolves to --iris-cream in both themes.
    expect(ratio(bg, token('--iris-vermilion'))).toBeGreaterThanOrEqual(4.5)
    expect(ratio(bg, token('--iris-vermilion-hover'))).toBeGreaterThanOrEqual(
      4.5,
    )
  })
  it('status colors clear 4.5:1 on bg', () => {
    for (const fg of ['--iris-success', '--iris-warning', '--iris-danger']) {
      expect(ratio(token(fg), bg)).toBeGreaterThanOrEqual(4.5)
    }
  })
})
