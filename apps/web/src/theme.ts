// Theme setting: System follows prefers-color-scheme, Light and
// Dark pin the choice. Stored per browser in localStorage; early.js
// reads the same key before first paint so there is no flash.
export type ThemeSetting = 'system' | 'light' | 'dark'
export type ResolvedTheme = 'light' | 'dark'

export const THEME_KEY = 'iris.theme'

export const parseThemeSetting = (raw: string | null): ThemeSetting =>
  raw === 'light' || raw === 'dark' || raw === 'system' ? raw : 'system'

export const resolveTheme = (
  setting: ThemeSetting,
  systemDark: boolean,
): ResolvedTheme =>
  setting === 'system' ? (systemDark ? 'dark' : 'light') : setting

export const loadThemeSetting = (
  storage: Pick<Storage, 'getItem'>,
): ThemeSetting => {
  try {
    return parseThemeSetting(storage.getItem(THEME_KEY))
  } catch {
    return 'system'
  }
}

export const saveThemeSetting = (
  storage: Pick<Storage, 'setItem'>,
  setting: ThemeSetting,
): void => {
  try {
    storage.setItem(THEME_KEY, setting)
  } catch {
    // Private mode or quota: theme still applies for this session.
  }
}

/** Apply the resolved theme to the document: data-theme drives the
 * CSS tokens, meta tags keep browser chrome in step. */
export const applyTheme = (
  doc: Document,
  setting: ThemeSetting,
  systemDark: boolean,
): ResolvedTheme => {
  const resolved = resolveTheme(setting, systemDark)
  doc.documentElement.dataset.theme = resolved
  const meta = doc.querySelector('meta[name="theme-color"]')
  if (meta)
    meta.setAttribute('content', resolved === 'dark' ? '#171310' : '#B83232')
  const scheme = doc.querySelector('meta[name="color-scheme"]')
  if (scheme) scheme.setAttribute('content', resolved)
  return resolved
}

/** Build a mail frame for the theme current at build start, then
 * re-check: a theme flip during the async mint would otherwise
 * register a stale-theme frame under the new theme, and no later
 * refresh would fire. Rebuild until the theme holds still across
 * the build, so the returned frame and dark flag always agree. */
export const buildFrameForCurrentTheme = async <T>(
  build: (dark: boolean) => Promise<T>,
  isDark: () => boolean,
): Promise<{ frame: T; dark: boolean }> => {
  for (;;) {
    const dark = isDark()
    const frame = await build(dark)
    if (isDark() === dark) return { frame, dark }
  }
}

/** A frame build (Load-images click, theme refresh) may replace
 * the open body only if no newer build started while it minted
 * and the body is still on the page. Otherwise the newer build
 * owns the frame and the stale one must not overwrite it. */
export const isStaleFrameBuild = (
  generation: number,
  currentGeneration: number,
  bodyConnected: boolean,
): boolean => generation !== currentGeneration || !bodyConnected

/** Draw callbacks for theme controls (header toggle, Organize
 * segmented control). Every topbar render registers a new closure
 * and the old DOM is discarded, so entries prune themselves: once
 * a control has been connected and later disconnects, the next
 * add or notify drops it instead of redrawing detached DOM
 * forever. A control not yet appended (registered before its
 * render lands) is kept until it first connects. */
export class ThemeListeners {
  private entries = new Set<{
    draw: () => void
    isConnected: () => boolean
    seenConnected: boolean
  }>()

  add(draw: () => void, isConnected: () => boolean): void {
    this.prune()
    this.entries.add({ draw, isConnected, seenConnected: isConnected() })
  }

  notify(): void {
    for (const entry of this.entries) {
      if (entry.isConnected()) {
        entry.seenConnected = true
        entry.draw()
      } else if (entry.seenConnected) {
        this.entries.delete(entry)
      }
    }
  }

  private prune(): void {
    for (const entry of this.entries) {
      if (entry.isConnected()) entry.seenConnected = true
      else if (entry.seenConnected) this.entries.delete(entry)
    }
  }

  get size(): number {
    return this.entries.size
  }
}

/** Tracks the one open mail body so a theme change can rebuild its
 * frame in place: the dark stylesheet (srcdoc) or dark flag (minted
 * separate-origin URL) is baked in at render time and CSS tokens
 * cannot reach inside the frame. Refresh runs only on an effective
 * light/dark change and only while that body is still connected, so
 * toggling System to Dark under a dark OS, or a stale registration
 * from a closed message, rebuilds nothing. Registering a new body
 * replaces the old one. */
export class MailBodyThemeRefresh {
  private current: {
    dark: boolean
    refresh: () => void
    isConnected: () => boolean
  } | null = null

  register(
    dark: boolean,
    refresh: () => void,
    isConnected: () => boolean,
  ): () => void {
    const entry = { dark, refresh, isConnected }
    this.current = entry
    return () => {
      if (this.current === entry) this.current = null
    }
  }

  themeChanged(dark: boolean): void {
    const entry = this.current
    if (!entry || entry.dark === dark || !entry.isConnected()) return
    entry.dark = dark
    entry.refresh()
  }
}
