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
