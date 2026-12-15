/**
 * Cryptic theme state.
 *
 * Two token systems coexist and must never diverge:
 *  - `data-kr-theme`      -> Kryptaren UI Kit (`--kr-*`)
 *  - `data-cryptic-theme` -> Cryptic brand kit (`--cryptic-*`)
 *
 * Dark (Grafit / Safir) is the default per `cryptic-brand.md`.
 */

export type CrypticThemeMode = 'dark' | 'light'

export const CRYPTIC_THEME_STORAGE_KEY = 'cryptic-theme'

/**
 * Cryptic brand accents mapped onto the kit's project-accent contract.
 * Both sets were validated against the kit's own 4.5:1 `themeAttrs` guard.
 */
export const CRYPTIC_ACCENT = {
  light: { accent: '#304FBB', onAccent: '#FFFFFF', hover: '#28449F', pressed: '#223982' },
  dark: { accent: '#8CA9FF', onAccent: '#101838', hover: '#A7BCFF', pressed: '#7896F7' },
} as const

export function useCrypticTheme() {
  const mode = useState<CrypticThemeMode>('cryptic-theme-mode', () => 'dark')

  function setTheme(next: CrypticThemeMode) {
    mode.value = next
  }

  function toggle() {
    mode.value = mode.value === 'dark' ? 'light' : 'dark'
  }

  return { mode, setTheme, toggle, accent: CRYPTIC_ACCENT }
}
