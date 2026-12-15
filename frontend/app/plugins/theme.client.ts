import { applyTheme } from '@kryptaren/ui-kit/theme'
import { CRYPTIC_THEME_STORAGE_KEY, useCrypticTheme, type CrypticThemeMode } from '~/composables/useCrypticTheme'

/**
 * Owns the root theme attributes on the client.
 *
 * `useHead` keeps SSR and hydration consistent; the `watchEffect` below writes
 * the same values straight to `<html>` so a toggle is applied even if another
 * head entry (the kit's own Nuxt plugin) re-applies a static `data-kr-theme`.
 */
export default defineNuxtPlugin(() => {
  const { mode, accent } = useCrypticTheme()

  const stored = window.localStorage.getItem(CRYPTIC_THEME_STORAGE_KEY)
  if (stored === 'dark' || stored === 'light') {
    mode.value = stored as CrypticThemeMode
  }

  useHead({
    htmlAttrs: {
      'data-kr-theme': () => mode.value,
      'data-cryptic-theme': () => mode.value,
    },
  })

  watch(mode, (value) => {
    try {
      window.localStorage.setItem(CRYPTIC_THEME_STORAGE_KEY, value)
    } catch {
      // Private mode / storage disabled: theme simply does not persist.
    }
  })

  watchEffect((onCleanup) => {
    const root = document.documentElement
    root.setAttribute('data-cryptic-theme', mode.value)
    const undo = applyTheme(root, { mode: mode.value, accent })
    onCleanup(undo)
  })
})
