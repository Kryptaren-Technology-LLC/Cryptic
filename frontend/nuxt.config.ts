export default defineNuxtConfig({
  compatibilityDate: '2026-12-01',
  ssr: true,
  devtools: { enabled: false },

  modules: [['@kryptaren/ui-kit/nuxt', { theme: 'dark', css: false }]],

  // Order matters: kit tokens/components first, Cryptic brand tokens second,
  // app-level layout last so it can override both.
  css: [
    '@kryptaren/ui-kit/styles.css',
    '~/assets/css/cryptic-theme.css',
    '~/assets/scss/main.scss',
  ],

  runtimeConfig: {
    public: {
      apiBase: 'http://127.0.0.1:8080',
    },
  },

  typescript: {
    strict: true,
    typeCheck: false,
  },

  app: {
    head: {
      title: 'Cryptic',
      htmlAttrs: { lang: 'tr', 'data-kr-theme': 'dark', 'data-cryptic-theme': 'dark' },
      link: [{ rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' }],
      meta: [
        { charset: 'utf-8' },
        { name: 'viewport', content: 'width=device-width, initial-scale=1' },
        { name: 'color-scheme', content: 'dark' },
        { name: 'theme-color', content: '#101216' },
        { name: 'robots', content: 'noindex, nofollow' },
      ],
    },
  },
})
