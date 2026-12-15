<script setup lang="ts">
/**
 * Cryptic brand lockup from `cryptic-brand-kit/`.
 *
 * The SVGs are served as local files and are never recoloured, gradient-filled
 * or tinted by trust state (`cryptic-brand.md`). Only the theme variant changes.
 */
const props = withDefaults(
  defineProps<{
    kind?: 'wordmark' | 'symbol'
    mono?: boolean
    alt?: string
  }>(),
  { kind: 'wordmark', mono: false },
)

const { mode } = useCrypticTheme()

const src = computed(() => {
  const variant = props.mono ? 'mono' : mode.value
  return `/brand/cryptic-${props.kind === 'symbol' ? 'symbol' : 'logo'}-${variant}.svg`
})

const label = computed(() => props.alt ?? (props.kind === 'symbol' ? 'Cryptic' : 'Cryptic'))
</script>

<template>
  <img
    :src="src"
    :alt="label"
    class="cryptic-logo"
    :data-kind="kind"
    decoding="async"
  >
</template>

<style scoped>
.cryptic-logo {
  display: block;
  width: auto;
  height: 2rem;
}

.cryptic-logo[data-kind='symbol'] {
  height: 2.25rem;
}
</style>
