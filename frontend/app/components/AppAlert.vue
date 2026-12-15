<script setup lang="ts">
/**
 * Thin adapter over `KryptarenAlert`.
 *
 * The kit's `tone` vocabulary is `info | success | warning | danger | critical`;
 * Cryptic call sites use `error` for failures, so it maps onto `danger`.
 */
const props = withDefaults(
  defineProps<{
    kind?: 'error' | 'success' | 'info' | 'warning'
    message?: string
    title?: string
  }>(),
  { kind: 'info' },
)

const tone = computed(() => {
  switch (props.kind) {
    case 'error':
      return 'danger'
    case 'success':
      return 'success'
    case 'warning':
      return 'warning'
    default:
      return 'info'
  }
})
</script>

<template>
  <KryptarenAlert :tone="tone" :title="title">
    <slot>{{ message }}</slot>
  </KryptarenAlert>
</template>
