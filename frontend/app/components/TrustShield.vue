<script setup lang="ts">
import type { TrustLevel } from '~/types/api'

/**
 * Server-verified trust indicator.
 *
 * `level` must come from a backend response (`trust_level`). Nothing here
 * derives trust from client state, and the colour never grants authority —
 * `cryptic-brand.md` requires a text label next to every status colour.
 */
const props = withDefaults(
  defineProps<{
    level: TrustLevel
    size?: 'sm' | 'lg'
    detail?: string
    showDetail?: boolean
  }>(),
  { size: 'sm', showDetail: true },
)

const { mode } = useCrypticTheme()

const kind = computed(() => {
  switch (props.level) {
    case 'green':
      return 'green' as const
    case 'yellow':
      return 'warning' as const
    default:
      return 'critical' as const
  }
})

const label = computed(() => {
  switch (props.level) {
    case 'green':
      return 'Güvenli'
    case 'yellow':
      return 'Kısıtlı'
    default:
      return 'Riskli'
  }
})

const description = computed(() => {
  if (props.detail) return props.detail
  switch (props.level) {
    case 'green':
      return 'Tüm doğrulamalar tamam; erişim açık.'
    case 'yellow':
      return 'MFA veya cihaz onayı eksik; erişim kısıtlı.'
    default:
      return 'Oturum, cihaz veya kullanıcı iptal edildi; erişim kapalı.'
  }
})
</script>

<template>
  <div class="cryptic-trust" :class="{ 'cryptic-trust--lg': size === 'lg' }">
    <KryptarenShield
      class="cryptic-trust__shield"
      :kind="kind"
      :theme="mode"
      :label="label"
    />
    <div class="cryptic-trust__text">
      <span class="cryptic-trust__label">{{ label }}</span>
      <span v-if="showDetail" class="cryptic-trust__detail">{{ description }}</span>
    </div>
  </div>
</template>
