import type { ServiceProtocol } from '~/types/api'

const DATE_TIME_FORMATTER = new Intl.DateTimeFormat('tr-TR', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})

function parseIso(iso: string | null | undefined): Date | null {
  if (!iso) return null
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? null : date
}

/** RFC 3339 -> local `dd.MM.yyyy HH:mm:ss`. Returns `—` for unusable input. */
export function formatDateTime(iso: string | null | undefined): string {
  const date = parseIso(iso)
  if (!date) return '—'
  return DATE_TIME_FORMATTER.format(date)
}

/** Human relative time in Turkish, e.g. `3 dk önce`, `2 sa sonra`. */
export function formatRelative(iso: string | null | undefined): string {
  const date = parseIso(iso)
  if (!date) return '—'

  const deltaMs = date.getTime() - Date.now()
  const past = deltaMs < 0
  const seconds = Math.round(Math.abs(deltaMs) / 1000)

  const units: Array<{ limit: number; divisor: number; label: string }> = [
    { limit: 60, divisor: 1, label: 'sn' },
    { limit: 3600, divisor: 60, label: 'dk' },
    { limit: 86400, divisor: 3600, label: 'sa' },
    { limit: 2592000, divisor: 86400, label: 'gün' },
    { limit: 31536000, divisor: 2592000, label: 'ay' },
  ]

  for (const unit of units) {
    if (seconds < unit.limit) {
      const value = Math.max(1, Math.round(seconds / unit.divisor))
      return past ? `${value} ${unit.label} önce` : `${value} ${unit.label} sonra`
    }
  }

  const years = Math.max(1, Math.round(seconds / 31536000))
  return past ? `${years} yıl önce` : `${years} yıl sonra`
}

/** Uppercase protocol label for badges. */
export function protocolLabel(protocol: ServiceProtocol | string): string {
  return String(protocol).toUpperCase()
}

/** `mm:ss` countdown for a grant expiry; clamps at `00:00`. */
export function formatCountdown(iso: string | null | undefined): string {
  const date = parseIso(iso)
  if (!date) return '00:00'

  const remaining = Math.max(0, Math.floor((date.getTime() - Date.now()) / 1000))
  const minutes = Math.floor(remaining / 60)
  const seconds = remaining % 60
  return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`
}
