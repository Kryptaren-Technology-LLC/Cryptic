<script setup lang="ts">
import type {
  ApiError,
  ConnectResponse,
  ConnectionGrant,
  Device,
  DeviceListResponse,
  DeviceStatus,
  MeResponse,
  RevokeEvent,
  ServiceListResponse,
  ServiceTarget,
  TotpEnrollBeginResponse,
} from '~/types/api'

definePageMeta({ layout: 'default' })

const { get, post, apiErrorMessage } = useApi()
const { token, user, permissions, setMe, clearSession } = useSession()
const {
  connect: connectRevocations,
  disconnect: disconnectRevocations,
  onRevoke,
  connected: revokeChannelOpen,
} = useRevocations()

const me = ref<MeResponse | null>(null)
const devices = ref<Device[]>([])
const services = ref<ServiceTarget[]>([])
const loading = ref(true)
const loadError = ref<string | null>(null)

const enrollOpen = ref(false)
const enroll = ref<TotpEnrollBeginResponse | null>(null)
const enrollCode = ref('')
const enrollBusy = ref(false)
const enrollError = ref<string | null>(null)

const grant = ref<ConnectionGrant | null>(null)
const grantSeconds = ref(0)
const connectingId = ref<string | null>(null)
const connectError = ref<string | null>(null)

const revokeNotice = ref<RevokeEvent | null>(null)

let countdownTimer: ReturnType<typeof setInterval> | null = null
let unsubscribeRevoke: (() => void) | null = null

/** Server-computed trust level. Never derived on the client. */
const trust = computed(() => me.value?.trust_level ?? null)
const needsMfa = computed(() => me.value !== null && me.value.mfa_enrolled === false)
const approvedDevice = computed(
  () => devices.value.find((device) => device.status === 'approved') ?? null,
)

const deviceRows = computed(() =>
  devices.value.map((device) => ({
    id: device.id,
    name: device.name,
    status: deviceStatusLabel(device.status),
    created: formatDateTime(device.created_at),
  })),
)

const deviceColumns = [
  { key: 'name', label: 'Ad' },
  { key: 'status', label: 'Durum' },
  { key: 'created', label: 'Kayıt' },
]

function isUnauthorized(err: unknown): boolean {
  return (err as Partial<ApiError> | null)?.status === 401
}

async function redirectToLogin(): Promise<void> {
  disconnectRevocations()
  clearSession()
  await navigateTo('/login')
}

function deviceStatusLabel(status: DeviceStatus): string {
  switch (status) {
    case 'approved':
      return 'Onaylı'
    case 'pending':
      return 'Onay bekliyor'
    case 'revoked':
      return 'İptal edildi'
    default:
      return status
  }
}

function deviceTone(status: DeviceStatus): 'success' | 'warning' | 'danger' | 'neutral' {
  switch (status) {
    case 'approved':
      return 'success'
    case 'pending':
      return 'warning'
    case 'revoked':
      return 'danger'
    default:
      return 'neutral'
  }
}

function canConnect(service: ServiceTarget): boolean {
  return service.allowed && trust.value === 'green' && approvedDevice.value !== null
}

function connectBlockedReason(service: ServiceTarget): string {
  if (!service.allowed) return 'Bu servis için yetkiniz yok.'
  if (trust.value !== 'green') return 'Güven seviyesi yeşil değil; sunucu bağlantıyı reddeder.'
  if (!approvedDevice.value) return 'Onaylı cihaz yok. `cryptic enroll` ile cihaz kaydedin.'
  return 'Tek hedefli, süreli tünel izni iste.'
}

function tickCountdown(): void {
  if (!grant.value) {
    grantSeconds.value = 0
    return
  }
  const remaining = Math.max(
    0,
    Math.floor((new Date(grant.value.expires_at).getTime() - Date.now()) / 1000),
  )
  grantSeconds.value = remaining
  if (remaining === 0) clearGrant()
}

function stopCountdown(): void {
  if (countdownTimer !== null) {
    clearInterval(countdownTimer)
    countdownTimer = null
  }
}

function startCountdown(): void {
  stopCountdown()
  tickCountdown()
  countdownTimer = setInterval(tickCountdown, 1000)
}

function clearGrant(): void {
  grant.value = null
  grantSeconds.value = 0
  stopCountdown()
}

async function loadAll(): Promise<void> {
  loading.value = true
  loadError.value = null

  try {
    const [meResponse, deviceResponse, serviceResponse] = await Promise.all([
      get<MeResponse>('/api/v1/auth/me'),
      get<DeviceListResponse>('/api/v1/devices'),
      get<ServiceListResponse>('/api/v1/services'),
    ])

    me.value = meResponse
    setMe(meResponse)
    devices.value = deviceResponse.devices
    services.value = serviceResponse.services

    if (meResponse.mfa_enrolled === false) openEnroll()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    loadError.value = apiErrorMessage(err, 'Dashboard verileri yüklenemedi.')
  } finally {
    loading.value = false
  }
}

async function refreshMe(): Promise<void> {
  const fresh = await get<MeResponse>('/api/v1/auth/me')
  me.value = fresh
  setMe(fresh)
}

async function beginEnroll(): Promise<void> {
  if (enrollBusy.value) return
  enrollBusy.value = true
  enrollError.value = null

  try {
    enroll.value = await post<TotpEnrollBeginResponse>('/api/v1/auth/totp/enroll/begin')
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    enrollError.value = apiErrorMessage(err, 'TOTP kurulumu başlatılamadı.')
  } finally {
    enrollBusy.value = false
  }
}

function openEnroll(): void {
  enrollOpen.value = true
  if (!enroll.value) void beginEnroll()
}

function closeEnroll(): void {
  enrollOpen.value = false
  enrollError.value = null
  enrollCode.value = ''
}

async function confirmEnroll(): Promise<void> {
  if (enrollBusy.value) return
  if (!/^\d{6}$/.test(enrollCode.value)) {
    enrollError.value = 'Kod 6 haneli olmalı.'
    return
  }

  enrollBusy.value = true
  enrollError.value = null

  try {
    await post<void>('/api/v1/auth/totp/enroll/confirm', { code: enrollCode.value })
    await refreshMe()
    enroll.value = null
    enrollCode.value = ''
    enrollOpen.value = false
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    enrollError.value = apiErrorMessage(err, 'Kod doğrulanamadı.')
    enrollCode.value = ''
  } finally {
    enrollBusy.value = false
  }
}

async function requestGrant(service: ServiceTarget): Promise<void> {
  const device = approvedDevice.value
  if (!device || !canConnect(service) || connectingId.value !== null) return

  connectingId.value = service.id
  connectError.value = null

  try {
    const response = await post<ConnectResponse>(`/api/v1/services/${service.id}/connect`, {
      device_id: device.id,
    })
    grant.value = response.grant
    startCountdown()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    connectError.value = apiErrorMessage(err, 'Bağlantı izni alınamadı.')
  } finally {
    connectingId.value = null
  }
}

async function handleRevoke(event: RevokeEvent): Promise<void> {
  revokeNotice.value = event
  clearGrant()

  try {
    await refreshMe()
  } catch (err) {
    if (isUnauthorized(err)) await redirectToLogin()
  }
}

async function logout(): Promise<void> {
  try {
    await post<void>('/api/v1/auth/logout')
  } catch {
    // The token may already be invalid; the local session is cleared regardless.
  }
  disconnectRevocations()
  clearSession()
  await navigateTo('/login')
}

onMounted(async () => {
  await loadAll()

  if (!token.value) return

  unsubscribeRevoke = onRevoke((event) => {
    void handleRevoke(event)
  })
  connectRevocations(token.value)
})

onBeforeUnmount(() => {
  stopCountdown()
  if (unsubscribeRevoke !== null) {
    unsubscribeRevoke()
    unsubscribeRevoke = null
  }
  disconnectRevocations()
})
</script>

<template>
  <div class="cryptic-page">
    <KryptarenPageHeader
      title="Dashboard"
      :description="`${user?.displayName ?? 'Kullanıcı'} · ${user?.email ?? '—'}`"
    >
      <KryptarenBadge :tone="revokeChannelOpen ? 'success' : 'neutral'" theme="dark">
        {{ revokeChannelOpen ? 'Canlı iptal kanalı açık' : 'Canlı iptal kanalı kapalı' }}
      </KryptarenBadge>
    </KryptarenPageHeader>

    <KryptarenAlert v-if="revokeNotice" tone="danger" title="Erişim iptal edildi">
      Kapsam: {{ revokeNotice.scope }} · Gerekçe: {{ revokeNotice.reason ?? 'belirtilmedi' }}
    </KryptarenAlert>

    <AppAlert v-if="loadError" kind="error" :message="loadError" />

    <KryptarenSpinner v-if="loading" label="Yükleniyor…" />

    <template v-else>
      <KryptarenCard title="Güven Kalkanı">
        <template #actions>
          <TrustShield v-if="trust" :level="trust" size="lg" />
        </template>

        <div class="cryptic-stack">
          <p class="cryptic-muted">
            Güven seviyesi yalnızca sunucu tarafından hesaplanır. İstemciden gönderilen hiçbir
            yetki veya renk bayrağı dikkate alınmaz.
          </p>

          <ul class="cryptic-trust-legend">
            <li class="cryptic-inline">
              <KryptarenBadge tone="success" theme="dark">Güvenli</KryptarenBadge>
              <span>
                MFA doğrulandı, cihaz onaylı, aktif iptal yok. VPN ve ayrıcalıklı işlemler açık.
              </span>
            </li>
            <li class="cryptic-inline">
              <KryptarenBadge tone="warning" theme="dark">Kısıtlı</KryptarenBadge>
              <span>
                MFA kaydı eksik veya cihaz onay bekliyor. Yalnızca salt-okunur erişim.
              </span>
            </li>
            <li class="cryptic-inline">
              <KryptarenBadge tone="danger" theme="dark">Engellendi</KryptarenBadge>
              <span>
                Fail-closed. Tüm ayrıcalıklı işlemler ve VPN bağlantıları reddedilir.
              </span>
            </li>
          </ul>

          <KryptarenInlineCallout v-if="needsMfa" tone="warning" title="TOTP kurulumu gerekli">
            İki adımlı doğrulama tamamlanmadan güven seviyesi yeşile yükselmez ve VPN
            bağlantıları kapalı kalır.
            <template #actions>
              <KryptarenButton variant="primary" @click="openEnroll">
                TOTP kurulumunu başlat
              </KryptarenButton>
            </template>
          </KryptarenInlineCallout>
        </div>
      </KryptarenCard>

      <KryptarenCard v-if="enrollOpen" title="TOTP Kurulumu">
        <template #actions>
          <KryptarenButton variant="ghost" size="sm" @click="closeEnroll">Kapat</KryptarenButton>
        </template>

        <div class="cryptic-stack">
          <AppAlert v-if="enrollError" kind="error" :message="enrollError" />

          <template v-if="enroll">
            <KryptarenFormField
              label="Gizli anahtar (base32)"
              hint="Anahtarı authenticator uygulamanıza ekleyin. Bu değer yalnızca size gösterilir."
            >
              <KryptarenCodeSnippet :code="enroll.secret_base32" language="text" />
            </KryptarenFormField>

            <KryptarenFormField label="otpauth URI">
              <KryptarenCodeSnippet :code="enroll.otpauth_uri" language="text" />
            </KryptarenFormField>

            <KryptarenForm @submit="confirmEnroll">
              <KryptarenFormField label="Doğrulama kodu" hint="Uygulamanın ürettiği 6 haneli kod.">
                <KryptarenVerificationCode v-model="enrollCode" :length="6" label="Doğrulama kodu" />
              </KryptarenFormField>
              <KryptarenButton type="submit" variant="primary" :disabled="enrollBusy">
                {{ enrollBusy ? 'Doğrulanıyor…' : 'Kurulumu tamamla' }}
              </KryptarenButton>
            </KryptarenForm>
          </template>

          <div v-else class="cryptic-inline">
            <KryptarenSpinner v-if="enrollBusy" label="Kurulum hazırlanıyor…" />
            <span v-else class="cryptic-muted">Kurulum bilgisi alınamadı.</span>
            <KryptarenButton :disabled="enrollBusy" @click="beginEnroll">Yeniden dene</KryptarenButton>
          </div>
        </div>
      </KryptarenCard>

      <KryptarenCard title="Cihazlar">
        <template #actions>
          <KryptarenBadge tone="neutral" theme="dark">{{ devices.length }}</KryptarenBadge>
        </template>

        <div class="cryptic-stack">
          <p class="cryptic-muted">
            Cihazlar <code>cryptic enroll</code> komutuyla kaydedilir; onayı yönetici verir.
          </p>

          <KryptarenTable
            v-if="devices.length > 0"
            :columns="deviceColumns"
            :rows="deviceRows"
            caption="Kayıtlı cihazlar"
          />
          <KryptarenEmptyState
            v-else
            title="Kayıtlı cihaz yok"
            description="`cryptic enroll` ile bir cihaz kaydedin, ardından yönetici onayı bekleyin."
          />

          <div v-if="devices.length > 0" class="cryptic-inline">
            <KryptarenBadge
              v-for="device in devices"
              :key="device.id"
              :tone="deviceTone(device.status)"
              theme="dark"
            >
              {{ device.name }} · {{ deviceStatusLabel(device.status) }}
            </KryptarenBadge>
          </div>
        </div>
      </KryptarenCard>

      <KryptarenCard title="İzinli VPN Servisleri">
        <template #actions>
          <KryptarenBadge tone="neutral" theme="dark">{{ services.length }}</KryptarenBadge>
        </template>

        <div class="cryptic-stack">
          <AppAlert v-if="connectError" kind="error" :message="connectError" />

          <div v-if="grant" class="cryptic-grant">
            <div class="cryptic-grant__row">
              <KryptarenBadge tone="success" theme="dark">Tünel izni aktif</KryptarenBadge>
              <strong>{{ grant.service_name }}</strong>
              <KryptarenBadge tone="info" theme="dark">
                {{ protocolLabel(grant.protocol) }}
              </KryptarenBadge>
              <span class="cryptic-mono cryptic-muted">{{ grant.host }}:{{ grant.port }}</span>
              <KryptarenCountdown :seconds="grantSeconds" />
            </div>
            <p class="cryptic-muted">
              Bitiş: {{ formatDateTime(grant.expires_at) }} · Tek hedefli ve süreli izin. İptal
              edilirse tünel anında kapanır.
            </p>
          </div>

          <div v-if="services.length > 0" class="cryptic-service-grid">
            <KryptarenCard v-for="service in services" :key="service.id" :title="service.name">
              <template #actions>
                <KryptarenBadge tone="info" theme="dark">
                  {{ protocolLabel(service.protocol) }}
                </KryptarenBadge>
              </template>

              <div class="cryptic-service">
                <p class="cryptic-mono cryptic-muted">{{ service.host }}:{{ service.port }}</p>

                <div class="cryptic-inline">
                  <KryptarenBadge :tone="service.allowed ? 'success' : 'neutral'" theme="dark">
                    {{ service.allowed ? 'İzinli' : 'Yetki yok' }}
                  </KryptarenBadge>
                  <span class="cryptic-shell__header-spacer" />
                  <KryptarenButton
                    variant="primary"
                    size="sm"
                    :disabled="!canConnect(service) || connectingId !== null"
                    :title="connectBlockedReason(service)"
                    @click="requestGrant(service)"
                  >
                    {{ connectingId === service.id ? 'Bağlanıyor…' : 'Bağlan' }}
                  </KryptarenButton>
                </div>
              </div>
            </KryptarenCard>
          </div>

          <KryptarenEmptyState
            v-else
            title="Erişilebilir servis yok"
            description="Yönetici henüz rolünüze bir hedef servis atamadı."
          />
        </div>
      </KryptarenCard>

      <KryptarenCard title="Oturum">
        <template #actions>
          <KryptarenButton variant="ghost" size="sm" @click="logout">Çıkış</KryptarenButton>
        </template>

        <div class="cryptic-stack">
          <KryptarenDescriptions
            :items="[
              { label: 'E-posta', value: user?.email ?? '—' },
              { label: 'Görünen ad', value: user?.displayName ?? '—' },
            ]"
          />

          <KryptarenDivider />

          <div class="cryptic-stack cryptic-stack--tight">
            <p class="cryptic-muted">İzinler</p>
            <div class="cryptic-inline">
              <KryptarenBadge
                v-for="permission in permissions"
                :key="permission"
                tone="neutral"
                theme="dark"
              >
                {{ permission }}
              </KryptarenBadge>
              <span v-if="permissions.length === 0" class="cryptic-muted">İzin yok.</span>
            </div>
          </div>
        </div>
      </KryptarenCard>
    </template>
  </div>
</template>
