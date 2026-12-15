<script setup lang="ts">
import type { LoginResponse, MeResponse, SessionResponse } from '~/types/api'

definePageMeta({ layout: 'auth' })

const route = useRoute()
const { get, post, apiErrorMessage, apiErrorCode } = useApi()
const { setSession, setMe } = useSession()

const phase = ref<'credentials' | 'totp'>('credentials')
const loading = ref(false)
const error = ref<string | null>(null)
const challengeId = ref<string | null>(null)
const totpCode = ref('')

const form = reactive({ orgSlug: '', email: '', password: '' })

const redirectTarget = computed(() =>
  typeof route.query.redirect === 'string' && route.query.redirect.startsWith('/')
    ? route.query.redirect
    : '/dashboard',
)

async function finishLogin(
  token: string,
  trustLevel: SessionResponse['trust_level'],
  expiresAt?: string,
) {
  setSession({ token, trustLevel, expiresAt })
  const me = await get<MeResponse>('/api/v1/auth/me')
  setMe(me)
  await navigateTo(redirectTarget.value)
}

async function submitCredentials(): Promise<void> {
  if (loading.value) return
  loading.value = true
  error.value = null

  try {
    const result = await post<LoginResponse>(
      '/api/v1/auth/login',
      {
        org_slug: form.orgSlug.trim(),
        email: form.email.trim(),
        password: form.password,
      },
      { anonymous: true },
    )

    if (result.mfa_required) {
      if (!result.challenge_id) {
        error.value = 'Sunucu doğrulama kimliği döndürmedi.'
        return
      }
      challengeId.value = result.challenge_id
      totpCode.value = ''
      phase.value = 'totp'
      return
    }

    if (!result.session_token || !result.trust_level) {
      error.value = 'Sunucu oturum bilgisi döndürmedi.'
      return
    }

    await finishLogin(result.session_token, result.trust_level, result.expires_at)
  } catch (err) {
    error.value = apiErrorMessage(err, 'Giriş başarısız.')
  } finally {
    loading.value = false
  }
}

async function verifyTotp(): Promise<void> {
  if (loading.value || !challengeId.value) return
  if (!/^\d{6}$/.test(totpCode.value)) {
    error.value = 'Kod 6 haneli olmalı.'
    return
  }

  loading.value = true
  error.value = null

  try {
    const session = await post<SessionResponse>(
      '/api/v1/auth/totp/verify',
      { challenge_id: challengeId.value, code: totpCode.value },
      { anonymous: true },
    )
    await finishLogin(session.session_token, session.trust_level, session.expires_at)
  } catch (err) {
    const code = apiErrorCode(err)
    if (code === 'mfa_replay') {
      error.value = 'Bu kod daha önce kullanıldı.'
    } else if (code === 'mfa_invalid') {
      error.value = 'Kod geçersiz.'
    } else {
      error.value = apiErrorMessage(err, 'Doğrulama başarısız.')
    }
    totpCode.value = ''
  } finally {
    loading.value = false
  }
}

watch(totpCode, (value) => {
  if (value.length === 6 && !loading.value) void verifyTotp()
})

function backToCredentials(): void {
  phase.value = 'credentials'
  challengeId.value = null
  totpCode.value = ''
  error.value = null
}
</script>

<template>
  <div class="cryptic-stack">
    <KryptarenPageHeader
      :title="phase === 'credentials' ? 'Giriş' : 'İki Adımlı Doğrulama'"
      :description="
        phase === 'credentials'
          ? 'Kurum kısa adınız ve hesabınızla oturum açın.'
          : 'Authenticator uygulamanızdaki 6 haneli kodu girin.'
      "
    />

    <KryptarenForm v-if="phase === 'credentials'" @submit="submitCredentials">
      <AppField
        v-model="form.orgSlug"
        label="Kurum kısa adı"
        placeholder="kryptaren"
        autocomplete="organization"
        required
      />
      <AppField
        v-model="form.email"
        label="E-posta"
        type="email"
        inputmode="email"
        placeholder="admin@example.com"
        autocomplete="username"
        required
      />
      <AppField
        v-model="form.password"
        label="Parola"
        type="password"
        autocomplete="current-password"
        required
      />

      <AppAlert v-if="error" kind="error" :message="error" />

      <KryptarenButton type="submit" variant="primary" :disabled="loading">
        {{ loading ? 'Doğrulanıyor…' : 'Giriş Yap' }}
      </KryptarenButton>
    </KryptarenForm>

    <KryptarenForm v-else @submit="verifyTotp">
      <KryptarenFormField label="TOTP kodu" hint="Kod 6 hane girildiğinde otomatik doğrulanır.">
        <KryptarenVerificationCode v-model="totpCode" :length="6" label="TOTP kodu" />
      </KryptarenFormField>

      <AppAlert v-if="error" kind="error" :message="error" />

      <KryptarenButton type="submit" variant="primary" :disabled="loading">
        {{ loading ? 'Doğrulanıyor…' : 'Doğrula' }}
      </KryptarenButton>
      <KryptarenButton variant="ghost" :disabled="loading" @click="backToCredentials">
        Geri
      </KryptarenButton>
    </KryptarenForm>
  </div>
</template>
