<script setup lang="ts">
import type { SetupCompleteRequest, SetupStatusResponse } from '~/types/api'

definePageMeta({ layout: 'auth' })

const { get, post, apiErrorMessage, apiErrorCode } = useApi()

const STEPS = ['Kurum', 'Yönetici', 'Onay'] as const

const current = ref(0)
const checking = ref(true)
const completed = ref(false)
const submitting = ref(false)
const success = ref(false)
const error = ref<string | null>(null)

const form = reactive({
  orgName: '',
  orgSlug: '',
  adminDisplayName: '',
  adminEmail: '',
  adminPassword: '',
  confirm: '',
})

const slugTouched = ref(false)
const errors = reactive<Record<string, string>>({})

const SLUG_PATTERN = /^[a-z0-9-]{3,40}$/

function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[çğıöşü]/g, (char) => {
      const map: Record<string, string> = { ç: 'c', ğ: 'g', ı: 'i', ö: 'o', ş: 's', ü: 'u' }
      return map[char] ?? char
    })
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
}

watch(
  () => form.orgName,
  (name) => {
    if (!slugTouched.value) form.orgSlug = slugify(name)
  },
)

function validateStep1(): boolean {
  delete errors.orgName
  delete errors.orgSlug

  if (form.orgName.trim().length < 2) {
    errors.orgName = 'Kurum adı en az 2 karakter olmalı.'
  }
  if (!SLUG_PATTERN.test(form.orgSlug)) {
    errors.orgSlug = 'Kısa ad 3-40 karakter olmalı; yalnızca a-z, 0-9 ve tire kullanın.'
  }
  return !errors.orgName && !errors.orgSlug
}

function validateStep2(): boolean {
  delete errors.adminDisplayName
  delete errors.adminEmail
  delete errors.adminPassword
  delete errors.confirm

  if (form.adminDisplayName.trim().length < 2) {
    errors.adminDisplayName = 'Görünen ad en az 2 karakter olmalı.'
  }
  if (!form.adminEmail.includes('@')) {
    errors.adminEmail = 'Geçerli bir e-posta adresi girin.'
  }
  if (form.adminPassword.length < 12) {
    errors.adminPassword = 'Parola en az 12 karakter olmalı.'
  }
  if (form.adminPassword !== form.confirm) {
    errors.confirm = 'Parolalar eşleşmiyor.'
  }
  return !errors.adminDisplayName && !errors.adminEmail && !errors.adminPassword && !errors.confirm
}

function onStepChange(next: number): void {
  error.value = null
  if (next > current.value) {
    if (current.value === 0 && !validateStep1()) return
    if (current.value === 1 && !validateStep2()) return
  }
  current.value = Math.min(Math.max(next, 0), STEPS.length - 1)
}

async function loadStatus(): Promise<void> {
  checking.value = true
  try {
    const status = await get<SetupStatusResponse>('/api/v1/setup/status', { anonymous: true })
    completed.value = status.completed === true
  } catch (err) {
    error.value = apiErrorMessage(err, 'Kurulum durumu alınamadı.')
  } finally {
    checking.value = false
  }
}

async function submit(): Promise<void> {
  if (submitting.value) return
  if (!validateStep1() || !validateStep2()) {
    current.value = validateStep1() ? 1 : 0
    return
  }

  submitting.value = true
  error.value = null

  const payload: SetupCompleteRequest = {
    org_name: form.orgName.trim(),
    org_slug: form.orgSlug.trim(),
    admin_email: form.adminEmail.trim(),
    admin_password: form.adminPassword,
    admin_display_name: form.adminDisplayName.trim(),
  }

  try {
    await post('/api/v1/setup/complete', payload, { anonymous: true })
    success.value = true
    setTimeout(() => {
      void navigateTo('/login')
    }, 1800)
  } catch (err) {
    if (apiErrorCode(err) === 'setup_completed') {
      completed.value = true
    } else {
      error.value = apiErrorMessage(err, 'Kurulum tamamlanamadı.')
    }
  } finally {
    submitting.value = false
  }
}

onMounted(loadStatus)
</script>

<template>
  <div class="cryptic-stack">
    <KryptarenPageHeader
      title="İlk Kurulum"
      description="Kurumunuzu ve ilk yönetici hesabını oluşturun. Bu işlem yalnızca bir kez çalışır."
    />

    <KryptarenSpinner v-if="checking" label="Kurulum durumu kontrol ediliyor…" />

    <template v-else-if="completed">
      <KryptarenAlert tone="info" title="Kurulum tamamlanmış">
        Bu örnek için yeni bir kurulum başlatılamaz. Giriş ekranını kullanın.
      </KryptarenAlert>
      <KryptarenButton variant="primary" @click="navigateTo('/login')">
        Giriş sayfasına git
      </KryptarenButton>
    </template>

    <template v-else-if="success">
      <KryptarenAlert tone="success" title="Kurulum tamamlandı">
        Giriş sayfasına yönlendiriliyorsunuz…
      </KryptarenAlert>
      <KryptarenButton variant="primary" @click="navigateTo('/login')">
        Giriş sayfasına git
      </KryptarenButton>
    </template>

    <template v-else>
      <KryptarenStepper :steps="[...STEPS]" :current="current" />

      <KryptarenForm @submit="submit">
        <template v-if="current === 0">
          <AppField
            v-model="form.orgName"
            label="Kurum adı"
            placeholder="Kryptaren Teknoloji"
            autocomplete="organization"
            :error="errors.orgName"
            required
          />
          <AppField
            v-model="form.orgSlug"
            label="Kurum kısa adı"
            placeholder="kryptaren"
            hint="Giriş ekranında kullanılır: a-z, 0-9 ve tire (3-40 karakter)."
            :error="errors.orgSlug"
            required
            @update:model-value="slugTouched = true"
          />
        </template>

        <template v-else-if="current === 1">
          <AppField
            v-model="form.adminDisplayName"
            label="Yönetici adı"
            placeholder="Ada Lovelace"
            autocomplete="name"
            :error="errors.adminDisplayName"
            required
          />
          <AppField
            v-model="form.adminEmail"
            label="E-posta"
            type="email"
            inputmode="email"
            placeholder="admin@example.com"
            autocomplete="email"
            :error="errors.adminEmail"
            required
          />
          <AppField
            v-model="form.adminPassword"
            label="Parola"
            type="password"
            autocomplete="new-password"
            hint="En az 12 karakter."
            :error="errors.adminPassword"
            required
          />
          <AppField
            v-model="form.confirm"
            label="Parola (tekrar)"
            type="password"
            autocomplete="new-password"
            :error="errors.confirm"
            required
          />
        </template>

        <template v-else>
          <KryptarenDescriptions
            :items="[
              { label: 'Kurum', value: form.orgName },
              { label: 'Kısa ad', value: form.orgSlug },
              { label: 'Yönetici', value: form.adminDisplayName },
              { label: 'E-posta', value: form.adminEmail },
            ]"
          />
          <KryptarenInlineCallout tone="info" title="Parola güvenliği">
            Parola sunucuda Argon2id ile hash'lenir; hiçbir yerde saklanmaz veya gösterilmez.
          </KryptarenInlineCallout>
        </template>

        <AppAlert v-if="error" kind="error" :message="error" />

        <KryptarenCluster>
          <KryptarenButton
            v-if="current > 0"
            variant="ghost"
            :disabled="submitting"
            @click="onStepChange(current - 1)"
          >
            Geri
          </KryptarenButton>
          <span style="margin-inline-start: auto" />
          <KryptarenButton
            v-if="current < STEPS.length - 1"
            variant="primary"
            @click="onStepChange(current + 1)"
          >
            Devam
          </KryptarenButton>
          <KryptarenButton v-else type="submit" variant="primary" :disabled="submitting">
            {{ submitting ? 'Kuruluyor…' : 'Kurulumu Tamamla' }}
          </KryptarenButton>
        </KryptarenCluster>
      </KryptarenForm>
    </template>
  </div>
</template>
