<script setup lang="ts">
import type {
  AdminRole,
  AdminRoleListResponse,
  AdminService,
  AdminServiceListResponse,
  AdminUser,
  AdminUserListResponse,
  ApiError,
  AuditLogEntry,
  AuditLogListResponse,
  AuditOutcome,
  CreatedResponse,
  Device,
  DeviceListResponse,
  DeviceStatus,
  MeResponse,
  PermissionInfo,
  PermissionListResponse,
  ServiceProtocol,
} from '~/types/api'

definePageMeta({ layout: 'default' })

const { get, post, put, apiErrorMessage } = useApi()
const { user, hasPermission, setMe, clearSession } = useSession()

type TabId = 'users' | 'roles' | 'devices' | 'services' | 'audit'

interface TabDef {
  id: TabId
  label: string
  permission: string
}

const TABS: TabDef[] = [
  { id: 'users', label: 'Kullanıcılar', permission: 'users.read' },
  { id: 'roles', label: 'Roller & İzinler', permission: 'roles.read' },
  { id: 'devices', label: 'Cihazlar', permission: 'devices.read' },
  { id: 'services', label: 'Hedef Servisler', permission: 'services.read' },
  { id: 'audit', label: 'Audit Log', permission: 'audit.read' },
]

const GUARD_PERMISSIONS = ['org.admin', 'users.read', 'roles.read', 'devices.read', 'audit.read']
const PROTOCOLS: ServiceProtocol[] = ['tcp', 'udp', 'http', 'https']

const loading = ref(true)
const denied = ref(false)
const ready = ref(false)
const activeTab = ref<TabId>('users')

const loaded = reactive<Record<TabId, boolean>>({
  users: false,
  roles: false,
  devices: false,
  services: false,
  audit: false,
})

// --- Users -------------------------------------------------------------------
const adminUsers = ref<AdminUser[]>([])
const usersLoading = ref(false)
const usersError = ref<string | null>(null)
const usersBusyId = ref<string | null>(null)
const createUserBusy = ref(false)
const createUserError = ref<string | null>(null)
const createUserNotice = ref<string | null>(null)
const createUserForm = reactive({
  email: '',
  displayName: '',
  password: '',
  roleIds: [] as string[],
})

// --- Roles & permissions -----------------------------------------------------
const roles = ref<AdminRole[]>([])
const permissionCatalog = ref<PermissionInfo[]>([])
const rolesLoading = ref(false)
const rolesError = ref<string | null>(null)
const matrixBusy = ref<string | null>(null)
const matrixError = ref<string | null>(null)
const createRoleBusy = ref(false)
const createRoleError = ref<string | null>(null)
const createRoleNotice = ref<string | null>(null)
const createRoleForm = reactive({
  name: '',
  description: '',
  permissions: [] as string[],
})

// --- Devices -----------------------------------------------------------------
const devices = ref<Device[]>([])
const devicesLoading = ref(false)
const devicesError = ref<string | null>(null)
const devicesBusyId = ref<string | null>(null)
const devicesNotice = ref<string | null>(null)
const revokeTarget = ref<Device | null>(null)

// --- Services ----------------------------------------------------------------
const adminServices = ref<AdminService[]>([])
const servicesLoading = ref(false)
const servicesError = ref<string | null>(null)
const createServiceBusy = ref(false)
const createServiceError = ref<string | null>(null)
const createServiceNotice = ref<string | null>(null)
const createServiceForm = reactive({
  name: '',
  protocol: 'tcp' as ServiceProtocol,
  host: '',
  port: '',
  requiredPermission: '',
})

// --- Audit -------------------------------------------------------------------
const auditLogs = ref<AuditLogEntry[]>([])
const auditLoading = ref(false)
const auditError = ref<string | null>(null)

const activeTabDef = computed<TabDef>(
  () => TABS.find((tab) => tab.id === activeTab.value) ?? TABS[0]!,
)

const isOrgAdmin = computed(() => user.value?.isOrgAdmin === true)

function isUnauthorized(err: unknown): boolean {
  return (err as Partial<ApiError> | null)?.status === 401
}

async function redirectToLogin(): Promise<void> {
  clearSession()
  await navigateTo('/login')
}

function canAccess(tab: TabDef): boolean {
  return isOrgAdmin.value || hasPermission(tab.permission)
}

function userStatusBadge(status: string): string {
  switch (status) {
    case 'active':
      return 'k-badge--green'
    case 'suspended':
      return 'k-badge--red'
    case 'pending':
      return 'k-badge--yellow'
    default:
      return 'k-badge--neutral'
  }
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

function deviceBadge(status: DeviceStatus): string {
  switch (status) {
    case 'approved':
      return 'k-badge--green'
    case 'pending':
      return 'k-badge--yellow'
    case 'revoked':
      return 'k-badge--red'
    default:
      return 'k-badge--neutral'
  }
}

function outcomeBadge(outcome: AuditOutcome): string {
  switch (outcome) {
    case 'success':
      return 'k-badge--green'
    case 'denied':
      return 'k-badge--red'
    case 'failure':
      return 'k-badge--yellow'
    default:
      return 'k-badge--neutral'
  }
}

const SECRET_KEY_PATTERN = /(secret|token|password|passwd|hash|private|nonce|ciphertext|key)/i

function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redact)
  if (typeof value === 'object' && value !== null) {
    const source = value as Record<string, unknown>
    const output: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(source)) {
      output[key] = SECRET_KEY_PATTERN.test(key) ? '[redacted]' : redact(entry)
    }
    return output
  }
  return value
}

/** Compact, secret-free rendering of an audit `detail` payload. */
function compactDetail(detail: string | null | undefined): string {
  if (!detail) return ''
  try {
    return JSON.stringify(redact(JSON.parse(detail)))
  } catch {
    return detail
  }
}

// --- Loaders -----------------------------------------------------------------
async function loadUsers(): Promise<void> {
  usersLoading.value = true
  usersError.value = null

  try {
    const response = await get<AdminUserListResponse>('/api/v1/admin/users')
    adminUsers.value = response.users
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    usersError.value = apiErrorMessage(err, 'Kullanıcılar yüklenemedi.')
  } finally {
    usersLoading.value = false
  }
}

async function loadRoles(): Promise<void> {
  rolesLoading.value = true
  rolesError.value = null

  try {
    const [roleResponse, permissionResponse] = await Promise.all([
      get<AdminRoleListResponse>('/api/v1/admin/roles'),
      get<PermissionListResponse>('/api/v1/admin/permissions'),
    ])
    roles.value = roleResponse.roles
    permissionCatalog.value = permissionResponse.permissions
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    rolesError.value = apiErrorMessage(err, 'Roller yüklenemedi.')
  } finally {
    rolesLoading.value = false
  }
}

async function loadDevices(): Promise<void> {
  devicesLoading.value = true
  devicesError.value = null

  try {
    const response = await get<DeviceListResponse>('/api/v1/devices')
    devices.value = response.devices
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    devicesError.value = apiErrorMessage(err, 'Cihazlar yüklenemedi.')
  } finally {
    devicesLoading.value = false
  }
}

async function loadServices(): Promise<void> {
  servicesLoading.value = true
  servicesError.value = null

  try {
    const response = await get<AdminServiceListResponse>('/api/v1/admin/services')
    adminServices.value = response.services
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    servicesError.value = apiErrorMessage(err, 'Servisler yüklenemedi.')
  } finally {
    servicesLoading.value = false
  }
}

async function loadAudit(): Promise<void> {
  auditLoading.value = true
  auditError.value = null

  try {
    const response = await get<AuditLogListResponse>('/api/v1/admin/audit-logs', {
      query: { limit: 50 },
    })
    auditLogs.value = response.logs
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    auditError.value = apiErrorMessage(err, 'Denetim kayıtları yüklenemedi.')
  } finally {
    auditLoading.value = false
  }
}

async function ensureLoaded(tab: TabId): Promise<void> {
  if (loaded[tab]) return
  if (!canAccess(TABS.find((entry) => entry.id === tab) ?? TABS[0]!)) return

  switch (tab) {
    case 'users':
      await Promise.all([loadUsers(), loadRoles()])
      break
    case 'roles':
      await loadRoles()
      break
    case 'devices':
      await loadDevices()
      break
    case 'services':
      await Promise.all([loadServices(), loadRoles()])
      break
    case 'audit':
      await loadAudit()
      break
  }

  // Only mark as loaded when the fetch succeeded, so a failed tab retries on re-activation.
  loaded[tab] = !hasTabError(tab)
}

function hasTabError(tab: TabId): boolean {
  switch (tab) {
    case 'users':
      return usersError.value !== null
    case 'roles':
      return rolesError.value !== null
    case 'devices':
      return devicesError.value !== null
    case 'services':
      return servicesError.value !== null
    case 'audit':
      return auditError.value !== null
  }
}

function selectTab(tab: TabId): void {
  activeTab.value = tab
}

watch(
  [activeTab, ready],
  ([tab, isReady]) => {
    if (isReady) void ensureLoaded(tab)
  },
  { immediate: true },
)

// --- Users mutations ---------------------------------------------------------
function toggleRoleId(roleId: string, checked: boolean): void {
  if (checked) {
    if (!createUserForm.roleIds.includes(roleId)) createUserForm.roleIds.push(roleId)
    return
  }
  createUserForm.roleIds = createUserForm.roleIds.filter((id) => id !== roleId)
}

function onRoleIdChange(roleId: string, event: Event): void {
  const target = event.target
  if (!(target instanceof HTMLInputElement)) return
  toggleRoleId(roleId, target.checked)
}

async function createUser(): Promise<void> {
  if (createUserBusy.value) return

  createUserError.value = null
  createUserNotice.value = null

  if (!createUserForm.email.includes('@')) {
    createUserError.value = 'Geçerli bir e-posta adresi girin.'
    return
  }
  if (createUserForm.displayName.trim().length < 2) {
    createUserError.value = 'Görünen ad en az 2 karakter olmalı.'
    return
  }
  if (createUserForm.password.length < 12) {
    createUserError.value = 'Parola en az 12 karakter olmalı.'
    return
  }

  createUserBusy.value = true

  try {
    await post<CreatedResponse>('/api/v1/admin/users', {
      email: createUserForm.email.trim(),
      display_name: createUserForm.displayName.trim(),
      password: createUserForm.password,
      role_ids: [...createUserForm.roleIds],
    })
    createUserForm.email = ''
    createUserForm.displayName = ''
    createUserForm.password = ''
    createUserForm.roleIds = []
    createUserNotice.value = 'Kullanıcı oluşturuldu.'
    await loadUsers()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    createUserError.value = apiErrorMessage(err, 'Kullanıcı oluşturulamadı.')
  } finally {
    createUserBusy.value = false
  }
}

async function setUserStatus(target: AdminUser, action: 'suspend' | 'reactivate'): Promise<void> {
  if (usersBusyId.value !== null) return

  usersBusyId.value = target.id
  usersError.value = null

  try {
    await post<void>(`/api/v1/admin/users/${target.id}/${action}`)
    await loadUsers()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    usersError.value = apiErrorMessage(err, 'Kullanıcı durumu güncellenemedi.')
  } finally {
    usersBusyId.value = null
  }
}

// --- Roles mutations ---------------------------------------------------------
function onMatrixToggle(role: AdminRole, code: string, event: Event): void {
  const target = event.target
  if (!(target instanceof HTMLInputElement)) return
  void togglePermission(role, code, target.checked)
}

async function togglePermission(role: AdminRole, code: string, checked: boolean): Promise<void> {
  if (matrixBusy.value !== null) return

  const previous = [...role.permissions]
  const next = checked ? [...previous, code] : previous.filter((entry) => entry !== code)

  role.permissions = next
  matrixBusy.value = `${role.id}:${code}`
  matrixError.value = null

  try {
    await put<void>(`/api/v1/admin/roles/${role.id}/permissions`, { permissions: next })
  } catch (err) {
    role.permissions = previous
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    matrixError.value = apiErrorMessage(err, 'İzin güncellenemedi.')
  } finally {
    matrixBusy.value = null
  }
}

function toggleCreateRolePermission(code: string, checked: boolean): void {
  if (checked) {
    if (!createRoleForm.permissions.includes(code)) createRoleForm.permissions.push(code)
    return
  }
  createRoleForm.permissions = createRoleForm.permissions.filter((entry) => entry !== code)
}

function onCreateRolePermissionChange(code: string, event: Event): void {
  const target = event.target
  if (!(target instanceof HTMLInputElement)) return
  toggleCreateRolePermission(code, target.checked)
}

async function createRole(): Promise<void> {
  if (createRoleBusy.value) return

  createRoleError.value = null
  createRoleNotice.value = null

  if (createRoleForm.name.trim().length < 2) {
    createRoleError.value = 'Rol adı en az 2 karakter olmalı.'
    return
  }

  createRoleBusy.value = true

  try {
    await post<CreatedResponse>('/api/v1/admin/roles', {
      name: createRoleForm.name.trim(),
      description: createRoleForm.description.trim(),
      permissions: [...createRoleForm.permissions],
    })
    createRoleForm.name = ''
    createRoleForm.description = ''
    createRoleForm.permissions = []
    createRoleNotice.value = 'Rol oluşturuldu.'
    await loadRoles()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    createRoleError.value = apiErrorMessage(err, 'Rol oluşturulamadı.')
  } finally {
    createRoleBusy.value = false
  }
}

// --- Devices mutations -------------------------------------------------------
async function approveDevice(target: Device): Promise<void> {
  if (devicesBusyId.value !== null) return

  devicesBusyId.value = target.id
  devicesError.value = null
  devicesNotice.value = null

  try {
    await post<void>(`/api/v1/admin/devices/${target.id}/approve`)
    devicesNotice.value = `${target.name} onaylandı.`
    await loadDevices()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    devicesError.value = apiErrorMessage(err, 'Cihaz onaylanamadı.')
  } finally {
    devicesBusyId.value = null
  }
}

function askRevokeDevice(target: Device): void {
  revokeTarget.value = target
}

function cancelRevokeDevice(): void {
  revokeTarget.value = null
}

async function confirmRevokeDevice(): Promise<void> {
  const target = revokeTarget.value
  if (!target || devicesBusyId.value !== null) return

  devicesBusyId.value = target.id
  devicesError.value = null
  devicesNotice.value = null

  try {
    await post<void>(`/api/v1/admin/devices/${target.id}/revoke`)
    revokeTarget.value = null
    devicesNotice.value = `${target.name} iptal edildi. Açık VPN tünelleri anında kapatıldı.`
    await loadDevices()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    devicesError.value = apiErrorMessage(err, 'Cihaz iptal edilemedi.')
  } finally {
    devicesBusyId.value = null
  }
}

// --- Services mutations ------------------------------------------------------
async function createService(): Promise<void> {
  if (createServiceBusy.value) return

  createServiceError.value = null
  createServiceNotice.value = null

  const port = Number.parseInt(createServiceForm.port, 10)

  if (createServiceForm.name.trim().length < 2) {
    createServiceError.value = 'Servis adı en az 2 karakter olmalı.'
    return
  }
  if (createServiceForm.host.trim().length < 1) {
    createServiceError.value = 'Hedef adres (host) gerekli.'
    return
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    createServiceError.value = 'Port 1-65535 aralığında olmalı.'
    return
  }
  if (!createServiceForm.requiredPermission) {
    createServiceError.value = 'Gerekli izin seçilmeli.'
    return
  }

  createServiceBusy.value = true

  try {
    await post<CreatedResponse>('/api/v1/admin/services', {
      name: createServiceForm.name.trim(),
      protocol: createServiceForm.protocol,
      host: createServiceForm.host.trim(),
      port,
      required_permission: createServiceForm.requiredPermission,
    })
    createServiceForm.name = ''
    createServiceForm.host = ''
    createServiceForm.port = ''
    createServiceNotice.value = 'Servis oluşturuldu.'
    await loadServices()
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    createServiceError.value = apiErrorMessage(err, 'Servis oluşturulamadı.')
  } finally {
    createServiceBusy.value = false
  }
}

// --- Guard -------------------------------------------------------------------
onMounted(async () => {
  try {
    const me = await get<MeResponse>('/api/v1/auth/me')
    setMe(me)

    const allowed =
      me.user.is_org_admin || GUARD_PERMISSIONS.some((code) => me.permissions.includes(code))

    denied.value = !allowed
    ready.value = allowed
  } catch (err) {
    if (isUnauthorized(err)) {
      await redirectToLogin()
      return
    }
    denied.value = true
  } finally {
    loading.value = false
  }
})
</script>

<template>
  <section class="k-stack">
    <header class="k-page-header">
      <div>
        <h1 class="k-page-header__title">Admin</h1>
        <p class="k-page-header__subtitle">
          Kullanıcı, rol, cihaz, servis ve denetim kayıtları yönetimi.
        </p>
      </div>
      <span class="k-badge k-badge--neutral">{{ user?.email ?? '—' }}</span>
    </header>

    <p v-if="loading" class="k-text-sm k-muted">Yükleniyor…</p>

    <article v-else-if="denied" class="k-card">
      <h2 class="k-card__title">Yetkiniz yok</h2>
      <p class="k-text-sm k-muted">
        Bu bölüm için <code>org.admin</code>, <code>users.read</code>, <code>roles.read</code>,
        <code>devices.read</code> veya <code>audit.read</code> izinlerinden biri gerekir.
      </p>
    </article>

    <template v-else>
      <nav class="k-tabs" role="tablist" aria-label="Admin bölümleri">
        <button
          v-for="tab in TABS"
          :key="tab.id"
          type="button"
          class="k-tab"
          :class="{ 'is-active': activeTab === tab.id }"
          role="tab"
          :aria-selected="activeTab === tab.id"
          @click="selectTab(tab.id)"
        >
          {{ tab.label }}
        </button>
      </nav>

      <article v-if="!canAccess(activeTabDef)" class="k-card">
        <h2 class="k-card__title">Yetkiniz yok</h2>
        <p class="k-text-sm k-muted">
          Bu sekme için <code>{{ activeTabDef.permission }}</code> izni gerekir.
        </p>
      </article>

      <!-- 1. Kullanıcılar -->
      <template v-else-if="activeTab === 'users'">
        <article class="k-card">
          <div class="k-card__header">
            <h2 class="k-card__title">Kullanıcılar</h2>
            <button type="button" class="k-btn" :disabled="usersLoading" @click="loadUsers">
              Yenile
            </button>
          </div>

          <AppAlert v-if="usersError" kind="error" :message="usersError" />

          <p v-if="usersLoading" class="k-text-sm k-muted">Yükleniyor…</p>

          <div v-else class="k-table-wrap">
            <table class="k-table">
              <thead>
                <tr>
                  <th>E-posta</th>
                  <th>Görünen ad</th>
                  <th>Durum</th>
                  <th>Güven</th>
                  <th>Roller</th>
                  <th>İşlem</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="entry in adminUsers" :key="entry.id">
                  <td>{{ entry.email }}</td>
                  <td>{{ entry.display_name }}</td>
                  <td>
                    <span class="k-badge" :class="userStatusBadge(entry.status)">
                      {{ entry.status }}
                    </span>
                  </td>
                  <td><TrustShield :level="entry.trust_level" /></td>
                  <td>
                    <div class="k-row k-wrap">
                      <span
                        v-for="role in entry.roles"
                        :key="role"
                        class="k-badge k-badge--neutral"
                      >
                        {{ role }}
                      </span>
                      <span v-if="entry.roles.length === 0" class="k-text-xs k-muted">—</span>
                    </div>
                  </td>
                  <td>
                    <button
                      v-if="entry.status === 'suspended'"
                      type="button"
                      class="k-btn"
                      :disabled="usersBusyId !== null"
                      @click="setUserStatus(entry, 'reactivate')"
                    >
                      Etkinleştir
                    </button>
                    <button
                      v-else
                      type="button"
                      class="k-btn k-btn--danger"
                      :disabled="usersBusyId !== null"
                      @click="setUserStatus(entry, 'suspend')"
                    >
                      Askıya al
                    </button>
                  </td>
                </tr>
                <tr v-if="adminUsers.length === 0">
                  <td colspan="6" class="k-muted">Kullanıcı bulunamadı.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>

        <article class="k-card">
          <div class="k-card__header">
            <h2 class="k-card__title">Kullanıcı ekle</h2>
          </div>

          <AppAlert v-if="createUserError" kind="error" :message="createUserError" />
          <AppAlert v-if="createUserNotice" kind="success" :message="createUserNotice" />

          <form class="k-stack" @submit.prevent="createUser">
            <div class="k-form-grid">
              <AppField
                v-model="createUserForm.email"
                label="E-posta"
                type="email"
                inputmode="email"
                autocomplete="off"
                required
              />
              <AppField
                v-model="createUserForm.displayName"
                label="Görünen ad"
                autocomplete="off"
                required
              />
              <AppField
                v-model="createUserForm.password"
                label="Parola"
                type="password"
                autocomplete="new-password"
                hint="En az 12 karakter."
                required
              />
            </div>

            <div>
              <p class="k-label">Roller</p>
              <div class="k-row k-wrap">
                <label v-for="role in roles" :key="role.id" class="k-checkbox">
                  <input
                    type="checkbox"
                    :checked="createUserForm.roleIds.includes(role.id)"
                    @change="onRoleIdChange(role.id, $event)"
                  />
                  {{ role.name }}
                </label>
                <span v-if="roles.length === 0" class="k-text-xs k-muted">
                  Rol listesi yüklenemedi veya boş.
                </span>
              </div>
            </div>

            <div class="k-row">
              <div class="k-spacer" />
              <button type="submit" class="k-btn k-btn--primary" :disabled="createUserBusy">
                {{ createUserBusy ? 'Oluşturuluyor…' : 'Kullanıcı ekle' }}
              </button>
            </div>
          </form>
        </article>
      </template>

      <!-- 2. Roller & İzinler -->
      <template v-else-if="activeTab === 'roles'">
        <article class="k-card">
          <div class="k-card__header">
            <h2 class="k-card__title">Roller &amp; İzinler</h2>
            <button type="button" class="k-btn" :disabled="rolesLoading" @click="loadRoles">
              Yenile
            </button>
          </div>

          <AppAlert v-if="rolesError" kind="error" :message="rolesError" />
          <AppAlert v-if="matrixError" kind="error" :message="matrixError" />

          <p v-if="rolesLoading" class="k-text-sm k-muted">Yükleniyor…</p>

          <div v-else class="k-table-wrap">
            <table class="k-table k-permission-matrix">
              <thead>
                <tr>
                  <th>İzin</th>
                  <th v-for="role in roles" :key="role.id">
                    {{ role.name }}
                    <span v-if="role.is_system" class="k-badge k-badge--neutral">sistem</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="permission in permissionCatalog" :key="permission.code">
                  <td>
                    <span class="k-mono k-text-xs">{{ permission.code }}</span>
                    <p v-if="permission.description" class="k-text-xs k-muted">
                      {{ permission.description }}
                    </p>
                  </td>
                  <td v-for="role in roles" :key="`${role.id}:${permission.code}`">
                    <input
                      type="checkbox"
                      :checked="role.permissions.includes(permission.code)"
                      :disabled="matrixBusy !== null"
                      :aria-label="`${role.name} · ${permission.code}`"
                      @change="onMatrixToggle(role, permission.code, $event)"
                    />
                  </td>
                </tr>
                <tr v-if="permissionCatalog.length === 0">
                  <td :colspan="roles.length + 1" class="k-muted">İzin tanımı bulunamadı.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>

        <article class="k-card">
          <div class="k-card__header">
            <h2 class="k-card__title">Rol ekle</h2>
          </div>

          <AppAlert v-if="createRoleError" kind="error" :message="createRoleError" />
          <AppAlert v-if="createRoleNotice" kind="success" :message="createRoleNotice" />

          <form class="k-stack" @submit.prevent="createRole">
            <div class="k-form-grid">
              <AppField v-model="createRoleForm.name" label="Rol adı" autocomplete="off" required />
              <AppField
                v-model="createRoleForm.description"
                label="Açıklama"
                autocomplete="off"
              />
            </div>

            <div>
              <p class="k-label">İzinler</p>
              <div class="k-row k-wrap">
                <label
                  v-for="permission in permissionCatalog"
                  :key="permission.code"
                  class="k-checkbox"
                >
                  <input
                    type="checkbox"
                    :checked="createRoleForm.permissions.includes(permission.code)"
                    @change="onCreateRolePermissionChange(permission.code, $event)"
                  />
                  <span class="k-mono">{{ permission.code }}</span>
                </label>
                <span v-if="permissionCatalog.length === 0" class="k-text-xs k-muted">
                  İzin tanımı bulunamadı.
                </span>
              </div>
            </div>

            <div class="k-row">
              <div class="k-spacer" />
              <button type="submit" class="k-btn k-btn--primary" :disabled="createRoleBusy">
                {{ createRoleBusy ? 'Oluşturuluyor…' : 'Rol ekle' }}
              </button>
            </div>
          </form>
        </article>
      </template>

      <!-- 3. Cihazlar -->
      <article v-else-if="activeTab === 'devices'" class="k-card">
        <div class="k-card__header">
          <h2 class="k-card__title">Cihazlar</h2>
          <button type="button" class="k-btn" :disabled="devicesLoading" @click="loadDevices">
            Yenile
          </button>
        </div>

        <AppAlert v-if="devicesError" kind="error" :message="devicesError" />
        <AppAlert v-if="devicesNotice" kind="success" :message="devicesNotice" />

        <p v-if="devicesLoading" class="k-text-sm k-muted">Yükleniyor…</p>

        <div v-else class="k-table-wrap">
          <table class="k-table">
            <thead>
              <tr>
                <th>Ad</th>
                <th>Durum</th>
                <th>Kayıt</th>
                <th>İşlem</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="device in devices" :key="device.id">
                <td>{{ device.name }}</td>
                <td>
                  <span class="k-badge" :class="deviceBadge(device.status)">
                    {{ deviceStatusLabel(device.status) }}
                  </span>
                </td>
                <td class="k-mono k-text-xs">{{ formatDateTime(device.created_at) }}</td>
                <td>
                  <div class="k-row">
                    <button
                      v-if="device.status !== 'approved'"
                      type="button"
                      class="k-btn"
                      :disabled="devicesBusyId !== null"
                      @click="approveDevice(device)"
                    >
                      Onayla
                    </button>
                    <button
                      v-if="device.status !== 'revoked'"
                      type="button"
                      class="k-btn k-btn--danger"
                      :disabled="devicesBusyId !== null"
                      @click="askRevokeDevice(device)"
                    >
                      İptal et
                    </button>
                  </div>
                </td>
              </tr>
              <tr v-if="devices.length === 0">
                <td colspan="4" class="k-muted">Cihaz bulunamadı.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </article>

      <!-- 4. Hedef Servisler -->
      <template v-else-if="activeTab === 'services'">
        <article class="k-card">
          <div class="k-card__header">
            <h2 class="k-card__title">Hedef Servisler</h2>
            <button type="button" class="k-btn" :disabled="servicesLoading" @click="loadServices">
              Yenile
            </button>
          </div>

          <AppAlert v-if="servicesError" kind="error" :message="servicesError" />

          <p v-if="servicesLoading" class="k-text-sm k-muted">Yükleniyor…</p>

          <div v-else class="k-table-wrap">
            <table class="k-table">
              <thead>
                <tr>
                  <th>Ad</th>
                  <th>Protokol</th>
                  <th>Hedef</th>
                  <th>Gerekli izin</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="service in adminServices" :key="service.id">
                  <td>{{ service.name }}</td>
                  <td>
                    <span class="k-badge k-badge--info">{{ protocolLabel(service.protocol) }}</span>
                  </td>
                  <td class="k-mono k-text-xs">{{ service.host }}:{{ service.port }}</td>
                  <td class="k-mono k-text-xs">{{ service.required_permission }}</td>
                </tr>
                <tr v-if="adminServices.length === 0">
                  <td colspan="4" class="k-muted">Servis bulunamadı.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>

        <article class="k-card">
          <div class="k-card__header">
            <h2 class="k-card__title">Servis ekle</h2>
          </div>

          <AppAlert v-if="createServiceError" kind="error" :message="createServiceError" />
          <AppAlert v-if="createServiceNotice" kind="success" :message="createServiceNotice" />

          <form class="k-stack" @submit.prevent="createService">
            <div class="k-form-grid">
              <AppField v-model="createServiceForm.name" label="Ad" autocomplete="off" required />
              <div class="k-field">
                <label class="k-label" for="service-protocol">Protokol</label>
                <select id="service-protocol" v-model="createServiceForm.protocol" class="k-select">
                  <option v-for="protocol in PROTOCOLS" :key="protocol" :value="protocol">
                    {{ protocolLabel(protocol) }}
                  </option>
                </select>
              </div>
              <AppField v-model="createServiceForm.host" label="Host" autocomplete="off" required />
              <AppField
                v-model="createServiceForm.port"
                label="Port"
                inputmode="numeric"
                :maxlength="5"
                hint="1-65535"
                required
              />
              <div class="k-field">
                <label class="k-label" for="service-permission">Gerekli izin</label>
                <select
                  id="service-permission"
                  v-model="createServiceForm.requiredPermission"
                  class="k-select"
                  required
                >
                  <option value="" disabled>Seçin</option>
                  <option
                    v-for="permission in permissionCatalog"
                    :key="permission.code"
                    :value="permission.code"
                  >
                    {{ permission.code }}
                  </option>
                </select>
              </div>
            </div>

            <div class="k-row">
              <div class="k-spacer" />
              <button type="submit" class="k-btn k-btn--primary" :disabled="createServiceBusy">
                {{ createServiceBusy ? 'Oluşturuluyor…' : 'Servis ekle' }}
              </button>
            </div>
          </form>
        </article>
      </template>

      <!-- 5. Audit Log -->
      <article v-else class="k-card">
        <div class="k-card__header">
          <h2 class="k-card__title">Audit Log</h2>
          <button type="button" class="k-btn" :disabled="auditLoading" @click="loadAudit">
            Yenile
          </button>
        </div>

        <AppAlert v-if="auditError" kind="error" :message="auditError" />

        <p v-if="auditLoading" class="k-text-sm k-muted">Yükleniyor…</p>

        <div v-else class="k-table-wrap">
          <table class="k-table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Eylem</th>
                <th>Hedef</th>
                <th>Sonuç</th>
                <th>Aktör</th>
                <th>Detay</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in auditLogs" :key="entry.id">
                <td class="k-mono k-text-xs">{{ formatDateTime(entry.created_at) }}</td>
                <td class="k-mono k-text-xs">{{ entry.action }}</td>
                <td class="k-text-xs">
                  {{ entry.target_kind }}
                  <span class="k-mono k-muted">{{ entry.target_id }}</span>
                </td>
                <td>
                  <span class="k-badge" :class="outcomeBadge(entry.outcome)">
                    {{ entry.outcome }}
                  </span>
                </td>
                <td class="k-mono k-text-xs">{{ entry.actor_user_id ?? '—' }}</td>
                <td>
                  <details v-if="entry.detail" class="k-detail">
                    <summary class="k-text-xs">JSON</summary>
                    <code class="k-code-block">{{ compactDetail(entry.detail) }}</code>
                  </details>
                  <span v-else class="k-text-xs k-muted">—</span>
                </td>
              </tr>
              <tr v-if="auditLogs.length === 0">
                <td colspan="6" class="k-muted">Kayıt bulunamadı.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </article>
    </template>

    <div v-if="revokeTarget" class="k-modal" role="dialog" aria-modal="true">
      <div class="k-modal__backdrop" @click="cancelRevokeDevice" />
      <div class="k-modal__panel">
        <h2 class="k-modal__title">Cihazı iptal et</h2>
        <p class="k-text-sm k-muted">
          <strong>{{ revokeTarget.name }}</strong> cihazının erişimi kalıcı olarak kaldırılacak ve
          açık VPN tünelleri anında kapatılacak. Bu işlem geri alınamaz.
        </p>
        <div class="k-modal__actions">
          <button
            type="button"
            class="k-btn k-btn--ghost"
            :disabled="devicesBusyId !== null"
            @click="cancelRevokeDevice"
          >
            Vazgeç
          </button>
          <button
            type="button"
            class="k-btn k-btn--danger"
            :disabled="devicesBusyId !== null"
            @click="confirmRevokeDevice"
          >
            {{ devicesBusyId !== null ? 'İptal ediliyor…' : 'İptal et' }}
          </button>
        </div>
      </div>
    </div>
  </section>
</template>
