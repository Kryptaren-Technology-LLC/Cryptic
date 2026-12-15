<script setup lang="ts">
import type { SidebarGroup, SidebarItem } from '@kryptaren/ui-kit/vue'

const route = useRoute()
const { user, trustLevel, permissions, clearSession } = useSession()
const { mode, toggle } = useCrypticTheme()

const navGroups = computed<SidebarGroup[]>(() => {
  const items: SidebarItem[] = [
    { id: 'dashboard', label: 'Dashboard', href: '/dashboard', icon: 'overview' },
    { id: 'profile', label: 'Profil', href: '/profile', icon: 'settings' },
  ]

  if (permissions.value.includes('org.admin')) {
    items.push({ id: 'admin', label: 'Yönetim', href: '/admin', icon: 'access' })
  }

  return [{ id: 'main', title: 'Cryptic', items }]
})

async function handleLogout() {
  clearSession()
  await navigateTo('/login')
}
</script>

<template>
  <KryptarenAppShell :theme="mode" :accent="CRYPTIC_ACCENT">
    <template #navigation>
      <KryptarenSidebar
        variant="headings"
        brand="Cryptic"
        :active-path="route.path"
        :groups="navGroups"
        :searchable="false"
        @navigate="(link: { href: string }) => navigateTo(link.href)"
      >
        <template #account>
          <div class="cryptic-shell__account">
            <CrypticLogo kind="symbol" />
            <p class="cryptic-shell__account-name">{{ user?.displayName ?? 'Oturum yok' }}</p>
            <p class="cryptic-shell__account-detail">{{ user?.email ?? '—' }}</p>
            <KryptarenButton variant="ghost" size="sm" @click="handleLogout">Çıkış</KryptarenButton>
          </div>
        </template>
      </KryptarenSidebar>
    </template>

    <template #header>
      <div class="cryptic-shell__header">
        <TrustShield v-if="trustLevel" :level="trustLevel" :show-detail="false" />
        <div class="cryptic-shell__header-spacer" />
        <KryptarenButton
          variant="ghost"
          size="sm"
          :aria-label="mode === 'dark' ? 'Açık temaya geç' : 'Koyu temaya geç'"
          @click="toggle"
        >
          {{ mode === 'dark' ? 'Açık tema' : 'Koyu tema' }}
        </KryptarenButton>
      </div>
    </template>

    <slot />
  </KryptarenAppShell>
</template>
