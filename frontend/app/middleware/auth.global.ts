const PROTECTED_PREFIXES = ['/dashboard', '/admin', '/profile']
const GUEST_ONLY = ['/login', '/setup']

export default defineNuxtRouteMiddleware((to) => {
  const { isAuthenticated } = useSession()

  const isProtected = PROTECTED_PREFIXES.some(
    (prefix) => to.path === prefix || to.path.startsWith(`${prefix}/`),
  )
  const isGuestOnly = GUEST_ONLY.includes(to.path)

  if (isProtected && !isAuthenticated.value) {
    return navigateTo({
      path: '/login',
      query: to.fullPath !== '/' ? { redirect: to.fullPath } : undefined,
    })
  }

  if (isGuestOnly && isAuthenticated.value) {
    return navigateTo('/dashboard')
  }
})
