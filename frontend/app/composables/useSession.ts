import type { MeResponse, TrustLevel } from '~/types/api'

const TOKEN_COOKIE = 'cryptic_session'

export interface SessionUser {
  id: string
  email: string
  displayName: string
  organizationId: string
  isOrgAdmin: boolean
}

export interface SetSessionInput {
  token: string
  /** Server-computed trust level. Never derived on the client. */
  trustLevel: TrustLevel
  expiresAt?: string
}

export function useSession() {
  const token = useState<string | null>('cryptic:token', () => null)
  const user = useState<SessionUser | null>('cryptic:user', () => null)
  const trustLevel = useState<TrustLevel | null>('cryptic:trustLevel', () => null)
  const permissions = useState<string[]>('cryptic:permissions', () => [])
  const mfaEnrolled = useState<boolean>('cryptic:mfaEnrolled', () => false)
  const expiresAt = useState<string | null>('cryptic:expiresAt', () => null)

  const cookie = useCookie<string | null>(TOKEN_COOKIE, {
    sameSite: 'lax',
    secure: !import.meta.dev,
    path: '/',
    maxAge: 60 * 60 * 12,
  })

  // Hydrate token state from the cookie so SSR and client agree.
  if (token.value === null && cookie.value) {
    token.value = cookie.value
  }

  const isAuthenticated = computed(() => Boolean(token.value))

  function hasPermission(code: string): boolean {
    return permissions.value.includes(code)
  }

  function hasAnyPermission(codes: string[]): boolean {
    return codes.some((code) => permissions.value.includes(code))
  }

  function setSession(input: SetSessionInput): void {
    token.value = input.token
    cookie.value = input.token
    trustLevel.value = input.trustLevel
    expiresAt.value = input.expiresAt ?? null
  }

  /** Applies the authoritative `/auth/me` payload. */
  function setMe(me: MeResponse): void {
    user.value = {
      id: me.user.id,
      email: me.user.email,
      displayName: me.user.display_name,
      organizationId: me.user.organization_id,
      isOrgAdmin: me.user.is_org_admin,
    }
    trustLevel.value = me.trust_level
    permissions.value = me.permissions
    mfaEnrolled.value = me.mfa_enrolled
  }

  function clearSession(): void {
    token.value = null
    cookie.value = null
    user.value = null
    trustLevel.value = null
    permissions.value = []
    mfaEnrolled.value = false
    expiresAt.value = null
  }

  return {
    token,
    user,
    trustLevel,
    permissions,
    mfaEnrolled,
    expiresAt,
    isAuthenticated,
    hasPermission,
    hasAnyPermission,
    setSession,
    setMe,
    clearSession,
  }
}
