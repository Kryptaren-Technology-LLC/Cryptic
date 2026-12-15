/**
 * Types mirroring docs/API-CONTRACT.md (v1).
 *
 * Wire shapes are snake_case exactly as the contract specifies. Trust levels are
 * always computed server-side; the client never sends a trust/colour flag.
 */

export type TrustLevel = 'green' | 'yellow' | 'red'
export type ServiceProtocol = 'tcp' | 'udp' | 'http' | 'https'
export type DeviceStatus = 'pending' | 'approved' | 'revoked'
export type AuditOutcome = 'success' | 'failure' | 'denied'
export type RevokeScope = 'device' | 'grant' | 'user' | 'session'

export interface ApiErrorBody {
  error: {
    code: string
    message: string
    details?: Record<string, unknown>
  }
}

export interface ApiError {
  code: string
  message: string
  status: number
  details?: Record<string, unknown>
}

// --- Setup -------------------------------------------------------------------
export interface SetupStatusResponse {
  completed: boolean
}

export interface SetupCompleteRequest {
  org_name: string
  org_slug: string
  admin_email: string
  admin_password: string
  admin_display_name: string
}

export interface SetupCompleteResponse {
  organization_id: string
  user_id: string
}

// --- Auth --------------------------------------------------------------------
export interface LoginRequest {
  org_slug: string
  email: string
  password: string
}

export interface LoginResponse {
  mfa_required: boolean
  challenge_id?: string
  session_token?: string
  expires_at?: string
  trust_level?: TrustLevel
}

export interface TotpVerifyRequest {
  challenge_id: string
  code: string
}

export interface SessionResponse {
  session_token: string
  expires_at: string
  trust_level: TrustLevel
}

export interface MeUser {
  id: string
  email: string
  display_name: string
  organization_id: string
  is_org_admin: boolean
}

export interface MeResponse {
  user: MeUser
  trust_level: TrustLevel
  permissions: string[]
  mfa_enrolled: boolean
}

export interface TotpEnrollBeginResponse {
  secret_base32: string
  otpauth_uri: string
}

// --- Devices -----------------------------------------------------------------
export interface Device {
  id: string
  name: string
  status: DeviceStatus
  created_at: string
  approved_at?: string | null
  revoked_at?: string | null
}

export interface DeviceListResponse {
  devices: Device[]
}

// --- Services ----------------------------------------------------------------
export interface ServiceTarget {
  id: string
  name: string
  protocol: ServiceProtocol
  host: string
  port: number
  allowed: boolean
}

export interface ServiceListResponse {
  services: ServiceTarget[]
}

export interface ConnectionGrant {
  id: string
  service_id: string
  service_name: string
  protocol: ServiceProtocol
  host: string
  port: number
  expires_at: string
  gateway_x25519_public_key: string
}

export interface ConnectResponse {
  grant: ConnectionGrant
}

// --- Admin: users ------------------------------------------------------------
export interface AdminUser {
  id: string
  email: string
  display_name: string
  status: string
  is_org_admin: boolean
  trust_level: TrustLevel
  roles: string[]
}

export interface AdminUserListResponse {
  users: AdminUser[]
}

export interface CreateUserRequest {
  email: string
  display_name: string
  password: string
  role_ids: string[]
}

export interface CreatedResponse {
  id: string
}

// --- Admin: roles & permissions ---------------------------------------------
export interface AdminRole {
  id: string
  name: string
  description?: string | null
  is_system: boolean
  permissions: string[]
}

export interface AdminRoleListResponse {
  roles: AdminRole[]
}

export interface CreateRoleRequest {
  name: string
  description: string
  permissions: string[]
}

export interface PermissionInfo {
  code: string
  description?: string | null
}

export interface PermissionListResponse {
  permissions: PermissionInfo[]
}

// --- Admin: services ---------------------------------------------------------
export interface AdminService {
  id: string
  name: string
  protocol: ServiceProtocol
  host: string
  port: number
  required_permission: string
}

export interface AdminServiceListResponse {
  services: AdminService[]
}

export interface CreateServiceRequest {
  name: string
  protocol: ServiceProtocol
  host: string
  port: number
  required_permission: string
}

// --- Admin: audit ------------------------------------------------------------
export interface AuditLogEntry {
  id: string
  action: string
  target_kind: string
  target_id: string
  outcome: AuditOutcome
  detail?: string | null
  created_at: string
  actor_user_id?: string | null
}

export interface AuditLogListResponse {
  logs: AuditLogEntry[]
}

// --- Live revocation ---------------------------------------------------------
export interface RevokeEvent {
  type: 'revoke'
  scope: RevokeScope
  id: string
  reason?: string
  at: string
}
