# Cryptic Internal Contract (Rust crate boundaries)

Binding for `core-auth`, `api-server`, `vpn-gateway`, `cryptic-cli` and `backend/tests`.
Companion to [API-CONTRACT.md](./API-CONTRACT.md) (wire format). This file fixes the
**Rust API surface** so crates can be built in parallel without drift.

Dependency direction (never invert):

```
core-auth  <-  vpn-gateway  <-  api-server
core-auth  <-  cryptic-cli
```

`core-auth` must not depend on `api-server` or `vpn-gateway`.

---

## 1. `core-auth` modules

```rust
pub mod crypto;   // password, totp, token, sealing
pub mod error;    // AuthError, Result
pub mod model;    // domain structs/enums
pub mod rbac;     // permission constants + checks
pub mod revoke;   // RevocationBus (auth-state change fan-out)
pub mod service;  // AuthService, AuthConfig, request/response DTOs
pub mod store;    // Store trait, InMemoryStore, PgStore
pub mod trust;    // TrustLevel + policy engine
```

### 1.1 `error`

```rust
pub type Result<T> = std::result::Result<T, AuthError>;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid credentials")] InvalidCredentials,
    #[error("mfa required")] MfaRequired { challenge_id: String },
    #[error("mfa invalid")] MfaInvalid,
    #[error("mfa replay")] MfaReplay,
    #[error("unauthorized")] Unauthorized,
    #[error("forbidden")] Forbidden,
    #[error("not found")] NotFound,
    #[error("conflict: {0}")] Conflict(String),
    #[error("setup already completed")] SetupCompleted,
    #[error("validation: {0}")] Validation(String),
    #[error("device pending")] DevicePending,
    #[error("device revoked")] DeviceRevoked,
    #[error("grant expired")] GrantExpired,
    #[error("trust denied")] TrustDenied,
    #[error("internal error")] Internal(String),
}

impl AuthError {
    /// Stable wire code from API-CONTRACT.md §2.
    pub fn code(&self) -> &'static str;
    /// HTTP status for this error.
    pub fn status(&self) -> u16;
}
```

`Internal` must never carry secrets; `Display` for `Internal` is the literal
`"internal error"` (details go to `tracing` only).

### 1.2 `model`

```rust
pub enum UserStatus { Active, Suspended }
pub enum DeviceStatus { Pending, Approved, Revoked }
pub enum Protocol { Tcp, Udp, Http, Https }
pub enum VpnSessionStatus { Active, Revoked, Expired }
pub enum AuditOutcome { Success, Denied, Error }

pub struct Organization { pub id: Uuid, pub name: String, pub slug: String, pub created_at: DateTime<Utc> }
pub struct User {
    pub id: Uuid, pub organization_id: Uuid, pub email: String, pub display_name: String,
    pub password_hash: String, pub status: UserStatus, pub is_org_admin: bool,
    pub failed_login_attempts: u32, pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>, pub updated_at: DateTime<Utc>,
}
pub struct TotpCredential {
    pub user_id: Uuid, pub secret_ciphertext: Vec<u8>, pub secret_nonce: Vec<u8>,
    pub confirmed_at: Option<DateTime<Utc>>, pub last_used_step: Option<i64>,
}
pub struct Session {
    pub id: Uuid, pub organization_id: Uuid, pub user_id: Uuid,
    pub token_hash: Vec<u8>, pub trust_level: TrustLevel,
    pub created_at: DateTime<Utc>, pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}
pub struct MfaChallenge {
    pub id: String, pub organization_id: Uuid, pub user_id: Uuid,
    pub created_at: DateTime<Utc>, pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}
pub struct Role { pub id: Uuid, pub organization_id: Uuid, pub name: String,
    pub description: String, pub is_system: bool, pub permissions: Vec<String> }
pub struct Permission { pub code: String, pub description: String }
pub struct RoleGrant { pub id: Uuid, pub organization_id: Uuid, pub user_id: Uuid,
    pub role_id: Uuid, pub granted_by: Option<Uuid>, pub granted_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>> }
pub struct Device { pub id: Uuid, pub organization_id: Uuid, pub user_id: Uuid,
    pub name: String, pub ed25519_public_key: Vec<u8>, pub x25519_public_key: Vec<u8>,
    pub status: DeviceStatus, pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>, pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc> }
pub struct ServiceTarget { pub id: Uuid, pub organization_id: Uuid, pub name: String,
    pub protocol: Protocol, pub host: String, pub port: u16,
    pub required_permission: String, pub enabled: bool, pub created_at: DateTime<Utc> }
pub struct VpnSession { pub id: Uuid, pub organization_id: Uuid, pub user_id: Uuid,
    pub device_id: Uuid, pub service_target_id: Uuid, pub grant_token_hash: Vec<u8>,
    pub status: VpnSessionStatus, pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>, pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String> }
pub struct AuditEntry { pub id: i64, pub organization_id: Option<Uuid>,
    pub actor_user_id: Option<Uuid>, pub action: String, pub target_kind: Option<String>,
    pub target_id: Option<String>, pub outcome: AuditOutcome,
    pub detail: serde_json::Value, pub created_at: DateTime<Utc> }
```

All enums derive `Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize` and expose
`as_str()` / `from_str` matching the SQL `CHECK` values (`"active"`, `"pending"`, `"tcp"`, …).
All structs derive `Debug, Clone, Serialize, Deserialize`.

### 1.3 `trust`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustLevel { Green, Yellow, Red }

impl TrustLevel {
    pub fn as_str(&self) -> &'static str;          // "green" | "yellow" | "red"
    pub fn allows_privileged(&self) -> bool;       // Green only
    pub fn allows_vpn(&self) -> bool;              // Green only
}

pub struct TrustInputs {
    pub mfa_enrolled: bool,
    pub device_approved: bool,
    pub device_revoked: bool,
    pub user_suspended: bool,
    pub session_revoked: bool,
    pub session_expired: bool,
}

/// Pure, total function. No I/O. Fail-closed.
pub fn evaluate(inputs: &TrustInputs) -> TrustLevel;
```

Policy (exact):
- `session_revoked || session_expired || user_suspended || device_revoked` -> `Red`
- `!mfa_enrolled || !device_approved` -> `Yellow`
- otherwise -> `Green`

### 1.4 `rbac`

```rust
pub const USERS_READ: &str = "users.read";
pub const USERS_WRITE: &str = "users.write";
pub const ROLES_READ: &str = "roles.read";
pub const ROLES_WRITE: &str = "roles.write";
pub const DEVICES_READ: &str = "devices.read";
pub const DEVICES_APPROVE: &str = "devices.approve";
pub const DEVICES_REVOKE: &str = "devices.revoke";
pub const SERVICES_READ: &str = "services.read";
pub const SERVICES_WRITE: &str = "services.write";
pub const SERVICES_CONNECT: &str = "services.connect";
pub const AUDIT_READ: &str = "audit.read";
pub const ORG_ADMIN: &str = "org.admin";

/// `is_org_admin` implies every permission.
pub fn has_permission(granted: &[String], is_org_admin: bool, required: &str) -> bool;
```

### 1.5 `revoke`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevokeScope { Device, Grant, User, Session }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationEvent {
    pub scope: RevokeScope,
    pub id: Uuid,
    pub reason: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct RevocationBus { /* tokio::sync::broadcast::Sender<RevocationEvent> */ }

impl RevocationBus {
    pub fn new() -> Self;
    pub fn publish(&self, event: RevocationEvent);
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<RevocationEvent>;
}
```

`publish` must never panic when there are no subscribers.

### 1.6 `crypto`

```rust
pub fn hash_password(password: &str) -> Result<String>;              // Argon2id
pub fn verify_password(hash: &str, password: &str) -> Result<bool>;

pub fn generate_session_token() -> String;                            // 32 bytes, base64url no pad
pub fn hash_token(token: &str) -> Vec<u8>;                            // SHA-256

pub fn generate_totp_secret() -> Vec<u8>;                             // 20 bytes
pub fn totp_code(secret: &[u8], unix_time: u64) -> String;            // SHA-256, 6 digits, 30s
pub fn totp_step(unix_time: u64) -> i64;                              // unix_time / 30
/// Returns the matched step within ±1 of `now_step`, or None.
pub fn verify_totp(secret: &[u8], code: &str, unix_time: u64) -> Option<i64>;
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String;

pub fn seal_secret(master_key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>; // (ct, nonce)
pub fn open_secret(master_key: &[u8; 32], ciphertext: &[u8], nonce: &[u8]) -> Result<Vec<u8>>;

pub fn random_id() -> Uuid;
```

TOTP: RFC 6238, HMAC-SHA-256, 6 digits, 30-second step, ±1 step skew.
Sealing: ChaCha20-Poly1305 with a fresh 12-byte nonce per call.

### 1.7 `store`

```rust
#[async_trait::async_trait]
pub trait Store: Send + Sync {
    async fn setup_completed(&self) -> Result<bool>;
    /// Single-winner. Returns Err(SetupCompleted) if already done.
    async fn complete_setup(&self, org: &Organization, admin: &User,
                            role: &Role, grants: &[RoleGrant]) -> Result<()>;

    async fn find_org_by_slug(&self, slug: &str) -> Result<Option<Organization>>;
    async fn find_org(&self, id: Uuid) -> Result<Option<Organization>>;

    async fn find_user_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<User>>;
    async fn find_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<User>>;
    async fn list_users(&self, org_id: Uuid) -> Result<Vec<User>>;
    async fn insert_user(&self, user: &User) -> Result<()>;
    async fn update_user(&self, user: &User) -> Result<()>;

    async fn get_totp(&self, user_id: Uuid) -> Result<Option<TotpCredential>>;
    async fn upsert_totp(&self, cred: &TotpCredential) -> Result<()>;
    /// Atomic compare-and-set on `last_used_step`. false => replay.
    async fn consume_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool>;

    async fn create_session(&self, session: &Session) -> Result<()>;
    async fn find_session_by_hash(&self, token_hash: &[u8]) -> Result<Option<Session>>;
    async fn revoke_session(&self, org_id: Uuid, session_id: Uuid) -> Result<bool>;
    async fn revoke_sessions_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Uuid>>;

    async fn create_challenge(&self, challenge: &MfaChallenge) -> Result<()>;
    async fn take_challenge(&self, id: &str) -> Result<Option<MfaChallenge>>;
    async fn consume_challenge(&self, id: &str) -> Result<bool>;

    async fn list_permissions(&self) -> Result<Vec<Permission>>;
    async fn list_roles(&self, org_id: Uuid) -> Result<Vec<Role>>;
    async fn find_role(&self, org_id: Uuid, role_id: Uuid) -> Result<Option<Role>>;
    async fn insert_role(&self, role: &Role) -> Result<()>;
    async fn set_role_permissions(&self, org_id: Uuid, role_id: Uuid, perms: &[String]) -> Result<()>;
    async fn permissions_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>>;

    async fn insert_grant(&self, grant: &RoleGrant) -> Result<()>;
    async fn list_grants(&self, org_id: Uuid, user_id: Option<Uuid>) -> Result<Vec<RoleGrant>>;
    async fn revoke_grant(&self, org_id: Uuid, grant_id: Uuid) -> Result<Option<RoleGrant>>;

    async fn insert_device(&self, device: &Device) -> Result<()>;
    async fn find_device(&self, org_id: Uuid, device_id: Uuid) -> Result<Option<Device>>;
    async fn list_devices(&self, org_id: Uuid, user_id: Option<Uuid>) -> Result<Vec<Device>>;
    async fn update_device(&self, device: &Device) -> Result<()>;

    async fn insert_service(&self, service: &ServiceTarget) -> Result<()>;
    async fn find_service(&self, org_id: Uuid, service_id: Uuid) -> Result<Option<ServiceTarget>>;
    async fn list_services(&self, org_id: Uuid) -> Result<Vec<ServiceTarget>>;

    async fn insert_vpn_session(&self, session: &VpnSession) -> Result<()>;
    async fn find_vpn_session_by_grant_hash(&self, hash: &[u8]) -> Result<Option<VpnSession>>;
    async fn revoke_vpn_session(&self, org_id: Uuid, id: Uuid, reason: &str) -> Result<bool>;
    async fn revoke_vpn_sessions_for_device(&self, org_id: Uuid, device_id: Uuid, reason: &str) -> Result<Vec<Uuid>>;
    async fn revoke_vpn_sessions_for_user(&self, org_id: Uuid, user_id: Uuid, reason: &str) -> Result<Vec<Uuid>>;

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()>;
    async fn list_audit(&self, org_id: Uuid, limit: i64) -> Result<Vec<AuditEntry>>;
}
```

Two implementations:
- `InMemoryStore` — `new()`, `Clone`, `Arc<Mutex<..>>` inside. Used by tests and by
  `api-server` when `DATABASE_URL` is unset.
- `PgStore` — `PgStore::connect(url: &str) -> Result<PgStore>`, `PgStore::migrate(&self) -> Result<()>`
  (runs `sqlx::migrate!("../../migrations")`). Behind feature `postgres` (default on).

`complete_setup` single-winner rule: `INSERT INTO setup_state (id, completed_at, organization_id)
VALUES (TRUE, now(), $1)` — a second insert violates the primary key and must map to
`AuthError::SetupCompleted`. In `InMemoryStore` use an atomic flag.

### 1.8 `service`

```rust
pub struct AuthConfig {
    pub master_key: [u8; 32],
    pub session_ttl: Duration,     // 8h
    pub challenge_ttl: Duration,   // 5m
    pub grant_ttl: Duration,       // 60s
    pub max_failed_logins: u32,    // 5
    pub lockout: Duration,         // 15m
    pub totp_issuer: String,       // "Cryptic"
}
impl Default for AuthConfig;       // deterministic dev defaults

pub struct AuthService { /* store: Arc<dyn Store>, bus: RevocationBus, config: AuthConfig */ }

impl AuthService {
    pub fn new(store: Arc<dyn Store>, bus: RevocationBus, config: AuthConfig) -> Self;
    pub fn bus(&self) -> &RevocationBus;
    pub fn store(&self) -> &Arc<dyn Store>;

    pub async fn setup_status(&self) -> Result<bool>;
    pub async fn complete_setup(&self, req: SetupRequest) -> Result<SetupResult>;

    pub async fn login(&self, req: LoginRequest) -> Result<LoginOutcome>;
    pub async fn verify_totp(&self, req: TotpVerifyRequest) -> Result<SessionIssued>;
    pub async fn enroll_totp_begin(&self, session: &Session) -> Result<TotpEnrollment>;
    pub async fn enroll_totp_confirm(&self, session: &Session, code: &str) -> Result<()>;
    pub async fn logout(&self, session: &Session) -> Result<()>;

    /// Resolves a raw bearer token to a live session. Err(Unauthorized) otherwise.
    pub async fn authenticate(&self, token: &str) -> Result<Session>;
    pub async fn me(&self, session: &Session) -> Result<MeView>;
    pub async fn trust_level(&self, session: &Session) -> Result<TrustLevel>;

    pub async fn enroll_device(&self, session: &Session, req: DeviceEnrollRequest) -> Result<Device>;
    pub async fn list_devices(&self, session: &Session) -> Result<Vec<Device>>;
    pub async fn approve_device(&self, session: &Session, device_id: Uuid) -> Result<()>;
    pub async fn revoke_device(&self, session: &Session, device_id: Uuid) -> Result<()>;

    pub async fn list_services(&self, session: &Session) -> Result<Vec<ServiceView>>;
    pub async fn create_service(&self, session: &Session, req: CreateServiceRequest) -> Result<Uuid>;
    pub async fn connect(&self, session: &Session, service_id: Uuid, device_id: Uuid) -> Result<GrantView>;

    pub async fn list_users(&self, session: &Session) -> Result<Vec<UserView>>;
    pub async fn create_user(&self, session: &Session, req: CreateUserRequest) -> Result<Uuid>;
    pub async fn set_user_status(&self, session: &Session, user_id: Uuid, status: UserStatus) -> Result<()>;

    pub async fn list_roles(&self, session: &Session) -> Result<Vec<Role>>;
    pub async fn create_role(&self, session: &Session, req: CreateRoleRequest) -> Result<Uuid>;
    pub async fn set_role_permissions(&self, session: &Session, role_id: Uuid, perms: &[String]) -> Result<()>;
    pub async fn list_permissions(&self, session: &Session) -> Result<Vec<Permission>>;
    pub async fn grant_role(&self, session: &Session, user_id: Uuid, role_id: Uuid) -> Result<Uuid>;
    pub async fn revoke_grant(&self, session: &Session, grant_id: Uuid) -> Result<()>;

    pub async fn list_audit(&self, session: &Session, limit: i64) -> Result<Vec<AuditEntry>>;
}
```

DTOs (all `Serialize`/`Deserialize`, camelCase on the wire is NOT used — the wire uses
snake_case exactly as in API-CONTRACT.md):

```rust
pub struct SetupRequest { pub org_name: String, pub org_slug: String, pub admin_email: String,
    pub admin_password: String, pub admin_display_name: String }
pub struct SetupResult { pub organization_id: Uuid, pub user_id: Uuid }

pub struct LoginRequest { pub org_slug: String, pub email: String, pub password: String }
pub enum LoginOutcome {
    MfaRequired { challenge_id: String },
    Session(SessionIssued),
}
pub struct SessionIssued { pub session_token: String, pub expires_at: DateTime<Utc>,
    pub trust_level: TrustLevel }
pub struct TotpVerifyRequest { pub challenge_id: String, pub code: String }
pub struct TotpEnrollment { pub secret_base32: String, pub otpauth_uri: String }

pub struct MeView { pub user: UserView, pub trust_level: TrustLevel,
    pub permissions: Vec<String>, pub mfa_enrolled: bool }
pub struct UserView { pub id: Uuid, pub email: String, pub display_name: String,
    pub organization_id: Uuid, pub is_org_admin: bool, pub status: UserStatus,
    pub trust_level: TrustLevel, pub roles: Vec<String> }

pub struct DeviceEnrollRequest { pub name: String, pub ed25519_public_key: String,
    pub x25519_public_key: String }   // base64, 32 bytes each
pub struct ServiceView { pub id: Uuid, pub name: String, pub protocol: Protocol,
    pub host: String, pub port: u16, pub allowed: bool }
pub struct CreateServiceRequest { pub name: String, pub protocol: Protocol,
    pub host: String, pub port: u16, pub required_permission: String }
pub struct GrantView { pub id: Uuid, pub service_id: Uuid, pub service_name: String,
    pub protocol: Protocol, pub host: String, pub port: u16,
    pub expires_at: DateTime<Utc>, pub gateway_x25519_public_key: String }
pub struct CreateUserRequest { pub email: String, pub display_name: String,
    pub password: String, pub role_ids: Vec<Uuid> }
pub struct CreateRoleRequest { pub name: String, pub description: String,
    pub permissions: Vec<String> }
```

Behavioural rules (all enforced in `AuthService`, not in handlers):
- Every admin method checks `rbac::has_permission` first and returns `Forbidden`.
- Every lookup is scoped by `session.organization_id`; cross-tenant -> `NotFound`.
- `connect` order: permission `services.connect` -> trust `Green` (`TrustDenied`) ->
  device `Approved` (`DevicePending` / `DeviceRevoked`) -> service enabled -> issue grant.
- `revoke_device` publishes `RevocationEvent { scope: Device, .. }` and revokes the
  device's live VPN sessions.
- `revoke_grant` publishes `RevocationEvent { scope: User, .. }` for the affected user.
- `set_user_status(Suspended)` publishes `RevocationEvent { scope: User, .. }` and
  revokes that user's sessions.
- Audit entries record `action`, `target_kind`, `target_id`, `outcome` and a `detail`
  object that must never contain passwords, TOTP secrets, private keys or raw tokens.

---

## 2. `vpn-gateway`

```rust
pub mod grant;   // GrantValidator
pub mod tunnel;  // TunnelManager, TunnelHandle
pub mod wire;    // frame format + ChaCha20-Poly1305 sealing
```

```rust
pub struct GrantValidator { /* Arc<dyn core_auth::store::Store> */ }
impl GrantValidator {
    pub fn new(store: Arc<dyn Store>) -> Self;
    /// Validates a raw grant token: exists, active, unexpired, device approved,
    /// service enabled, user holds `required_permission`.
    pub async fn validate(&self, grant_token: &str) -> Result<ValidatedGrant, GrantError>;
}

pub struct ValidatedGrant { pub vpn_session_id: Uuid, pub organization_id: Uuid,
    pub user_id: Uuid, pub device_id: Uuid, pub service_id: Uuid,
    pub service_name: String, pub protocol: Protocol, pub host: String, pub port: u16,
    pub expires_at: DateTime<Utc> }

pub enum GrantError { NotFound, Expired, Revoked, DeviceNotApproved, ServiceDisabled,
    PermissionDenied, Internal(String) }

pub struct TunnelManager { /* bus: RevocationBus, tunnels: Arc<Mutex<HashMap<Uuid, Tunnel>>> */ }
impl TunnelManager {
    pub fn new(bus: RevocationBus) -> Self;
    pub async fn open(&self, grant: ValidatedGrant) -> Result<TunnelHandle, TunnelError>;
    pub async fn active(&self) -> Vec<TunnelInfo>;
    pub async fn is_open(&self, tunnel_id: Uuid) -> bool;
    /// Background task: closes tunnels on matching RevocationEvent.
    pub fn spawn_revocation_watcher(self: Arc<Self>) -> tokio::task::JoinHandle<()>;
}

pub struct TunnelHandle { pub id: Uuid, /* closed: Arc<Notify> */ }
impl TunnelHandle {
    pub fn id(&self) -> Uuid;
    /// Resolves as soon as the tunnel is closed (revocation or expiry).
    pub async fn closed(&self);
    pub fn is_closed(&self) -> bool;
}
```

Revocation matching: `Device` -> close tunnels with that `device_id`; `User` -> close
tunnels with that `user_id`; `Grant` -> close tunnels with that `vpn_session_id`;
`Session` -> close tunnels whose `user_id` matches the session's user (best effort).

`wire`: frame = `[u32 len][12-byte nonce][ciphertext]`, ChaCha20-Poly1305, per-direction
key derived with SHA-256 from the X25519 shared secret + a direction label.

---

## 3. `api-server`

```rust
pub struct AppState { pub auth: Arc<AuthService>, pub bus: RevocationBus,
    pub gateway_public_key: String, pub version: String }
pub fn build_router(state: AppState) -> axum::Router;
```

- `main.rs` binary `cryptic-api`: reads `DATABASE_URL`, `CRYPTIC_MASTER_KEY` (64 hex chars),
  `BIND_ADDR` (default `127.0.0.1:8080`). If `DATABASE_URL` is unset it falls back to
  `InMemoryStore` and logs a loud warning.
- Bearer extraction via an axum extractor that calls `AuthService::authenticate`.
- `AuthError` -> `(status, Json(ErrorEnvelope))` via `IntoResponse`.
- `GET /api/v1/events/revocations` upgrades to WebSocket, authenticates with `?token=`,
  then forwards `RevocationEvent`s as JSON text frames.

---

## 4. `cryptic-cli`

Binary `cryptic`, subcommands `login`, `enroll`, `up <service>`, `status`.
State file `~/.cryptic/session.json` (mode 0600) holding the session token and device id.
`up` opens the tunnel and prints the local listener address; it must exit non-zero when
the grant is revoked.
