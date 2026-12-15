//! Persistence boundary for `core-auth`.
//!
//! Every method is tenant-scoped: callers pass the organization id and the
//! implementation must filter on it. `InMemoryStore` backs tests and the
//! no-database fallback; `PgStore` is the production implementation.

use uuid::Uuid;

use crate::error::Result;
use crate::model::{
    AuditEntry, Device, MfaChallenge, Organization, Permission, Role, RoleGrant, ServiceTarget,
    Session, TotpCredential, User, VpnSession,
};

mod memory;
pub use memory::InMemoryStore;

#[cfg(feature = "postgres")]
mod pg;
#[cfg(feature = "postgres")]
pub use pg::PgStore;

#[async_trait::async_trait]
pub trait Store: Send + Sync {
    async fn setup_completed(&self) -> Result<bool>;
    /// Single-winner. Returns `Err(SetupCompleted)` if already done.
    async fn complete_setup(
        &self,
        org: &Organization,
        admin: &User,
        role: &Role,
        grants: &[RoleGrant],
    ) -> Result<()>;

    async fn find_org_by_slug(&self, slug: &str) -> Result<Option<Organization>>;
    async fn find_org(&self, id: Uuid) -> Result<Option<Organization>>;

    async fn find_user_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<User>>;
    async fn find_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<User>>;
    async fn list_users(&self, org_id: Uuid) -> Result<Vec<User>>;
    async fn insert_user(&self, user: &User) -> Result<()>;
    async fn update_user(&self, user: &User) -> Result<()>;

    async fn get_totp(&self, user_id: Uuid) -> Result<Option<TotpCredential>>;
    async fn upsert_totp(&self, cred: &TotpCredential) -> Result<()>;
    /// Atomic compare-and-set on `last_used_step`. `false` => replay.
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
    async fn set_role_permissions(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        perms: &[String],
    ) -> Result<()>;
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
    async fn revoke_vpn_sessions_for_device(
        &self,
        org_id: Uuid,
        device_id: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>>;
    async fn revoke_vpn_sessions_for_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>>;

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()>;
    async fn list_audit(&self, org_id: Uuid, limit: i64) -> Result<Vec<AuditEntry>>;
}
