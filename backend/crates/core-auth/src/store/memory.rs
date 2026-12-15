//! In-memory `Store` used by tests and by `api-server` when no database is
//! configured. All state lives behind one mutex so every mutation is atomic.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use tokio::sync::Mutex;
use uuid::Uuid;

use super::Store;
use crate::error::{AuthError, Result};
use crate::model::{
    AuditEntry, Device, MfaChallenge, Organization, Permission, Role, RoleGrant, ServiceTarget,
    Session, TotpCredential, User, VpnSession, VpnSessionStatus,
};
use crate::rbac;

#[derive(Default)]
struct Inner {
    setup_done: bool,
    orgs: HashMap<Uuid, Organization>,
    users: HashMap<Uuid, User>,
    totp: HashMap<Uuid, TotpCredential>,
    sessions: HashMap<Uuid, Session>,
    challenges: HashMap<String, MfaChallenge>,
    permissions: HashMap<String, Permission>,
    roles: HashMap<Uuid, Role>,
    role_permissions: HashMap<Uuid, Vec<String>>,
    grants: HashMap<Uuid, RoleGrant>,
    devices: HashMap<Uuid, Device>,
    services: HashMap<Uuid, ServiceTarget>,
    vpn_sessions: HashMap<Uuid, VpnSession>,
    audit: Vec<AuditEntry>,
    next_audit_id: i64,
}

#[derive(Clone)]
pub struct InMemoryStore {
    inner: Arc<Mutex<Inner>>,
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStore {
    /// Creates an empty store with the permission catalogue seeded, mirroring
    /// migration `0002_seed_permissions.sql`.
    pub fn new() -> Self {
        let mut inner = Inner::default();
        for code in rbac::ALL {
            inner.permissions.insert(
                (*code).to_string(),
                Permission {
                    code: (*code).to_string(),
                    description: String::new(),
                },
            );
        }
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }
}

fn role_with_permissions(role: &Role, perms: &HashMap<Uuid, Vec<String>>) -> Role {
    let mut role = role.clone();
    role.permissions = perms.get(&role.id).cloned().unwrap_or_default();
    role
}

#[async_trait::async_trait]
impl Store for InMemoryStore {
    async fn setup_completed(&self) -> Result<bool> {
        Ok(self.inner.lock().await.setup_done)
    }

    async fn complete_setup(
        &self,
        org: &Organization,
        admin: &User,
        role: &Role,
        grants: &[RoleGrant],
    ) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.setup_done {
            return Err(AuthError::SetupCompleted);
        }
        inner.setup_done = true;
        inner.orgs.insert(org.id, org.clone());
        inner.users.insert(admin.id, admin.clone());
        inner.roles.insert(role.id, role.clone());
        inner
            .role_permissions
            .insert(role.id, role.permissions.clone());
        for grant in grants {
            inner.grants.insert(grant.id, grant.clone());
        }
        Ok(())
    }

    async fn find_org_by_slug(&self, slug: &str) -> Result<Option<Organization>> {
        let inner = self.inner.lock().await;
        Ok(inner.orgs.values().find(|o| o.slug == slug).cloned())
    }

    async fn find_org(&self, id: Uuid) -> Result<Option<Organization>> {
        Ok(self.inner.lock().await.orgs.get(&id).cloned())
    }

    async fn find_user_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<User>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .users
            .values()
            .find(|u| u.organization_id == org_id && u.email.eq_ignore_ascii_case(email))
            .cloned())
    }

    async fn find_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<User>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .users
            .get(&user_id)
            .filter(|u| u.organization_id == org_id)
            .cloned())
    }

    async fn list_users(&self, org_id: Uuid) -> Result<Vec<User>> {
        let inner = self.inner.lock().await;
        let mut users: Vec<User> = inner
            .users
            .values()
            .filter(|u| u.organization_id == org_id)
            .cloned()
            .collect();
        users.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(users)
    }

    async fn insert_user(&self, user: &User) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.users.values().any(|u| {
            u.organization_id == user.organization_id && u.email.eq_ignore_ascii_case(&user.email)
        }) {
            return Err(AuthError::Conflict("duplicate value".into()));
        }
        inner.users.insert(user.id, user.clone());
        Ok(())
    }

    async fn update_user(&self, user: &User) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if !inner.users.contains_key(&user.id) {
            return Err(AuthError::NotFound);
        }
        inner.users.insert(user.id, user.clone());
        Ok(())
    }

    async fn get_totp(&self, user_id: Uuid) -> Result<Option<TotpCredential>> {
        Ok(self.inner.lock().await.totp.get(&user_id).cloned())
    }

    async fn upsert_totp(&self, cred: &TotpCredential) -> Result<()> {
        self.inner
            .lock()
            .await
            .totp
            .insert(cred.user_id, cred.clone());
        Ok(())
    }

    async fn consume_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool> {
        let mut inner = self.inner.lock().await;
        let Some(cred) = inner.totp.get_mut(&user_id) else {
            return Ok(false);
        };
        if cred.last_used_step.is_some_and(|last| step <= last) {
            return Ok(false);
        }
        cred.last_used_step = Some(step);
        Ok(true)
    }

    async fn create_session(&self, session: &Session) -> Result<()> {
        self.inner
            .lock()
            .await
            .sessions
            .insert(session.id, session.clone());
        Ok(())
    }

    async fn find_session_by_hash(&self, token_hash: &[u8]) -> Result<Option<Session>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .sessions
            .values()
            .find(|s| s.token_hash == token_hash)
            .cloned())
    }

    async fn revoke_session(&self, org_id: Uuid, session_id: Uuid) -> Result<bool> {
        let mut inner = self.inner.lock().await;
        let Some(session) = inner.sessions.get_mut(&session_id) else {
            return Ok(false);
        };
        if session.organization_id != org_id || session.revoked_at.is_some() {
            return Ok(false);
        }
        session.revoked_at = Some(Utc::now());
        Ok(true)
    }

    async fn revoke_sessions_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Uuid>> {
        let mut inner = self.inner.lock().await;
        let now = Utc::now();
        let mut revoked = Vec::new();
        for session in inner.sessions.values_mut() {
            if session.organization_id == org_id
                && session.user_id == user_id
                && session.revoked_at.is_none()
            {
                session.revoked_at = Some(now);
                revoked.push(session.id);
            }
        }
        Ok(revoked)
    }

    async fn create_challenge(&self, challenge: &MfaChallenge) -> Result<()> {
        self.inner
            .lock()
            .await
            .challenges
            .insert(challenge.id.clone(), challenge.clone());
        Ok(())
    }

    async fn take_challenge(&self, id: &str) -> Result<Option<MfaChallenge>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .challenges
            .get(id)
            .filter(|c| c.consumed_at.is_none() && c.expires_at > Utc::now())
            .cloned())
    }

    async fn consume_challenge(&self, id: &str) -> Result<bool> {
        let mut inner = self.inner.lock().await;
        let Some(challenge) = inner.challenges.get_mut(id) else {
            return Ok(false);
        };
        if challenge.consumed_at.is_some() || challenge.expires_at <= Utc::now() {
            return Ok(false);
        }
        challenge.consumed_at = Some(Utc::now());
        Ok(true)
    }

    async fn list_permissions(&self) -> Result<Vec<Permission>> {
        let inner = self.inner.lock().await;
        let mut perms: Vec<Permission> = inner.permissions.values().cloned().collect();
        perms.sort_by(|a, b| a.code.cmp(&b.code));
        Ok(perms)
    }

    async fn list_roles(&self, org_id: Uuid) -> Result<Vec<Role>> {
        let inner = self.inner.lock().await;
        let mut roles: Vec<Role> = inner
            .roles
            .values()
            .filter(|r| r.organization_id == org_id)
            .map(|r| role_with_permissions(r, &inner.role_permissions))
            .collect();
        roles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(roles)
    }

    async fn find_role(&self, org_id: Uuid, role_id: Uuid) -> Result<Option<Role>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .roles
            .get(&role_id)
            .filter(|r| r.organization_id == org_id)
            .map(|r| role_with_permissions(r, &inner.role_permissions)))
    }

    async fn insert_role(&self, role: &Role) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner
            .roles
            .values()
            .any(|r| r.organization_id == role.organization_id && r.name == role.name)
        {
            return Err(AuthError::Conflict("duplicate value".into()));
        }
        inner.roles.insert(role.id, role.clone());
        inner
            .role_permissions
            .insert(role.id, role.permissions.clone());
        Ok(())
    }

    async fn set_role_permissions(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        perms: &[String],
    ) -> Result<()> {
        let mut inner = self.inner.lock().await;
        match inner.roles.get(&role_id) {
            Some(role) if role.organization_id == org_id => {}
            _ => return Err(AuthError::NotFound),
        }
        inner.role_permissions.insert(role_id, perms.to_vec());
        Ok(())
    }

    async fn permissions_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>> {
        let inner = self.inner.lock().await;
        let mut perms: Vec<String> = inner
            .grants
            .values()
            .filter(|g| {
                g.organization_id == org_id && g.user_id == user_id && g.revoked_at.is_none()
            })
            .flat_map(|g| {
                inner
                    .role_permissions
                    .get(&g.role_id)
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        perms.sort_unstable();
        perms.dedup();
        Ok(perms)
    }

    async fn insert_grant(&self, grant: &RoleGrant) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.grants.values().any(|g| {
            g.organization_id == grant.organization_id
                && g.user_id == grant.user_id
                && g.role_id == grant.role_id
        }) {
            return Err(AuthError::Conflict("duplicate value".into()));
        }
        inner.grants.insert(grant.id, grant.clone());
        Ok(())
    }

    async fn list_grants(&self, org_id: Uuid, user_id: Option<Uuid>) -> Result<Vec<RoleGrant>> {
        let inner = self.inner.lock().await;
        let mut grants: Vec<RoleGrant> = inner
            .grants
            .values()
            .filter(|g| g.organization_id == org_id)
            .filter(|g| user_id.is_none_or(|id| g.user_id == id))
            .cloned()
            .collect();
        grants.sort_by_key(|g| g.granted_at);
        Ok(grants)
    }

    async fn revoke_grant(&self, org_id: Uuid, grant_id: Uuid) -> Result<Option<RoleGrant>> {
        let mut inner = self.inner.lock().await;
        let Some(grant) = inner.grants.get_mut(&grant_id) else {
            return Ok(None);
        };
        if grant.organization_id != org_id || grant.revoked_at.is_some() {
            return Ok(None);
        }
        grant.revoked_at = Some(Utc::now());
        Ok(Some(grant.clone()))
    }

    async fn insert_device(&self, device: &Device) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.devices.values().any(|d| {
            d.user_id == device.user_id && d.ed25519_public_key == device.ed25519_public_key
        }) {
            return Err(AuthError::Conflict("duplicate value".into()));
        }
        inner.devices.insert(device.id, device.clone());
        Ok(())
    }

    async fn find_device(&self, org_id: Uuid, device_id: Uuid) -> Result<Option<Device>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .devices
            .get(&device_id)
            .filter(|d| d.organization_id == org_id)
            .cloned())
    }

    async fn list_devices(&self, org_id: Uuid, user_id: Option<Uuid>) -> Result<Vec<Device>> {
        let inner = self.inner.lock().await;
        let mut devices: Vec<Device> = inner
            .devices
            .values()
            .filter(|d| d.organization_id == org_id)
            .filter(|d| user_id.is_none_or(|id| d.user_id == id))
            .cloned()
            .collect();
        devices.sort_by_key(|d| d.created_at);
        Ok(devices)
    }

    async fn update_device(&self, device: &Device) -> Result<()> {
        let mut inner = self.inner.lock().await;
        match inner.devices.get(&device.id) {
            Some(existing) if existing.organization_id == device.organization_id => {}
            _ => return Err(AuthError::NotFound),
        }
        inner.devices.insert(device.id, device.clone());
        Ok(())
    }

    async fn insert_service(&self, service: &ServiceTarget) -> Result<()> {
        let mut inner = self.inner.lock().await;
        if inner.services.values().any(|s| {
            s.organization_id == service.organization_id && s.name == service.name
        }) {
            return Err(AuthError::Conflict("duplicate value".into()));
        }
        inner.services.insert(service.id, service.clone());
        Ok(())
    }

    async fn find_service(&self, org_id: Uuid, service_id: Uuid) -> Result<Option<ServiceTarget>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .services
            .get(&service_id)
            .filter(|s| s.organization_id == org_id)
            .cloned())
    }

    async fn list_services(&self, org_id: Uuid) -> Result<Vec<ServiceTarget>> {
        let inner = self.inner.lock().await;
        let mut services: Vec<ServiceTarget> = inner
            .services
            .values()
            .filter(|s| s.organization_id == org_id)
            .cloned()
            .collect();
        services.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(services)
    }

    async fn insert_vpn_session(&self, session: &VpnSession) -> Result<()> {
        self.inner
            .lock()
            .await
            .vpn_sessions
            .insert(session.id, session.clone());
        Ok(())
    }

    async fn find_vpn_session_by_grant_hash(&self, hash: &[u8]) -> Result<Option<VpnSession>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .vpn_sessions
            .values()
            .find(|s| s.grant_token_hash == hash)
            .cloned())
    }

    async fn revoke_vpn_session(&self, org_id: Uuid, id: Uuid, reason: &str) -> Result<bool> {
        let mut inner = self.inner.lock().await;
        let Some(session) = inner.vpn_sessions.get_mut(&id) else {
            return Ok(false);
        };
        if session.organization_id != org_id || session.status != VpnSessionStatus::Active {
            return Ok(false);
        }
        session.status = VpnSessionStatus::Revoked;
        session.revoked_at = Some(Utc::now());
        session.revoke_reason = Some(reason.to_string());
        Ok(true)
    }

    async fn revoke_vpn_sessions_for_device(
        &self,
        org_id: Uuid,
        device_id: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>> {
        let mut inner = self.inner.lock().await;
        let now = Utc::now();
        let mut revoked = Vec::new();
        for session in inner.vpn_sessions.values_mut() {
            if session.organization_id == org_id
                && session.device_id == device_id
                && session.status == VpnSessionStatus::Active
            {
                session.status = VpnSessionStatus::Revoked;
                session.revoked_at = Some(now);
                session.revoke_reason = Some(reason.to_string());
                revoked.push(session.id);
            }
        }
        Ok(revoked)
    }

    async fn revoke_vpn_sessions_for_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>> {
        let mut inner = self.inner.lock().await;
        let now = Utc::now();
        let mut revoked = Vec::new();
        for session in inner.vpn_sessions.values_mut() {
            if session.organization_id == org_id
                && session.user_id == user_id
                && session.status == VpnSessionStatus::Active
            {
                session.status = VpnSessionStatus::Revoked;
                session.revoked_at = Some(now);
                session.revoke_reason = Some(reason.to_string());
                revoked.push(session.id);
            }
        }
        Ok(revoked)
    }

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()> {
        let mut inner = self.inner.lock().await;
        inner.next_audit_id += 1;
        let mut entry = entry.clone();
        entry.id = inner.next_audit_id;
        inner.audit.push(entry);
        Ok(())
    }

    async fn list_audit(&self, org_id: Uuid, limit: i64) -> Result<Vec<AuditEntry>> {
        let inner = self.inner.lock().await;
        let mut entries: Vec<AuditEntry> = inner
            .audit
            .iter()
            .filter(|e| e.organization_id == Some(org_id))
            .cloned()
            .collect();
        entries.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        entries.truncate(limit.max(0) as usize);
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuditOutcome, DeviceStatus, Protocol, UserStatus};
    use crate::trust::TrustLevel;

    fn org() -> Organization {
        Organization {
            id: Uuid::new_v4(),
            name: "Acme".into(),
            slug: "acme".into(),
            created_at: Utc::now(),
        }
    }

    fn user(org_id: Uuid) -> User {
        let now = Utc::now();
        User {
            id: Uuid::new_v4(),
            organization_id: org_id,
            email: "admin@acme.test".into(),
            display_name: "Admin".into(),
            password_hash: "hash".into(),
            status: UserStatus::Active,
            is_org_admin: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn owner_role(org_id: Uuid) -> Role {
        Role {
            id: Uuid::new_v4(),
            organization_id: org_id,
            name: "Owner".into(),
            description: String::new(),
            is_system: true,
            permissions: rbac::ALL.iter().map(|p| (*p).to_string()).collect(),
        }
    }

    fn grant(org_id: Uuid, user_id: Uuid, role_id: Uuid) -> RoleGrant {
        RoleGrant {
            id: Uuid::new_v4(),
            organization_id: org_id,
            user_id,
            role_id,
            granted_by: None,
            granted_at: Utc::now(),
            revoked_at: None,
        }
    }

    #[tokio::test]
    async fn complete_setup_is_single_winner() {
        let store = InMemoryStore::new();
        let org = org();
        let admin = user(org.id);
        let role = owner_role(org.id);
        let grants = vec![grant(org.id, admin.id, role.id)];

        store
            .complete_setup(&org, &admin, &role, &grants)
            .await
            .expect("first setup wins");
        assert!(store.setup_completed().await.expect("status"));

        let err = store
            .complete_setup(&org, &admin, &role, &grants)
            .await
            .expect_err("second setup rejected");
        assert!(matches!(err, AuthError::SetupCompleted));
    }

    #[tokio::test]
    async fn consume_totp_step_rejects_replay() {
        let store = InMemoryStore::new();
        let user_id = Uuid::new_v4();
        store
            .upsert_totp(&TotpCredential {
                user_id,
                secret_ciphertext: vec![1, 2, 3],
                secret_nonce: vec![4; 12],
                confirmed_at: Some(Utc::now()),
                last_used_step: None,
            })
            .await
            .expect("upsert");

        assert!(store.consume_totp_step(user_id, 100).await.expect("first"));
        assert!(!store.consume_totp_step(user_id, 100).await.expect("replay"));
        assert!(!store.consume_totp_step(user_id, 99).await.expect("older"));
        assert!(store.consume_totp_step(user_id, 101).await.expect("newer"));
    }

    #[tokio::test]
    async fn list_roles_populates_permissions() {
        let store = InMemoryStore::new();
        let org = org();
        let role = owner_role(org.id);
        store.insert_role(&role).await.expect("insert");
        let roles = store.list_roles(org.id).await.expect("list");
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].permissions.len(), rbac::ALL.len());
    }

    #[tokio::test]
    async fn cross_tenant_lookups_are_scoped() {
        let store = InMemoryStore::new();
        let org_a = org();
        let org_b = org();
        let device = Device {
            id: Uuid::new_v4(),
            organization_id: org_b.id,
            user_id: Uuid::new_v4(),
            name: "laptop".into(),
            ed25519_public_key: vec![1; 32],
            x25519_public_key: vec![2; 32],
            status: DeviceStatus::Pending,
            approved_by: None,
            approved_at: None,
            revoked_at: None,
            created_at: Utc::now(),
        };
        store.insert_device(&device).await.expect("insert");
        assert!(store
            .find_device(org_a.id, device.id)
            .await
            .expect("lookup")
            .is_none());
        assert!(store
            .find_device(org_b.id, device.id)
            .await
            .expect("lookup")
            .is_some());
    }

    #[tokio::test]
    async fn audit_is_newest_first_and_limited() {
        let store = InMemoryStore::new();
        let org = org();
        for action in ["a", "b", "c"] {
            store
                .append_audit(&AuditEntry {
                    id: 0,
                    organization_id: Some(org.id),
                    actor_user_id: None,
                    action: action.into(),
                    target_kind: None,
                    target_id: None,
                    outcome: AuditOutcome::Success,
                    detail: serde_json::json!({}),
                    created_at: Utc::now(),
                })
                .await
                .expect("append");
        }
        let entries = store.list_audit(org.id, 2).await.expect("list");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "c");
        assert_eq!(entries[1].action, "b");
    }

    #[tokio::test]
    async fn challenge_is_single_use() {
        let store = InMemoryStore::new();
        let challenge = MfaChallenge {
            id: "challenge".into(),
            organization_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            consumed_at: None,
        };
        store.create_challenge(&challenge).await.expect("create");
        assert!(store.take_challenge("challenge").await.expect("take").is_some());
        assert!(store.consume_challenge("challenge").await.expect("consume"));
        assert!(!store.consume_challenge("challenge").await.expect("replay"));
        assert!(store.take_challenge("challenge").await.expect("take").is_none());
    }

    #[tokio::test]
    async fn expired_challenge_is_not_returned() {
        let store = InMemoryStore::new();
        store
            .create_challenge(&MfaChallenge {
                id: "stale".into(),
                organization_id: Uuid::new_v4(),
                user_id: Uuid::new_v4(),
                created_at: Utc::now() - chrono::Duration::minutes(10),
                expires_at: Utc::now() - chrono::Duration::minutes(5),
                consumed_at: None,
            })
            .await
            .expect("create");
        assert!(store.take_challenge("stale").await.expect("take").is_none());
        assert!(!store.consume_challenge("stale").await.expect("consume"));
    }

    #[tokio::test]
    async fn revoke_grant_returns_the_revoked_grant() {
        let store = InMemoryStore::new();
        let org = org();
        let g = grant(org.id, Uuid::new_v4(), Uuid::new_v4());
        store.insert_grant(&g).await.expect("insert");
        let revoked = store.revoke_grant(org.id, g.id).await.expect("revoke");
        assert_eq!(revoked.map(|r| r.id), Some(g.id));
        assert!(store
            .revoke_grant(org.id, g.id)
            .await
            .expect("second")
            .is_none());
    }

    #[tokio::test]
    async fn vpn_revocation_returns_ids() {
        let store = InMemoryStore::new();
        let org = org();
        let device_id = Uuid::new_v4();
        let session = VpnSession {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: Uuid::new_v4(),
            device_id,
            service_target_id: Uuid::new_v4(),
            grant_token_hash: vec![9; 32],
            status: VpnSessionStatus::Active,
            issued_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::seconds(60),
            revoked_at: None,
            revoke_reason: None,
        };
        store.insert_vpn_session(&session).await.expect("insert");
        let revoked = store
            .revoke_vpn_sessions_for_device(org.id, device_id, "device revoked")
            .await
            .expect("revoke");
        assert_eq!(revoked, vec![session.id]);
        assert!(store
            .revoke_vpn_sessions_for_device(org.id, device_id, "again")
            .await
            .expect("idempotent")
            .is_empty());
    }

    #[tokio::test]
    async fn service_and_session_roundtrip() {
        let store = InMemoryStore::new();
        let org = org();
        let service = ServiceTarget {
            id: Uuid::new_v4(),
            organization_id: org.id,
            name: "db".into(),
            protocol: Protocol::Tcp,
            host: "10.0.0.5".into(),
            port: 5432,
            required_permission: rbac::SERVICES_CONNECT.into(),
            enabled: true,
            created_at: Utc::now(),
        };
        store.insert_service(&service).await.expect("insert");
        assert!(store
            .find_service(org.id, service.id)
            .await
            .expect("find")
            .is_some());

        let session = Session {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: Uuid::new_v4(),
            token_hash: vec![7; 32],
            trust_level: TrustLevel::Yellow,
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            revoked_at: None,
        };
        store.create_session(&session).await.expect("create");
        assert!(store
            .find_session_by_hash(&session.token_hash)
            .await
            .expect("find")
            .is_some());
        assert!(store
            .revoke_session(org.id, session.id)
            .await
            .expect("revoke"));
        assert!(!store
            .revoke_session(org.id, session.id)
            .await
            .expect("idempotent"));
    }
}
