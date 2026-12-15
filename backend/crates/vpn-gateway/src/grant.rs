//! Grant validation: the single authorization gate between an issued
//! connection grant and an open tunnel.
//!
//! Every check is fail-closed: a missing row, an unexpected status, a disabled
//! service or an unreadable store all deny the tunnel. The raw grant token is
//! never stored, logged or kept in the returned value — only its SHA-256 digest
//! is used for the lookup.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_auth::crypto::hash_token;
use core_auth::model::{DeviceStatus, Protocol, UserStatus, VpnSessionStatus};
use core_auth::rbac;
use core_auth::store::Store;
use uuid::Uuid;

/// Why a grant was rejected. Variants are intentionally coarse so callers can
/// map them to wire codes without leaking store internals.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("grant not found")]
    NotFound,
    #[error("grant expired")]
    Expired,
    #[error("grant revoked")]
    Revoked,
    #[error("device not approved")]
    DeviceNotApproved,
    #[error("service disabled")]
    ServiceDisabled,
    #[error("permission denied")]
    PermissionDenied,
    /// Detail is for `Debug`/tracing only; `Display` stays generic.
    #[error("internal error")]
    Internal(String),
}

/// A grant that passed every check. Carries exactly one target: the tunnel
/// opened from it can only ever reach `host:port`.
#[derive(Debug, Clone)]
pub struct ValidatedGrant {
    pub vpn_session_id: Uuid,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub service_id: Uuid,
    pub service_name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub expires_at: DateTime<Utc>,
}

pub struct GrantValidator {
    store: Arc<dyn Store>,
}

impl GrantValidator {
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self { store }
    }

    /// Validates a raw grant token in a fixed, fail-closed order.
    pub async fn validate(&self, grant_token: &str) -> Result<ValidatedGrant, GrantError> {
        // 1. Digest lookup. The token itself never leaves this function.
        let digest = hash_token(grant_token);
        let session = self
            .store
            .find_vpn_session_by_grant_hash(&digest)
            .await
            .map_err(internal)?
            .ok_or(GrantError::NotFound)?;

        // 2. Only an `active` session may open a tunnel.
        if session.status != VpnSessionStatus::Active {
            return Err(GrantError::Revoked);
        }

        // 3. Expiry is evaluated server-side, never trusted from the client.
        if session.expires_at <= Utc::now() {
            return Err(GrantError::Expired);
        }

        // 4. The device must exist in the same tenant and be approved.
        let device = self
            .store
            .find_device(session.organization_id, session.device_id)
            .await
            .map_err(internal)?
            .ok_or(GrantError::NotFound)?;
        if device.status != DeviceStatus::Approved {
            return Err(GrantError::DeviceNotApproved);
        }
        // A grant may not borrow another user's device.
        if device.user_id != session.user_id {
            return Err(GrantError::PermissionDenied);
        }

        // 5. The target service must exist and be enabled.
        let service = self
            .store
            .find_service(session.organization_id, session.service_target_id)
            .await
            .map_err(internal)?
            .ok_or(GrantError::NotFound)?;
        if !service.enabled {
            return Err(GrantError::ServiceDisabled);
        }

        // 6. The user must still be active and hold `required_permission`.
        //    `is_org_admin` implies every permission (INTERNAL-CONTRACT §1.4),
        //    matching what `AuthService::connect` used when issuing the grant.
        let user = self
            .store
            .find_user(session.organization_id, session.user_id)
            .await
            .map_err(internal)?
            .ok_or(GrantError::NotFound)?;
        if user.status != UserStatus::Active {
            return Err(GrantError::PermissionDenied);
        }
        let permissions = self
            .store
            .permissions_for_user(session.organization_id, session.user_id)
            .await
            .map_err(internal)?;
        if !rbac::has_permission(&permissions, user.is_org_admin, &service.required_permission) {
            return Err(GrantError::PermissionDenied);
        }

        // 7. Everything checked out.
        Ok(ValidatedGrant {
            vpn_session_id: session.id,
            organization_id: session.organization_id,
            user_id: session.user_id,
            device_id: session.device_id,
            service_id: service.id,
            service_name: service.name,
            protocol: service.protocol,
            host: service.host,
            port: service.port,
            expires_at: session.expires_at,
        })
    }
}

/// Store failures are logged with their `Display` (never secret-bearing) and
/// surfaced as a generic internal error.
fn internal(err: core_auth::AuthError) -> GrantError {
    tracing::warn!(error = %err, "grant validation store error");
    GrantError::Internal("store error".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_auth::crypto::random_token;
    use core_auth::model::{Device, Role, RoleGrant, ServiceTarget, User, VpnSession};
    use core_auth::store::InMemoryStore;

    struct Fixture {
        store: Arc<InMemoryStore>,
        token: String,
        org: Uuid,
        user: Uuid,
        device: Uuid,
        service: Uuid,
    }

    struct Opts {
        device_status: DeviceStatus,
        service_enabled: bool,
        session_status: VpnSessionStatus,
        expires_at: DateTime<Utc>,
        role_permissions: Vec<String>,
        is_org_admin: bool,
        user_status: UserStatus,
    }

    impl Default for Opts {
        fn default() -> Self {
            Self {
                device_status: DeviceStatus::Approved,
                service_enabled: true,
                session_status: VpnSessionStatus::Active,
                expires_at: Utc::now() + chrono::Duration::seconds(60),
                role_permissions: vec![rbac::SERVICES_CONNECT.to_string()],
                is_org_admin: false,
                user_status: UserStatus::Active,
            }
        }
    }

    async fn fixture_with(opts: Opts) -> Fixture {
        let store = Arc::new(InMemoryStore::new());
        let org = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let service_id = Uuid::new_v4();
        let now = Utc::now();

        store
            .insert_user(&User {
                id: user_id,
                organization_id: org,
                email: "user@example.test".into(),
                display_name: "User".into(),
                password_hash: String::new(),
                status: opts.user_status,
                is_org_admin: opts.is_org_admin,
                failed_login_attempts: 0,
                locked_until: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("insert user");

        let role_id = Uuid::new_v4();
        store
            .insert_role(&Role {
                id: role_id,
                organization_id: org,
                name: "connector".into(),
                description: String::new(),
                is_system: false,
                permissions: opts.role_permissions,
            })
            .await
            .expect("insert role");
        store
            .insert_grant(&RoleGrant {
                id: Uuid::new_v4(),
                organization_id: org,
                user_id,
                role_id,
                granted_by: None,
                granted_at: now,
                revoked_at: None,
            })
            .await
            .expect("insert role grant");

        store
            .insert_device(&Device {
                id: device_id,
                organization_id: org,
                user_id,
                name: "laptop".into(),
                ed25519_public_key: vec![7u8; 32],
                x25519_public_key: vec![9u8; 32],
                status: opts.device_status,
                approved_by: None,
                approved_at: None,
                revoked_at: None,
                created_at: now,
            })
            .await
            .expect("insert device");

        store
            .insert_service(&ServiceTarget {
                id: service_id,
                organization_id: org,
                name: "internal-api".into(),
                protocol: Protocol::Tcp,
                host: "10.0.0.10".into(),
                port: 8443,
                required_permission: rbac::SERVICES_CONNECT.into(),
                enabled: opts.service_enabled,
                created_at: now,
            })
            .await
            .expect("insert service");

        let token = random_token();
        store
            .insert_vpn_session(&VpnSession {
                id: Uuid::new_v4(),
                organization_id: org,
                user_id,
                device_id,
                service_target_id: service_id,
                grant_token_hash: hash_token(&token),
                status: opts.session_status,
                issued_at: now,
                expires_at: opts.expires_at,
                revoked_at: None,
                revoke_reason: None,
            })
            .await
            .expect("insert vpn session");

        Fixture {
            store,
            token,
            org,
            user: user_id,
            device: device_id,
            service: service_id,
        }
    }

    async fn fixture() -> Fixture {
        fixture_with(Opts::default()).await
    }

    #[tokio::test]
    async fn valid_grant_is_accepted() {
        let f = fixture().await;
        let validator = GrantValidator::new(f.store.clone());
        let grant = validator.validate(&f.token).await.expect("valid grant");

        assert_eq!(grant.organization_id, f.org);
        assert_eq!(grant.user_id, f.user);
        assert_eq!(grant.device_id, f.device);
        assert_eq!(grant.service_id, f.service);
        assert_eq!(grant.service_name, "internal-api");
        assert_eq!(grant.protocol, Protocol::Tcp);
        assert_eq!(grant.host, "10.0.0.10");
        assert_eq!(grant.port, 8443);
    }

    #[tokio::test]
    async fn unknown_token_is_not_found() {
        let f = fixture().await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate("not-a-real-token").await.unwrap_err(),
            GrantError::NotFound
        );
    }

    #[tokio::test]
    async fn expired_grant_is_rejected() {
        let f = fixture_with(Opts {
            expires_at: Utc::now() - chrono::Duration::seconds(1),
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate(&f.token).await.unwrap_err(),
            GrantError::Expired
        );
    }

    #[tokio::test]
    async fn revoked_session_is_rejected() {
        let f = fixture_with(Opts {
            session_status: VpnSessionStatus::Revoked,
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate(&f.token).await.unwrap_err(),
            GrantError::Revoked
        );
    }

    #[tokio::test]
    async fn pending_device_is_rejected() {
        let f = fixture_with(Opts {
            device_status: DeviceStatus::Pending,
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate(&f.token).await.unwrap_err(),
            GrantError::DeviceNotApproved
        );
    }

    #[tokio::test]
    async fn disabled_service_is_rejected() {
        let f = fixture_with(Opts {
            service_enabled: false,
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate(&f.token).await.unwrap_err(),
            GrantError::ServiceDisabled
        );
    }

    #[tokio::test]
    async fn missing_permission_is_rejected() {
        let f = fixture_with(Opts {
            role_permissions: vec![rbac::SERVICES_READ.to_string()],
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate(&f.token).await.unwrap_err(),
            GrantError::PermissionDenied
        );
    }

    #[tokio::test]
    async fn suspended_user_is_rejected() {
        let f = fixture_with(Opts {
            user_status: UserStatus::Suspended,
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert_eq!(
            validator.validate(&f.token).await.unwrap_err(),
            GrantError::PermissionDenied
        );
    }

    #[tokio::test]
    async fn org_admin_without_role_grant_is_accepted() {
        let f = fixture_with(Opts {
            role_permissions: Vec::new(),
            is_org_admin: true,
            ..Opts::default()
        })
        .await;
        let validator = GrantValidator::new(f.store.clone());
        assert!(validator.validate(&f.token).await.is_ok());
    }
}
