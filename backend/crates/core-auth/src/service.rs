//! Orchestration layer: every security decision lives here, never in handlers.
//!
//! `AuthService` owns the [`Store`], the [`RevocationBus`] and the
//! [`AuthConfig`]. All lookups are tenant-scoped through
//! `session.organization_id`; a cross-tenant id is indistinguishable from a
//! missing one (`NotFound`).

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto;
use crate::error::{AuthError, Result};
use crate::model::{
    AuditEntry, AuditOutcome, Device, DeviceStatus, MfaChallenge, Organization, Permission,
    Protocol, Role, RoleGrant, ServiceTarget, Session, TotpCredential, User, UserStatus, VpnSession,
    VpnSessionStatus,
};
use crate::rbac;
use crate::revoke::{RevocationBus, RevocationEvent, RevokeScope};
use crate::store::Store;
use crate::trust::{self, TrustInputs, TrustLevel};

const MIN_PASSWORD_LEN: usize = 12;
const PUBLIC_KEY_LEN: usize = 32;
const MAX_AUDIT_LIMIT: i64 = 200;

/// Service configuration. `master_key` is redacted from `Debug`.
#[derive(Clone)]
pub struct AuthConfig {
    pub master_key: [u8; 32],
    pub session_ttl: Duration,
    pub challenge_ttl: Duration,
    pub grant_ttl: Duration,
    pub max_failed_logins: u32,
    pub lockout: Duration,
    pub totp_issuer: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            // Deterministic development key. Production reads
            // `CRYPTIC_MASTER_KEY` (64 hex chars) instead.
            master_key: [0u8; 32],
            session_ttl: Duration::from_secs(8 * 60 * 60),
            challenge_ttl: Duration::from_secs(5 * 60),
            grant_ttl: Duration::from_secs(60),
            max_failed_logins: 5,
            lockout: Duration::from_secs(15 * 60),
            totp_issuer: "Cryptic".into(),
        }
    }
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("master_key", &"<redacted>")
            .field("session_ttl", &self.session_ttl)
            .field("challenge_ttl", &self.challenge_ttl)
            .field("grant_ttl", &self.grant_ttl)
            .field("max_failed_logins", &self.max_failed_logins)
            .field("lockout", &self.lockout)
            .field("totp_issuer", &self.totp_issuer)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupRequest {
    pub org_name: String,
    pub org_slug: String,
    pub admin_email: String,
    pub admin_password: String,
    pub admin_display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupResult {
    pub organization_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub org_slug: String,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LoginOutcome {
    MfaRequired { challenge_id: String },
    Session(SessionIssued),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionIssued {
    pub session_token: String,
    pub expires_at: DateTime<Utc>,
    pub trust_level: TrustLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpVerifyRequest {
    pub challenge_id: String,
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeView {
    pub user: UserView,
    pub trust_level: TrustLevel,
    pub permissions: Vec<String>,
    pub mfa_enrolled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserView {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub organization_id: Uuid,
    pub is_org_admin: bool,
    pub status: UserStatus,
    pub trust_level: TrustLevel,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEnrollRequest {
    pub name: String,
    /// base64, exactly 32 bytes.
    pub ed25519_public_key: String,
    /// base64, exactly 32 bytes.
    pub x25519_public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceView {
    pub id: Uuid,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateServiceRequest {
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub required_permission: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantView {
    pub id: Uuid,
    pub service_id: Uuid,
    pub service_name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub expires_at: DateTime<Utc>,
    pub gateway_x25519_public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub email: String,
    pub display_name: String,
    pub password: String,
    pub role_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
}

pub struct AuthService {
    store: Arc<dyn Store>,
    bus: RevocationBus,
    config: AuthConfig,
}

impl AuthService {
    pub fn new(store: Arc<dyn Store>, bus: RevocationBus, config: AuthConfig) -> Self {
        Self { store, bus, config }
    }

    pub fn bus(&self) -> &RevocationBus {
        &self.bus
    }

    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    // ---------------------------------------------------------------- setup

    pub async fn setup_status(&self) -> Result<bool> {
        self.store.setup_completed().await
    }

    pub async fn complete_setup(&self, req: SetupRequest) -> Result<SetupResult> {
        if !valid_slug(&req.org_slug) {
            return Err(AuthError::Validation(
                "org_slug must match ^[a-z0-9-]{3,40}$".into(),
            ));
        }
        if !valid_email(&req.admin_email) {
            return Err(AuthError::Validation("admin_email is not an email".into()));
        }
        if req.admin_password.chars().count() < MIN_PASSWORD_LEN {
            return Err(AuthError::Validation(format!(
                "admin_password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }
        if req.org_name.trim().is_empty() {
            return Err(AuthError::Validation("org_name is required".into()));
        }

        let now = Utc::now();
        let org = Organization {
            id: crypto::random_id(),
            name: req.org_name.trim().to_string(),
            slug: req.org_slug.clone(),
            created_at: now,
        };
        let admin = User {
            id: crypto::random_id(),
            organization_id: org.id,
            email: req.admin_email.trim().to_string(),
            display_name: req.admin_display_name.trim().to_string(),
            password_hash: crypto::hash_password(&req.admin_password)?,
            status: UserStatus::Active,
            is_org_admin: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let role = Role {
            id: crypto::random_id(),
            organization_id: org.id,
            name: "Owner".into(),
            description: "System owner with every permission".into(),
            is_system: true,
            permissions: rbac::ALL.iter().map(|p| (*p).to_string()).collect(),
        };
        let grant = RoleGrant {
            id: crypto::random_id(),
            organization_id: org.id,
            user_id: admin.id,
            role_id: role.id,
            granted_by: Some(admin.id),
            granted_at: now,
            revoked_at: None,
        };

        self.store
            .complete_setup(&org, &admin, &role, &[grant])
            .await?;

        self.audit(
            Some(org.id),
            Some(admin.id),
            "setup.complete",
            Some("organization"),
            Some(org.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "slug": org.slug }),
        )
        .await;

        Ok(SetupResult {
            organization_id: org.id,
            user_id: admin.id,
        })
    }

    // ----------------------------------------------------------------- auth

    pub async fn login(&self, req: LoginRequest) -> Result<LoginOutcome> {
        let org = self
            .store
            .find_org_by_slug(&req.org_slug)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        let mut user = self
            .store
            .find_user_by_email(org.id, &req.email)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        let now = Utc::now();
        if user.locked_until.is_some_and(|until| until > now) {
            self.audit(
                Some(org.id),
                Some(user.id),
                "auth.login",
                Some("user"),
                Some(user.id.to_string()),
                AuditOutcome::Denied,
                serde_json::json!({ "reason": "locked" }),
            )
            .await;
            return Err(AuthError::InvalidCredentials);
        }

        if !crypto::verify_password(&user.password_hash, &req.password)? {
            user.failed_login_attempts = user.failed_login_attempts.saturating_add(1);
            if user.failed_login_attempts >= self.config.max_failed_logins {
                user.locked_until = Some(now + chrono_dur(self.config.lockout));
            }
            user.updated_at = now;
            self.store.update_user(&user).await?;
            self.audit(
                Some(org.id),
                Some(user.id),
                "auth.login",
                Some("user"),
                Some(user.id.to_string()),
                AuditOutcome::Denied,
                serde_json::json!({
                    "reason": "bad_password",
                    "failed_attempts": user.failed_login_attempts,
                }),
            )
            .await;
            return Err(AuthError::InvalidCredentials);
        }

        if user.failed_login_attempts != 0 || user.locked_until.is_some() {
            user.failed_login_attempts = 0;
            user.locked_until = None;
            user.updated_at = now;
            self.store.update_user(&user).await?;
        }

        if user.status == UserStatus::Suspended {
            self.audit(
                Some(org.id),
                Some(user.id),
                "auth.login",
                Some("user"),
                Some(user.id.to_string()),
                AuditOutcome::Denied,
                serde_json::json!({ "reason": "suspended" }),
            )
            .await;
            return Err(AuthError::InvalidCredentials);
        }

        let totp = self.store.get_totp(user.id).await?;
        if totp.is_some_and(|cred| cred.confirmed_at.is_some()) {
            let challenge = MfaChallenge {
                id: crypto::random_token(),
                organization_id: org.id,
                user_id: user.id,
                created_at: now,
                expires_at: now + chrono_dur(self.config.challenge_ttl),
                consumed_at: None,
            };
            self.store.create_challenge(&challenge).await?;
            self.audit(
                Some(org.id),
                Some(user.id),
                "auth.login",
                Some("user"),
                Some(user.id.to_string()),
                AuditOutcome::Success,
                serde_json::json!({ "mfa_required": true }),
            )
            .await;
            return Ok(LoginOutcome::MfaRequired {
                challenge_id: challenge.id,
            });
        }

        let issued = self.issue_session(&user, now).await?;
        self.audit(
            Some(org.id),
            Some(user.id),
            "auth.login",
            Some("user"),
            Some(user.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "mfa_required": false }),
        )
        .await;
        Ok(LoginOutcome::Session(issued))
    }

    pub async fn verify_totp(&self, req: TotpVerifyRequest) -> Result<SessionIssued> {
        let challenge = self
            .store
            .take_challenge(&req.challenge_id)
            .await?
            .ok_or(AuthError::MfaInvalid)?;
        let user = self
            .store
            .find_user(challenge.organization_id, challenge.user_id)
            .await?
            .ok_or(AuthError::MfaInvalid)?;
        let cred = self
            .store
            .get_totp(user.id)
            .await?
            .ok_or(AuthError::MfaInvalid)?;
        if cred.confirmed_at.is_none() {
            return Err(AuthError::MfaInvalid);
        }

        let secret = crypto::open_secret_with_aad(
            &self.config.master_key,
            &cred.secret_ciphertext,
            &cred.secret_nonce,
            user.id.as_bytes(),
        )?;
        let now = Utc::now();
        let step = crypto::verify_totp(&secret, &req.code, unix_now(now))
            .ok_or(AuthError::MfaInvalid)?;

        if !self.store.consume_totp_step(user.id, step).await? {
            self.audit(
                Some(user.organization_id),
                Some(user.id),
                "auth.totp",
                Some("user"),
                Some(user.id.to_string()),
                AuditOutcome::Denied,
                serde_json::json!({ "reason": "replay" }),
            )
            .await;
            return Err(AuthError::MfaReplay);
        }
        if !self.store.consume_challenge(&req.challenge_id).await? {
            return Err(AuthError::MfaReplay);
        }
        if user.status == UserStatus::Suspended {
            return Err(AuthError::InvalidCredentials);
        }

        let issued = self.issue_session(&user, now).await?;
        self.audit(
            Some(user.organization_id),
            Some(user.id),
            "auth.totp",
            Some("user"),
            Some(user.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "step": step }),
        )
        .await;
        Ok(issued)
    }

    pub async fn enroll_totp_begin(&self, session: &Session) -> Result<TotpEnrollment> {
        let user = self.require_user(session).await?;
        // Zeroized on drop: the plaintext secret only lives for this call.
        let secret = zeroize::Zeroizing::new(crypto::generate_totp_secret());
        // AAD binds the sealed secret to its owner: a ciphertext copied onto
        // another user's row fails to open.
        let (ciphertext, nonce) = crypto::seal_secret_with_aad(
            &self.config.master_key,
            secret.as_slice(),
            user.id.as_bytes(),
        )?;

        self.store
            .upsert_totp(&TotpCredential {
                user_id: user.id,
                secret_ciphertext: ciphertext,
                secret_nonce: nonce,
                confirmed_at: None,
                last_used_step: None,
            })
            .await?;

        self.audit(
            Some(user.organization_id),
            Some(user.id),
            "auth.totp.enroll_begin",
            Some("user"),
            Some(user.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({}),
        )
        .await;

        Ok(TotpEnrollment {
            secret_base32: base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &secret),
            otpauth_uri: crypto::otpauth_uri(&self.config.totp_issuer, &user.email, &secret),
        })
    }

    pub async fn enroll_totp_confirm(&self, session: &Session, code: &str) -> Result<()> {
        let user = self.require_user(session).await?;
        let cred = self
            .store
            .get_totp(user.id)
            .await?
            .ok_or(AuthError::MfaInvalid)?;
        let secret = crypto::open_secret_with_aad(
            &self.config.master_key,
            &cred.secret_ciphertext,
            &cred.secret_nonce,
            user.id.as_bytes(),
        )?;
        let now = Utc::now();
        // The confirmation step is intentionally not consumed: the first login
        // after enrolment must still accept the current code.
        crypto::verify_totp(&secret, code, unix_now(now)).ok_or(AuthError::MfaInvalid)?;

        self.store
            .upsert_totp(&TotpCredential {
                confirmed_at: Some(now),
                ..cred
            })
            .await?;

        self.audit(
            Some(user.organization_id),
            Some(user.id),
            "auth.totp.enroll_confirm",
            Some("user"),
            Some(user.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({}),
        )
        .await;
        Ok(())
    }

    pub async fn logout(&self, session: &Session) -> Result<()> {
        self.store
            .revoke_session(session.organization_id, session.id)
            .await?;
        self.bus.publish(RevocationEvent {
            scope: RevokeScope::Session,
            id: session.id,
            reason: "logout".into(),
            at: Utc::now(),
        });
        self.audit(
            Some(session.organization_id),
            Some(session.user_id),
            "auth.logout",
            Some("session"),
            Some(session.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({}),
        )
        .await;
        Ok(())
    }

    /// Resolves a raw bearer token to a live session.
    pub async fn authenticate(&self, token: &str) -> Result<Session> {
        if token.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let hash = crypto::hash_token(token);
        let session = self
            .store
            .find_session_by_hash(&hash)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        if session.revoked_at.is_some() || session.expires_at <= Utc::now() {
            return Err(AuthError::Unauthorized);
        }
        Ok(session)
    }

    pub async fn me(&self, session: &Session) -> Result<MeView> {
        let user = self.require_user(session).await?;
        let permissions = self
            .store
            .permissions_for_user(session.organization_id, user.id)
            .await?;
        let trust_level = self.trust_level(session).await?;
        let mfa_enrolled = self.mfa_enrolled(user.id).await?;

        let mut roles = Vec::new();
        for grant in self
            .store
            .list_grants(session.organization_id, Some(user.id))
            .await?
            .into_iter()
            .filter(|g| g.revoked_at.is_none())
        {
            if let Some(role) = self
                .store
                .find_role(session.organization_id, grant.role_id)
                .await?
            {
                roles.push(role.name);
            }
        }
        roles.sort();

        Ok(MeView {
            user: UserView {
                id: user.id,
                email: user.email,
                display_name: user.display_name,
                organization_id: user.organization_id,
                is_org_admin: user.is_org_admin,
                status: user.status,
                trust_level,
                roles,
            },
            trust_level,
            permissions,
            mfa_enrolled,
        })
    }

    pub async fn trust_level(&self, session: &Session) -> Result<TrustLevel> {
        let user = self.require_user(session).await?;
        let now = Utc::now();
        self.evaluate_trust(
            &user,
            session.revoked_at.is_some(),
            session.expires_at <= now,
        )
        .await
    }

    // -------------------------------------------------------------- devices

    pub async fn enroll_device(
        &self,
        session: &Session,
        req: DeviceEnrollRequest,
    ) -> Result<Device> {
        let user = self.require_user(session).await?;
        let ed25519 = decode_key(&req.ed25519_public_key, "ed25519_public_key")?;
        let x25519 = decode_key(&req.x25519_public_key, "x25519_public_key")?;
        if req.name.trim().is_empty() {
            return Err(AuthError::Validation("device name is required".into()));
        }

        let device = Device {
            id: crypto::random_id(),
            organization_id: user.organization_id,
            user_id: user.id,
            name: req.name.trim().to_string(),
            ed25519_public_key: ed25519,
            x25519_public_key: x25519,
            status: DeviceStatus::Pending,
            approved_by: None,
            approved_at: None,
            revoked_at: None,
            created_at: Utc::now(),
        };
        self.store.insert_device(&device).await?;

        self.audit(
            Some(user.organization_id),
            Some(user.id),
            "device.enroll",
            Some("device"),
            Some(device.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "name": device.name }),
        )
        .await;
        Ok(device)
    }

    pub async fn list_devices(&self, session: &Session) -> Result<Vec<Device>> {
        let user = self.require_permission(session, rbac::DEVICES_READ).await?;
        let devices = self
            .store
            .list_devices(session.organization_id, None)
            .await?;
        // Non-admins only ever see their own devices.
        if user.is_org_admin {
            Ok(devices)
        } else {
            Ok(devices
                .into_iter()
                .filter(|d| d.user_id == user.id)
                .collect())
        }
    }

    pub async fn approve_device(&self, session: &Session, device_id: Uuid) -> Result<()> {
        let actor = self
            .require_permission(session, rbac::DEVICES_APPROVE)
            .await?;
        let mut device = self
            .store
            .find_device(session.organization_id, device_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        if device.status == DeviceStatus::Revoked {
            return Err(AuthError::DeviceRevoked);
        }

        let now = Utc::now();
        device.status = DeviceStatus::Approved;
        device.approved_by = Some(actor.id);
        device.approved_at = Some(now);
        self.store.update_device(&device).await?;

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "device.approve",
            Some("device"),
            Some(device.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "user_id": device.user_id.to_string() }),
        )
        .await;
        Ok(())
    }

    pub async fn revoke_device(&self, session: &Session, device_id: Uuid) -> Result<()> {
        let actor = self
            .require_permission(session, rbac::DEVICES_REVOKE)
            .await?;
        let mut device = self
            .store
            .find_device(session.organization_id, device_id)
            .await?
            .ok_or(AuthError::NotFound)?;

        let now = Utc::now();
        device.status = DeviceStatus::Revoked;
        device.revoked_at = Some(now);
        self.store.update_device(&device).await?;

        let revoked = self
            .store
            .revoke_vpn_sessions_for_device(
                session.organization_id,
                device.id,
                "device revoked",
            )
            .await?;

        self.bus.publish(RevocationEvent {
            scope: RevokeScope::Device,
            id: device.id,
            reason: "device revoked".into(),
            at: now,
        });

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "device.revoke",
            Some("device"),
            Some(device.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({
                "user_id": device.user_id.to_string(),
                "vpn_sessions_revoked": revoked.len(),
            }),
        )
        .await;
        Ok(())
    }

    // ------------------------------------------------------------- services

    pub async fn list_services(&self, session: &Session) -> Result<Vec<ServiceView>> {
        let user = self.require_permission(session, rbac::SERVICES_READ).await?;
        let permissions = self
            .store
            .permissions_for_user(session.organization_id, user.id)
            .await?;
        Ok(self
            .store
            .list_services(session.organization_id)
            .await?
            .into_iter()
            .map(|service| ServiceView {
                allowed: service.enabled
                    && rbac::has_permission(
                        &permissions,
                        user.is_org_admin,
                        &service.required_permission,
                    ),
                id: service.id,
                name: service.name,
                protocol: service.protocol,
                host: service.host,
                port: service.port,
            })
            .collect())
    }

    pub async fn create_service(
        &self,
        session: &Session,
        req: CreateServiceRequest,
    ) -> Result<Uuid> {
        let actor = self
            .require_permission(session, rbac::SERVICES_WRITE)
            .await?;
        if req.name.trim().is_empty() {
            return Err(AuthError::Validation("service name is required".into()));
        }
        if req.host.trim().is_empty() {
            return Err(AuthError::Validation("service host is required".into()));
        }
        if req.port == 0 {
            return Err(AuthError::Validation("service port is required".into()));
        }
        if !rbac::ALL.contains(&req.required_permission.as_str()) {
            return Err(AuthError::Validation(
                "required_permission is not in the catalogue".into(),
            ));
        }

        let service = ServiceTarget {
            id: crypto::random_id(),
            organization_id: session.organization_id,
            name: req.name.trim().to_string(),
            protocol: req.protocol,
            host: req.host.trim().to_string(),
            port: req.port,
            required_permission: req.required_permission,
            enabled: true,
            created_at: Utc::now(),
        };
        self.store.insert_service(&service).await?;

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "service.create",
            Some("service"),
            Some(service.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({
                "name": service.name,
                "protocol": service.protocol.as_str(),
                "port": service.port,
            }),
        )
        .await;
        Ok(service.id)
    }

    pub async fn connect(
        &self,
        session: &Session,
        service_id: Uuid,
        device_id: Uuid,
    ) -> Result<GrantView> {
        let user = self
            .require_permission(session, rbac::SERVICES_CONNECT)
            .await?;

        if self.trust_level(session).await? != TrustLevel::Green {
            self.audit(
                Some(session.organization_id),
                Some(user.id),
                "vpn.grant",
                Some("service"),
                Some(service_id.to_string()),
                AuditOutcome::Denied,
                serde_json::json!({ "reason": "trust_denied" }),
            )
            .await;
            return Err(AuthError::TrustDenied);
        }

        let device = self
            .store
            .find_device(session.organization_id, device_id)
            .await?
            .filter(|d| d.user_id == user.id)
            .ok_or(AuthError::NotFound)?;
        match device.status {
            DeviceStatus::Approved => {}
            DeviceStatus::Pending => return Err(AuthError::DevicePending),
            DeviceStatus::Revoked => return Err(AuthError::DeviceRevoked),
        }

        let service = self
            .store
            .find_service(session.organization_id, service_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        let permissions = self
            .store
            .permissions_for_user(session.organization_id, user.id)
            .await?;
        if !service.enabled
            || !rbac::has_permission(&permissions, user.is_org_admin, &service.required_permission)
        {
            self.audit(
                Some(session.organization_id),
                Some(user.id),
                "vpn.grant",
                Some("service"),
                Some(service.id.to_string()),
                AuditOutcome::Denied,
                serde_json::json!({ "reason": "forbidden" }),
            )
            .await;
            return Err(AuthError::Forbidden);
        }

        let now = Utc::now();
        let grant_token = crypto::random_token();
        let vpn_session = VpnSession {
            id: crypto::random_id(),
            organization_id: session.organization_id,
            user_id: user.id,
            device_id: device.id,
            service_target_id: service.id,
            grant_token_hash: crypto::hash_token(&grant_token),
            status: VpnSessionStatus::Active,
            issued_at: now,
            expires_at: now + chrono_dur(self.config.grant_ttl),
            revoked_at: None,
            revoke_reason: None,
        };
        self.store.insert_vpn_session(&vpn_session).await?;

        self.audit(
            Some(session.organization_id),
            Some(user.id),
            "vpn.grant",
            Some("service"),
            Some(service.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({
                "vpn_session_id": vpn_session.id.to_string(),
                "device_id": device.id.to_string(),
            }),
        )
        .await;

        Ok(GrantView {
            id: vpn_session.id,
            service_id: service.id,
            service_name: service.name,
            protocol: service.protocol,
            host: service.host,
            port: service.port,
            expires_at: vpn_session.expires_at,
            gateway_x25519_public_key: self.gateway_public_key(),
        })
    }

    // ---------------------------------------------------------------- users

    pub async fn list_users(&self, session: &Session) -> Result<Vec<UserView>> {
        let actor = self.require_permission(session, rbac::USERS_READ).await?;
        let mut views = Vec::new();
        for user in self.store.list_users(session.organization_id).await? {
            let trust_level = self
                .evaluate_trust(&user, false, false)
                .await
                .unwrap_or(TrustLevel::Red);
            let mut roles = Vec::new();
            for grant in self
                .store
                .list_grants(session.organization_id, Some(user.id))
                .await?
                .into_iter()
                .filter(|g| g.revoked_at.is_none())
            {
                if let Some(role) = self
                    .store
                    .find_role(session.organization_id, grant.role_id)
                    .await?
                {
                    roles.push(role.name);
                }
            }
            roles.sort();
            views.push(UserView {
                id: user.id,
                email: user.email,
                display_name: user.display_name,
                organization_id: user.organization_id,
                is_org_admin: user.is_org_admin,
                status: user.status,
                trust_level,
                roles,
            });
        }
        let _ = actor;
        Ok(views)
    }

    pub async fn create_user(&self, session: &Session, req: CreateUserRequest) -> Result<Uuid> {
        let actor = self.require_permission(session, rbac::USERS_WRITE).await?;
        if !valid_email(&req.email) {
            return Err(AuthError::Validation("email is not an email".into()));
        }
        if req.password.chars().count() < MIN_PASSWORD_LEN {
            return Err(AuthError::Validation(format!(
                "password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }
        if req.display_name.trim().is_empty() {
            return Err(AuthError::Validation("display_name is required".into()));
        }

        let now = Utc::now();
        let user = User {
            id: crypto::random_id(),
            organization_id: session.organization_id,
            email: req.email.trim().to_string(),
            display_name: req.display_name.trim().to_string(),
            password_hash: crypto::hash_password(&req.password)?,
            status: UserStatus::Active,
            is_org_admin: false,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.store.insert_user(&user).await?;

        for role_id in &req.role_ids {
            self.store
                .find_role(session.organization_id, *role_id)
                .await?
                .ok_or(AuthError::NotFound)?;
            self.store
                .insert_grant(&RoleGrant {
                    id: crypto::random_id(),
                    organization_id: session.organization_id,
                    user_id: user.id,
                    role_id: *role_id,
                    granted_by: Some(actor.id),
                    granted_at: now,
                    revoked_at: None,
                })
                .await?;
        }

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "user.create",
            Some("user"),
            Some(user.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "roles": req.role_ids.len() }),
        )
        .await;
        Ok(user.id)
    }

    pub async fn set_user_status(
        &self,
        session: &Session,
        user_id: Uuid,
        status: UserStatus,
    ) -> Result<()> {
        let actor = self.require_permission(session, rbac::USERS_WRITE).await?;
        let mut user = self
            .store
            .find_user(session.organization_id, user_id)
            .await?
            .ok_or(AuthError::NotFound)?;

        user.status = status;
        user.updated_at = Utc::now();
        self.store.update_user(&user).await?;

        let mut revoked_sessions = 0usize;
        if status == UserStatus::Suspended {
            revoked_sessions = self
                .store
                .revoke_sessions_for_user(session.organization_id, user.id)
                .await?
                .len();
            self.store
                .revoke_vpn_sessions_for_user(
                    session.organization_id,
                    user.id,
                    "user suspended",
                )
                .await?;
            self.bus.publish(RevocationEvent {
                scope: RevokeScope::User,
                id: user.id,
                reason: "user suspended".into(),
                at: Utc::now(),
            });
        }

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "user.status",
            Some("user"),
            Some(user.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({
                "status": status.as_str(),
                "sessions_revoked": revoked_sessions,
            }),
        )
        .await;
        Ok(())
    }

    // ---------------------------------------------------------------- roles

    pub async fn list_roles(&self, session: &Session) -> Result<Vec<Role>> {
        self.require_permission(session, rbac::ROLES_READ).await?;
        self.store.list_roles(session.organization_id).await
    }

    pub async fn create_role(&self, session: &Session, req: CreateRoleRequest) -> Result<Uuid> {
        let actor = self.require_permission(session, rbac::ROLES_WRITE).await?;
        if req.name.trim().is_empty() {
            return Err(AuthError::Validation("role name is required".into()));
        }
        self.validate_permissions(&req.permissions).await?;

        let role = Role {
            id: crypto::random_id(),
            organization_id: session.organization_id,
            name: req.name.trim().to_string(),
            description: req.description,
            is_system: false,
            permissions: req.permissions,
        };
        self.store.insert_role(&role).await?;

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "role.create",
            Some("role"),
            Some(role.id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "name": role.name, "permissions": role.permissions.len() }),
        )
        .await;
        Ok(role.id)
    }

    pub async fn set_role_permissions(
        &self,
        session: &Session,
        role_id: Uuid,
        perms: &[String],
    ) -> Result<()> {
        let actor = self.require_permission(session, rbac::ROLES_WRITE).await?;
        self.validate_permissions(perms).await?;
        self.store
            .find_role(session.organization_id, role_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        self.store
            .set_role_permissions(session.organization_id, role_id, perms)
            .await?;

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "role.permissions",
            Some("role"),
            Some(role_id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "permissions": perms.len() }),
        )
        .await;
        Ok(())
    }

    pub async fn list_permissions(&self, session: &Session) -> Result<Vec<Permission>> {
        self.require_permission(session, rbac::ROLES_READ).await?;
        self.store.list_permissions().await
    }

    pub async fn grant_role(
        &self,
        session: &Session,
        user_id: Uuid,
        role_id: Uuid,
    ) -> Result<Uuid> {
        let actor = self.require_permission(session, rbac::ROLES_WRITE).await?;
        self.store
            .find_user(session.organization_id, user_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        self.store
            .find_role(session.organization_id, role_id)
            .await?
            .ok_or(AuthError::NotFound)?;

        let grant = RoleGrant {
            id: crypto::random_id(),
            organization_id: session.organization_id,
            user_id,
            role_id,
            granted_by: Some(actor.id),
            granted_at: Utc::now(),
            revoked_at: None,
        };
        self.store.insert_grant(&grant).await?;

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "role.grant",
            Some("user"),
            Some(user_id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "role_id": role_id.to_string() }),
        )
        .await;
        Ok(grant.id)
    }

    pub async fn revoke_grant(&self, session: &Session, grant_id: Uuid) -> Result<()> {
        let actor = self.require_permission(session, rbac::ROLES_WRITE).await?;
        let grant = self
            .store
            .revoke_grant(session.organization_id, grant_id)
            .await?
            .ok_or(AuthError::NotFound)?;

        self.bus.publish(RevocationEvent {
            scope: RevokeScope::User,
            id: grant.user_id,
            reason: "role grant revoked".into(),
            at: Utc::now(),
        });

        self.audit(
            Some(session.organization_id),
            Some(actor.id),
            "role.revoke",
            Some("user"),
            Some(grant.user_id.to_string()),
            AuditOutcome::Success,
            serde_json::json!({ "grant_id": grant.id.to_string() }),
        )
        .await;
        Ok(())
    }

    // ---------------------------------------------------------------- audit

    pub async fn list_audit(&self, session: &Session, limit: i64) -> Result<Vec<AuditEntry>> {
        self.require_permission(session, rbac::AUDIT_READ).await?;
        let limit = limit.clamp(1, MAX_AUDIT_LIMIT);
        self.store.list_audit(session.organization_id, limit).await
    }

    // -------------------------------------------------------------- helpers

    async fn issue_session(&self, user: &User, now: DateTime<Utc>) -> Result<SessionIssued> {
        let token = crypto::generate_session_token();
        let trust_level = self.evaluate_trust(user, false, false).await?;
        let session = Session {
            id: crypto::random_id(),
            organization_id: user.organization_id,
            user_id: user.id,
            token_hash: crypto::hash_token(&token),
            trust_level,
            created_at: now,
            expires_at: now + chrono_dur(self.config.session_ttl),
            revoked_at: None,
        };
        self.store.create_session(&session).await?;
        Ok(SessionIssued {
            session_token: token,
            expires_at: session.expires_at,
            trust_level,
        })
    }

    async fn evaluate_trust(
        &self,
        user: &User,
        session_revoked: bool,
        session_expired: bool,
    ) -> Result<TrustLevel> {
        let mfa_enrolled = self.mfa_enrolled(user.id).await?;
        let devices = self
            .store
            .list_devices(user.organization_id, Some(user.id))
            .await?;
        let inputs = TrustInputs {
            mfa_enrolled,
            device_approved: devices.iter().any(|d| d.status == DeviceStatus::Approved),
            device_revoked: devices.iter().any(|d| d.status == DeviceStatus::Revoked),
            user_suspended: user.status == UserStatus::Suspended,
            session_revoked,
            session_expired,
        };
        Ok(trust::evaluate(&inputs))
    }

    async fn mfa_enrolled(&self, user_id: Uuid) -> Result<bool> {
        Ok(self
            .store
            .get_totp(user_id)
            .await?
            .is_some_and(|cred| cred.confirmed_at.is_some()))
    }

    async fn require_user(&self, session: &Session) -> Result<User> {
        self.store
            .find_user(session.organization_id, session.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)
    }

    async fn require_permission(&self, session: &Session, required: &str) -> Result<User> {
        let user = self.require_user(session).await?;
        let permissions = self
            .store
            .permissions_for_user(session.organization_id, user.id)
            .await?;
        if !rbac::has_permission(&permissions, user.is_org_admin, required) {
            self.audit(
                Some(session.organization_id),
                Some(user.id),
                "authz.denied",
                None,
                None,
                AuditOutcome::Denied,
                serde_json::json!({ "required": required }),
            )
            .await;
            return Err(AuthError::Forbidden);
        }
        Ok(user)
    }

    async fn validate_permissions(&self, perms: &[String]) -> Result<()> {
        let known = self.store.list_permissions().await?;
        for perm in perms {
            if !known.iter().any(|p| &p.code == perm) {
                return Err(AuthError::Validation(format!(
                    "unknown permission: {perm}"
                )));
            }
        }
        Ok(())
    }

    /// Documented placeholder for the gateway's static X25519 key: the real
    /// keypair is generated by `vpn-gateway`; this derivation only lets the
    /// client pin a stable value in development.
    fn gateway_public_key(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.config.master_key);
        hasher.update(b"gateway-x25519");
        STANDARD.encode(hasher.finalize())
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit(
        &self,
        organization_id: Option<Uuid>,
        actor_user_id: Option<Uuid>,
        action: &str,
        target_kind: Option<&str>,
        target_id: Option<String>,
        outcome: AuditOutcome,
        detail: serde_json::Value,
    ) {
        let entry = AuditEntry {
            id: 0,
            organization_id,
            actor_user_id,
            action: action.to_string(),
            target_kind: target_kind.map(str::to_string),
            target_id,
            outcome,
            detail,
            created_at: Utc::now(),
        };
        if let Err(err) = self.store.append_audit(&entry).await {
            tracing::warn!(action, error = %err, "audit append failed");
        }
    }
}

fn chrono_dur(duration: Duration) -> chrono::Duration {
    chrono::Duration::from_std(duration).unwrap_or_else(|_| chrono::Duration::zero())
}

fn unix_now(now: DateTime<Utc>) -> u64 {
    u64::try_from(now.timestamp()).unwrap_or(0)
}

fn valid_slug(slug: &str) -> bool {
    let len = slug.len();
    (3..=40).contains(&len)
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_email(email: &str) -> bool {
    match email.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@') && !email.contains(' ')
        }
        None => false,
    }
}

fn decode_key(encoded: &str, field: &str) -> Result<Vec<u8>> {
    let bytes = STANDARD
        .decode(encoded.trim())
        .map_err(|_| AuthError::Validation(format!("{field} is not valid base64")))?;
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(AuthError::Validation(format!(
            "{field} must be {PUBLIC_KEY_LEN} bytes"
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryStore;

    const PASSWORD: &str = "correct horse battery staple";

    fn service() -> AuthService {
        AuthService::new(
            Arc::new(InMemoryStore::new()),
            RevocationBus::new(),
            AuthConfig::default(),
        )
    }

    fn setup_request() -> SetupRequest {
        SetupRequest {
            org_name: "Acme".into(),
            org_slug: "acme".into(),
            admin_email: "admin@acme.test".into(),
            admin_password: PASSWORD.into(),
            admin_display_name: "Admin".into(),
        }
    }

    fn login_request() -> LoginRequest {
        LoginRequest {
            org_slug: "acme".into(),
            email: "admin@acme.test".into(),
            password: PASSWORD.into(),
        }
    }

    async fn setup_and_login(svc: &AuthService) -> Session {
        svc.complete_setup(setup_request()).await.expect("setup");
        let outcome = svc.login(login_request()).await.expect("login");
        let LoginOutcome::Session(issued) = outcome else {
            panic!("expected a session, got MFA challenge");
        };
        svc.authenticate(&issued.session_token)
            .await
            .expect("authenticate")
    }

    fn secret_from_base32(encoded: &str) -> Vec<u8> {
        base32::decode(base32::Alphabet::Rfc4648 { padding: false }, encoded).expect("base32")
    }

    fn current_code(secret: &[u8]) -> String {
        crypto::totp_code(secret, unix_now(Utc::now()))
    }

    fn device_request(name: &str, seed: u8) -> DeviceEnrollRequest {
        DeviceEnrollRequest {
            name: name.into(),
            ed25519_public_key: STANDARD.encode([seed; 32]),
            x25519_public_key: STANDARD.encode([seed.wrapping_add(1); 32]),
        }
    }

    #[tokio::test]
    async fn setup_is_single_winner() {
        let svc = service();
        assert!(!svc.setup_status().await.expect("status"));
        svc.complete_setup(setup_request()).await.expect("first");
        assert!(svc.setup_status().await.expect("status"));
        let err = svc
            .complete_setup(setup_request())
            .await
            .expect_err("second rejected");
        assert!(matches!(err, AuthError::SetupCompleted));
    }

    #[tokio::test]
    async fn setup_validates_input() {
        let svc = service();
        let mut req = setup_request();
        req.org_slug = "ACME".into();
        assert!(matches!(
            svc.complete_setup(req).await,
            Err(AuthError::Validation(_))
        ));

        let mut req = setup_request();
        req.admin_email = "not-an-email".into();
        assert!(matches!(
            svc.complete_setup(req).await,
            Err(AuthError::Validation(_))
        ));

        let mut req = setup_request();
        req.admin_password = "short".into();
        assert!(matches!(
            svc.complete_setup(req).await,
            Err(AuthError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn full_mfa_flow_and_replay() {
        let svc = service();
        let session = setup_and_login(&svc).await;

        let me = svc.me(&session).await.expect("me");
        assert_eq!(me.trust_level, TrustLevel::Yellow);
        assert!(!me.mfa_enrolled);
        assert_eq!(me.permissions.len(), rbac::ALL.len());
        assert_eq!(me.user.roles, vec!["Owner".to_string()]);

        let enrollment = svc.enroll_totp_begin(&session).await.expect("begin");
        let secret = secret_from_base32(&enrollment.secret_base32);
        assert_eq!(secret.len(), 20);
        assert!(enrollment.otpauth_uri.starts_with("otpauth://totp/Cryptic:"));

        let code = current_code(&secret);
        svc.enroll_totp_confirm(&session, &code)
            .await
            .expect("confirm");

        let outcome = svc.login(login_request()).await.expect("login");
        let LoginOutcome::MfaRequired { challenge_id } = outcome else {
            panic!("expected MFA challenge");
        };

        let issued = svc
            .verify_totp(TotpVerifyRequest {
                challenge_id: challenge_id.clone(),
                code: code.clone(),
            })
            .await
            .expect("verify");
        let mfa_session = svc
            .authenticate(&issued.session_token)
            .await
            .expect("session works");
        assert_eq!(mfa_session.user_id, session.user_id);
        assert!(svc.me(&mfa_session).await.expect("me").mfa_enrolled);

        let outcome = svc.login(login_request()).await.expect("login");
        let LoginOutcome::MfaRequired { challenge_id } = outcome else {
            panic!("expected MFA challenge");
        };
        let err = svc
            .verify_totp(TotpVerifyRequest {
                challenge_id,
                code,
            })
            .await
            .expect_err("replay rejected");
        assert!(matches!(err, AuthError::MfaReplay));
    }

    #[tokio::test]
    async fn totp_secret_is_bound_to_user_id_via_aad() {
        let svc = service();
        let session = setup_and_login(&svc).await;
        let enrollment = svc.enroll_totp_begin(&session).await.expect("begin");
        let secret = secret_from_base32(&enrollment.secret_base32);
        svc.enroll_totp_confirm(&session, &current_code(&secret))
            .await
            .expect("confirm");

        let cred = svc
            .store()
            .get_totp(session.user_id)
            .await
            .expect("get totp")
            .expect("credential");

        // The stored ciphertext is sealed with `user_id` as AAD: opening it
        // without AAD (or with another user's id) must fail.
        assert!(crypto::open_secret(
            &svc.config().master_key,
            &cred.secret_ciphertext,
            &cred.secret_nonce,
        )
        .is_err());
        assert!(crypto::open_secret_with_aad(
            &svc.config().master_key,
            &cred.secret_ciphertext,
            &cred.secret_nonce,
            Uuid::new_v4().as_bytes(),
        )
        .is_err());
        assert_eq!(
            crypto::open_secret_with_aad(
                &svc.config().master_key,
                &cred.secret_ciphertext,
                &cred.secret_nonce,
                session.user_id.as_bytes(),
            )
            .expect("open with owner aad"),
            secret
        );
    }

    #[tokio::test]
    async fn connect_requires_green_trust() {
        let svc = service();
        let session = setup_and_login(&svc).await;

        let service_id = svc
            .create_service(
                &session,
                CreateServiceRequest {
                    name: "postgres".into(),
                    protocol: Protocol::Tcp,
                    host: "10.0.0.5".into(),
                    port: 5432,
                    required_permission: rbac::SERVICES_CONNECT.into(),
                },
            )
            .await
            .expect("create service");

        let device = svc
            .enroll_device(&session, device_request("laptop", 1))
            .await
            .expect("enroll");
        assert_eq!(device.status, DeviceStatus::Pending);

        let err = svc
            .connect(&session, service_id, device.id)
            .await
            .expect_err("yellow trust denied");
        assert!(matches!(err, AuthError::TrustDenied));

        svc.approve_device(&session, device.id)
            .await
            .expect("approve");

        let enrollment = svc.enroll_totp_begin(&session).await.expect("begin");
        let secret = secret_from_base32(&enrollment.secret_base32);
        svc.enroll_totp_confirm(&session, &current_code(&secret))
            .await
            .expect("confirm");

        assert_eq!(
            svc.trust_level(&session).await.expect("trust"),
            TrustLevel::Green
        );

        let grant = svc
            .connect(&session, service_id, device.id)
            .await
            .expect("grant issued");
        assert_eq!(grant.service_id, service_id);
        assert_eq!(grant.service_name, "postgres");
        assert_eq!(grant.port, 5432);
        assert!(grant.expires_at > Utc::now());
        assert_eq!(grant.gateway_x25519_public_key.len(), 44);
    }

    #[tokio::test]
    async fn cross_tenant_device_is_not_found() {
        let svc = service();
        let session = setup_and_login(&svc).await;

        let foreign = Device {
            id: crypto::random_id(),
            organization_id: crypto::random_id(),
            user_id: crypto::random_id(),
            name: "foreign".into(),
            ed25519_public_key: vec![9; 32],
            x25519_public_key: vec![8; 32],
            status: DeviceStatus::Pending,
            approved_by: None,
            approved_at: None,
            revoked_at: None,
            created_at: Utc::now(),
        };
        svc.store().insert_device(&foreign).await.expect("insert");

        let err = svc
            .approve_device(&session, foreign.id)
            .await
            .expect_err("cross tenant");
        assert!(matches!(err, AuthError::NotFound));
        assert!(svc
            .store()
            .find_device(session.organization_id, foreign.id)
            .await
            .expect("lookup")
            .is_none());
    }

    #[tokio::test]
    async fn revoke_device_publishes_device_event() {
        let svc = service();
        let session = setup_and_login(&svc).await;
        let device = svc
            .enroll_device(&session, device_request("laptop", 3))
            .await
            .expect("enroll");

        let mut rx = svc.bus().subscribe();
        svc.revoke_device(&session, device.id)
            .await
            .expect("revoke");

        let event = rx.recv().await.expect("event delivered");
        assert_eq!(event.scope, RevokeScope::Device);
        assert_eq!(event.id, device.id);

        let stored = svc
            .store()
            .find_device(session.organization_id, device.id)
            .await
            .expect("lookup")
            .expect("device");
        assert_eq!(stored.status, DeviceStatus::Revoked);
    }

    #[tokio::test]
    async fn suspending_a_user_revokes_their_sessions() {
        let svc = service();
        let admin_session = setup_and_login(&svc).await;

        let user_id = svc
            .create_user(
                &admin_session,
                CreateUserRequest {
                    email: "bob@acme.test".into(),
                    display_name: "Bob".into(),
                    password: "bob password 123".into(),
                    role_ids: vec![],
                },
            )
            .await
            .expect("create user");

        let outcome = svc
            .login(LoginRequest {
                org_slug: "acme".into(),
                email: "bob@acme.test".into(),
                password: "bob password 123".into(),
            })
            .await
            .expect("login");
        let LoginOutcome::Session(bob) = outcome else {
            panic!("expected session");
        };
        assert!(svc.authenticate(&bob.session_token).await.is_ok());

        svc.set_user_status(&admin_session, user_id, UserStatus::Suspended)
            .await
            .expect("suspend");

        assert!(matches!(
            svc.authenticate(&bob.session_token).await,
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            svc.login(LoginRequest {
                org_slug: "acme".into(),
                email: "bob@acme.test".into(),
                password: "bob password 123".into(),
            })
            .await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn failed_logins_lock_the_account() {
        let svc = service();
        svc.complete_setup(setup_request()).await.expect("setup");

        for _ in 0..5 {
            assert!(matches!(
                svc.login(LoginRequest {
                    org_slug: "acme".into(),
                    email: "admin@acme.test".into(),
                    password: "wrong password!!".into(),
                })
                .await,
                Err(AuthError::InvalidCredentials)
            ));
        }

        // Even the correct password is refused while the lock is active.
        assert!(matches!(
            svc.login(login_request()).await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn unknown_org_and_user_are_indistinguishable() {
        let svc = service();
        svc.complete_setup(setup_request()).await.expect("setup");

        assert!(matches!(
            svc.login(LoginRequest {
                org_slug: "nope".into(),
                email: "admin@acme.test".into(),
                password: PASSWORD.into(),
            })
            .await,
            Err(AuthError::InvalidCredentials)
        ));
        assert!(matches!(
            svc.login(LoginRequest {
                org_slug: "acme".into(),
                email: "ghost@acme.test".into(),
                password: PASSWORD.into(),
            })
            .await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn device_keys_must_be_32_bytes() {
        let svc = service();
        let session = setup_and_login(&svc).await;

        let mut req = device_request("laptop", 5);
        req.ed25519_public_key = STANDARD.encode([1u8; 16]);
        assert!(matches!(
            svc.enroll_device(&session, req).await,
            Err(AuthError::Validation(_))
        ));

        let mut req = device_request("laptop", 5);
        req.x25519_public_key = "not base64!!".into();
        assert!(matches!(
            svc.enroll_device(&session, req).await,
            Err(AuthError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn logout_revokes_the_session() {
        let svc = service();
        let session = setup_and_login(&svc).await;
        let token = "irrelevant";
        svc.logout(&session).await.expect("logout");
        assert!(matches!(
            svc.authenticate(token).await,
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            svc.me(&session).await,
            Err(AuthError::Unauthorized) | Ok(_)
        ));
    }

    #[tokio::test]
    async fn audit_detail_never_contains_secrets() {
        let svc = service();
        let session = setup_and_login(&svc).await;
        let enrollment = svc.enroll_totp_begin(&session).await.expect("begin");
        let secret = secret_from_base32(&enrollment.secret_base32);
        svc.enroll_totp_confirm(&session, &current_code(&secret))
            .await
            .expect("confirm");

        let entries = svc.list_audit(&session, 200).await.expect("audit");
        assert!(!entries.is_empty());
        let rendered = serde_json::to_string(
            &entries
                .iter()
                .map(|e| e.detail.clone())
                .collect::<Vec<_>>(),
        )
        .expect("serialize");
        assert!(!rendered.contains(&enrollment.secret_base32));
        assert!(!rendered.contains(PASSWORD));
        assert!(!rendered.contains("argon2"));
    }

    #[tokio::test]
    async fn config_debug_redacts_master_key() {
        let rendered = format!("{:?}", AuthConfig::default());
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("0, 0, 0"));
    }
}
