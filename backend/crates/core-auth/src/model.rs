//! Domain model mirroring the PostgreSQL schema in `backend/migrations`.
//!
//! Enum `as_str`/`parse` values match the SQL `CHECK` constraints exactly.
//! Structs holding secrets implement `Debug` manually so hashes, ciphertexts
//! and nonces never reach logs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::trust::TrustLevel;

macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident { $( $variant:ident => $value:literal ),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "lowercase")]
        pub enum $name {
            $( $variant ),+
        }

        impl $name {
            /// SQL `CHECK` value for this variant.
            pub fn as_str(&self) -> &'static str {
                match self {
                    $( Self::$variant => $value ),+
                }
            }

            /// Parses a SQL `CHECK` value; unknown input yields `None`.
            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $( $value => Some(Self::$variant), )+
                    _ => None,
                }
            }
        }
    };
}

string_enum! {
    pub enum UserStatus { Active => "active", Suspended => "suspended" }
}

string_enum! {
    pub enum DeviceStatus { Pending => "pending", Approved => "approved", Revoked => "revoked" }
}

string_enum! {
    pub enum Protocol { Tcp => "tcp", Udp => "udp", Http => "http", Https => "https" }
}

string_enum! {
    pub enum VpnSessionStatus { Active => "active", Revoked => "revoked", Expired => "expired" }
}

string_enum! {
    pub enum AuditOutcome { Success => "success", Denied => "denied", Error => "error" }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub email: String,
    pub display_name: String,
    /// Never serialized: the PHC hash must not leave the process. Deserialization
    /// stays enabled for row mapping and test fixtures.
    #[serde(skip_serializing, default)]
    pub password_hash: String,
    pub status: UserStatus,
    pub is_org_admin: bool,
    pub failed_login_attempts: u32,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("organization_id", &self.organization_id)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("password_hash", &"<redacted>")
            .field("status", &self.status)
            .field("is_org_admin", &self.is_org_admin)
            .field("failed_login_attempts", &self.failed_login_attempts)
            .field("locked_until", &self.locked_until)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TotpCredential {
    pub user_id: Uuid,
    /// Never serialized: sealed TOTP secret material stays server-side.
    #[serde(skip_serializing, default)]
    pub secret_ciphertext: Vec<u8>,
    /// Never serialized: the AEAD nonce is secret-adjacent material.
    #[serde(skip_serializing, default)]
    pub secret_nonce: Vec<u8>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub last_used_step: Option<i64>,
}

impl std::fmt::Debug for TotpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpCredential")
            .field("user_id", &self.user_id)
            .field("secret_ciphertext", &"<redacted>")
            .field("secret_nonce", &"<redacted>")
            .field("confirmed_at", &self.confirmed_at)
            .field("last_used_step", &self.last_used_step)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub token_hash: Vec<u8>,
    pub trust_level: TrustLevel,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaChallenge {
    pub id: String,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Role {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub description: String,
    pub is_system: bool,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permission {
    pub code: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleGrant {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub role_id: Uuid,
    pub granted_by: Option<Uuid>,
    pub granted_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub ed25519_public_key: Vec<u8>,
    pub x25519_public_key: Vec<u8>,
    pub status: DeviceStatus,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceTarget {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub required_permission: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnSession {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub service_target_id: Uuid,
    pub grant_token_hash: Vec<u8>,
    pub status: VpnSessionStatus,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub organization_id: Option<Uuid>,
    pub actor_user_id: Option<Uuid>,
    pub action: String,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_status_roundtrip() {
        for v in [UserStatus::Active, UserStatus::Suspended] {
            assert_eq!(UserStatus::parse(v.as_str()), Some(v));
        }
        assert_eq!(UserStatus::parse("deleted"), None);
    }

    #[test]
    fn device_status_roundtrip() {
        for v in [
            DeviceStatus::Pending,
            DeviceStatus::Approved,
            DeviceStatus::Revoked,
        ] {
            assert_eq!(DeviceStatus::parse(v.as_str()), Some(v));
        }
        assert_eq!(DeviceStatus::parse("unknown"), None);
    }

    #[test]
    fn protocol_roundtrip() {
        for v in [Protocol::Tcp, Protocol::Udp, Protocol::Http, Protocol::Https] {
            assert_eq!(Protocol::parse(v.as_str()), Some(v));
        }
        assert_eq!(Protocol::parse("sctp"), None);
    }

    #[test]
    fn vpn_session_status_roundtrip() {
        for v in [
            VpnSessionStatus::Active,
            VpnSessionStatus::Revoked,
            VpnSessionStatus::Expired,
        ] {
            assert_eq!(VpnSessionStatus::parse(v.as_str()), Some(v));
        }
        assert_eq!(VpnSessionStatus::parse("pending"), None);
    }

    #[test]
    fn audit_outcome_roundtrip() {
        for v in [
            AuditOutcome::Success,
            AuditOutcome::Denied,
            AuditOutcome::Error,
        ] {
            assert_eq!(AuditOutcome::parse(v.as_str()), Some(v));
        }
        assert_eq!(AuditOutcome::parse("ok"), None);
    }

    #[test]
    fn sql_check_values_are_exact() {
        assert_eq!(UserStatus::Active.as_str(), "active");
        assert_eq!(DeviceStatus::Pending.as_str(), "pending");
        assert_eq!(Protocol::Https.as_str(), "https");
        assert_eq!(VpnSessionStatus::Expired.as_str(), "expired");
        assert_eq!(AuditOutcome::Denied.as_str(), "denied");
    }

    fn sample_user() -> User {
        let now = Utc::now();
        User {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            email: "admin@example.test".into(),
            display_name: "Admin".into(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$SUPERSECRETHASH".into(),
            status: UserStatus::Active,
            is_org_admin: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn user_debug_redacts_password_hash() {
        let user = sample_user();
        let rendered = format!("{user:?}");
        assert!(!rendered.contains("SUPERSECRETHASH"));
        assert!(!rendered.contains("argon2id"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("admin@example.test"));
    }

    #[test]
    fn totp_credential_debug_redacts_secret_material() {
        let cred = TotpCredential {
            user_id: Uuid::new_v4(),
            secret_ciphertext: vec![0xde, 0xad, 0xbe, 0xef],
            secret_nonce: vec![0x01, 0x02, 0x03],
            confirmed_at: None,
            last_used_step: Some(42),
        };
        let rendered = format!("{cred:?}");
        assert!(!rendered.contains("173"), "ciphertext byte leaked");
        assert!(!rendered.contains("190"), "ciphertext byte leaked");
        assert!(!rendered.contains("239"), "ciphertext byte leaked");
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("42"));
    }

    #[test]
    fn structs_serialize() {
        let user = sample_user();
        let json = serde_json::to_string(&user).expect("serialize");
        assert!(json.contains("\"status\":\"active\""));
        let back: User = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.id, user.id);
        // `password_hash` is skipped on serialize, so it round-trips as the
        // serde default rather than the original hash.
        assert_eq!(back.password_hash, "");
    }

    #[test]
    fn user_serialization_omits_password_hash() {
        let user = sample_user();
        let json = serde_json::to_string(&user).expect("serialize");
        assert!(!json.contains("password_hash"), "field name leaked: {json}");
        assert!(!json.contains("SUPERSECRETHASH"), "hash value leaked: {json}");
        assert!(!json.contains("argon2id"), "hash value leaked: {json}");
    }

    #[test]
    fn totp_credential_serialization_omits_secret_material() {
        let cred = TotpCredential {
            user_id: Uuid::new_v4(),
            secret_ciphertext: vec![0xde, 0xad, 0xbe, 0xef],
            secret_nonce: vec![0x01, 0x02, 0x03],
            confirmed_at: None,
            last_used_step: Some(42),
        };
        let json = serde_json::to_string(&cred).expect("serialize");
        assert!(!json.contains("secret_ciphertext"), "field leaked: {json}");
        assert!(!json.contains("secret_nonce"), "field leaked: {json}");
        assert!(!json.contains("222"), "ciphertext byte leaked: {json}");
        assert!(!json.contains("239"), "ciphertext byte leaked: {json}");
        assert!(json.contains("\"last_used_step\":42"));

        // Deserialization still works (PgStore row mapping relies on it).
        let back: TotpCredential = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.user_id, cred.user_id);
        assert!(back.secret_ciphertext.is_empty());
        assert!(back.secret_nonce.is_empty());
    }
}
