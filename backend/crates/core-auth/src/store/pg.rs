//! PostgreSQL-backed `Store` (feature `postgres`).
//!
//! All statements use the runtime `sqlx::query` API with bound parameters so
//! the crate builds without a live database. Every tenant-scoped query filters
//! on `organization_id`.

use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::Row;
use uuid::Uuid;

use super::Store;
use crate::error::{AuthError, Result};
use crate::model::{
    AuditEntry, AuditOutcome, Device, DeviceStatus, MfaChallenge, Organization, Permission,
    Protocol, Role, RoleGrant, ServiceTarget, Session, TotpCredential, User, UserStatus, VpnSession,
    VpnSessionStatus,
};
use crate::trust::TrustLevel;

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await
            .map_err(|err| {
                // The connect error can embed the DSN (credentials); log it and
                // return a fixed classification.
                tracing::error!(error = %err, "database connect failed");
                AuthError::Internal("database connect failed".into())
            })?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Applies `backend/migrations`.
    ///
    /// The workspace `sqlx` dependency does not enable the `macros` feature, so
    /// the `migrate!` macro is unavailable; the runtime `Migrator` reads the
    /// same directory instead.
    pub async fn migrate(&self) -> Result<()> {
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../migrations"));
        let migrator = sqlx::migrate::Migrator::new(dir).await.map_err(|err| {
            tracing::error!(error = %err, "migration source failed");
            AuthError::Internal("migration source failed".into())
        })?;
        migrator.run(&self.pool).await.map_err(|err| {
            tracing::error!(error = %err, "migration failed");
            AuthError::Internal("migration failed".into())
        })
    }
}

fn internal(err: sqlx::Error) -> AuthError {
    // Keep the diagnostic in the log only; the error value carries a fixed
    // classification so SQL detail never reaches a caller or a response body.
    tracing::error!(error = %err, "database error");
    AuthError::Internal("database error".into())
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

/// True only for a unique violation on the single-row `setup_state` insert.
///
/// The statement touches nothing but `setup_state` (PK on `id`), so any
/// SQLSTATE `23505` raised by it means a concurrent setup already won. Checking
/// the SQLSTATE rather than the constraint name keeps this robust across driver
/// versions that may not populate the constraint field.
fn is_setup_state_conflict(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

fn org_from_row(row: &PgRow) -> Result<Organization> {
    Ok(Organization {
        id: row.try_get("id").map_err(internal)?,
        name: row.try_get("name").map_err(internal)?,
        slug: row.try_get("slug").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
    })
}

fn user_from_row(row: &PgRow) -> Result<User> {
    let status: String = row.try_get("status").map_err(internal)?;
    let attempts: i32 = row.try_get("failed_login_attempts").map_err(internal)?;
    Ok(User {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        email: row.try_get("email").map_err(internal)?,
        display_name: row.try_get("display_name").map_err(internal)?,
        password_hash: row.try_get("password_hash").map_err(internal)?,
        status: UserStatus::parse(&status)
            .ok_or_else(|| AuthError::Internal("unknown user status".into()))?,
        is_org_admin: row.try_get("is_org_admin").map_err(internal)?,
        failed_login_attempts: attempts.max(0) as u32,
        locked_until: row.try_get("locked_until").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
        updated_at: row.try_get("updated_at").map_err(internal)?,
    })
}

fn session_from_row(row: &PgRow) -> Result<Session> {
    let trust: String = row.try_get("trust_level").map_err(internal)?;
    Ok(Session {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        token_hash: row.try_get("token_hash").map_err(internal)?,
        trust_level: TrustLevel::parse(&trust)
            .ok_or_else(|| AuthError::Internal("unknown trust level".into()))?,
        created_at: row.try_get("created_at").map_err(internal)?,
        expires_at: row.try_get("expires_at").map_err(internal)?,
        revoked_at: row.try_get("revoked_at").map_err(internal)?,
    })
}

fn challenge_from_row(row: &PgRow) -> Result<MfaChallenge> {
    Ok(MfaChallenge {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
        expires_at: row.try_get("expires_at").map_err(internal)?,
        consumed_at: row.try_get("consumed_at").map_err(internal)?,
    })
}

fn grant_from_row(row: &PgRow) -> Result<RoleGrant> {
    Ok(RoleGrant {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        role_id: row.try_get("role_id").map_err(internal)?,
        granted_by: row.try_get("granted_by").map_err(internal)?,
        granted_at: row.try_get("granted_at").map_err(internal)?,
        revoked_at: row.try_get("revoked_at").map_err(internal)?,
    })
}

fn device_from_row(row: &PgRow) -> Result<Device> {
    let status: String = row.try_get("status").map_err(internal)?;
    Ok(Device {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        name: row.try_get("name").map_err(internal)?,
        ed25519_public_key: row.try_get("ed25519_public_key").map_err(internal)?,
        x25519_public_key: row.try_get("x25519_public_key").map_err(internal)?,
        status: DeviceStatus::parse(&status)
            .ok_or_else(|| AuthError::Internal("unknown device status".into()))?,
        approved_by: row.try_get("approved_by").map_err(internal)?,
        approved_at: row.try_get("approved_at").map_err(internal)?,
        revoked_at: row.try_get("revoked_at").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
    })
}

fn service_from_row(row: &PgRow) -> Result<ServiceTarget> {
    let protocol: String = row.try_get("protocol").map_err(internal)?;
    let port: i32 = row.try_get("port").map_err(internal)?;
    Ok(ServiceTarget {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        name: row.try_get("name").map_err(internal)?,
        protocol: Protocol::parse(&protocol)
            .ok_or_else(|| AuthError::Internal("unknown protocol".into()))?,
        host: row.try_get("host").map_err(internal)?,
        port: port.clamp(0, u16::MAX as i32) as u16,
        required_permission: row.try_get("required_permission").map_err(internal)?,
        enabled: row.try_get("enabled").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
    })
}

fn vpn_session_from_row(row: &PgRow) -> Result<VpnSession> {
    let status: String = row.try_get("status").map_err(internal)?;
    Ok(VpnSession {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        device_id: row.try_get("device_id").map_err(internal)?,
        service_target_id: row.try_get("service_target_id").map_err(internal)?,
        grant_token_hash: row.try_get("grant_token_hash").map_err(internal)?,
        status: VpnSessionStatus::parse(&status)
            .ok_or_else(|| AuthError::Internal("unknown vpn session status".into()))?,
        issued_at: row.try_get("issued_at").map_err(internal)?,
        expires_at: row.try_get("expires_at").map_err(internal)?,
        revoked_at: row.try_get("revoked_at").map_err(internal)?,
        revoke_reason: row.try_get("revoke_reason").map_err(internal)?,
    })
}

fn audit_from_row(row: &PgRow) -> Result<AuditEntry> {
    let outcome: String = row.try_get("outcome").map_err(internal)?;
    Ok(AuditEntry {
        id: row.try_get("id").map_err(internal)?,
        organization_id: row.try_get("organization_id").map_err(internal)?,
        actor_user_id: row.try_get("actor_user_id").map_err(internal)?,
        action: row.try_get("action").map_err(internal)?,
        target_kind: row.try_get("target_kind").map_err(internal)?,
        target_id: row.try_get("target_id").map_err(internal)?,
        outcome: AuditOutcome::parse(&outcome)
            .ok_or_else(|| AuthError::Internal("unknown audit outcome".into()))?,
        detail: row.try_get("detail").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
    })
}

#[async_trait::async_trait]
impl Store for PgStore {
    async fn setup_completed(&self) -> Result<bool> {
        let row = sqlx::query("SELECT EXISTS(SELECT 1 FROM setup_state) AS done")
            .fetch_one(&self.pool)
            .await
            .map_err(internal)?;
        row.try_get("done").map_err(internal)
    }

    async fn complete_setup(
        &self,
        org: &Organization,
        admin: &User,
        role: &Role,
        grants: &[RoleGrant],
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(internal)?;

        // Fast path: an already-completed setup must be reported as such before
        // any other constraint (e.g. a duplicate organization slug) can fire.
        let already: Option<bool> = sqlx::query_scalar("SELECT TRUE FROM setup_state LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
        if already.is_some() {
            return Err(AuthError::SetupCompleted);
        }

        // The organization row must exist before `setup_state` can reference it,
        // so it is inserted first; the transaction still makes the whole setup
        // single-winner because a losing `setup_state` insert rolls everything back.
        sqlx::query("INSERT INTO organizations (id, name, slug, created_at) VALUES ($1, $2, $3, $4)")
            .bind(org.id)
            .bind(&org.name)
            .bind(&org.slug)
            .bind(org.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if is_unique_violation(&err) {
                    AuthError::Conflict("organization slug already exists".into())
                } else {
                    internal(err)
                }
            })?;

        let winner = sqlx::query(
            "INSERT INTO setup_state (id, completed_at, organization_id) VALUES (TRUE, now(), $1)",
        )
        .bind(org.id)
        .execute(&mut *tx)
        .await;

        match winner {
            Ok(_) => {}
            Err(err) if is_setup_state_conflict(&err) => return Err(AuthError::SetupCompleted),
            Err(err) => return Err(internal(err)),
        }

        sqlx::query(
            "INSERT INTO users (id, organization_id, email, display_name, password_hash, status, \
             is_org_admin, failed_login_attempts, locked_until, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(admin.id)
        .bind(admin.organization_id)
        .bind(&admin.email)
        .bind(&admin.display_name)
        .bind(&admin.password_hash)
        .bind(admin.status.as_str())
        .bind(admin.is_org_admin)
        .bind(admin.failed_login_attempts as i32)
        .bind(admin.locked_until)
        .bind(admin.created_at)
        .bind(admin.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;

        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, description, is_system) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(role.id)
        .bind(role.organization_id)
        .bind(&role.name)
        .bind(&role.description)
        .bind(role.is_system)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;

        for code in &role.permissions {
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_id) \
                 SELECT $1, id FROM permissions WHERE code = $2",
            )
            .bind(role.id)
            .bind(code)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }

        for grant in grants {
            sqlx::query(
                "INSERT INTO role_grants (id, organization_id, user_id, role_id, granted_by, \
                 granted_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(grant.id)
            .bind(grant.organization_id)
            .bind(grant.user_id)
            .bind(grant.role_id)
            .bind(grant.granted_by)
            .bind(grant.granted_at)
            .bind(grant.revoked_at)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }

        tx.commit().await.map_err(internal)?;
        Ok(())
    }

    async fn find_org_by_slug(&self, slug: &str) -> Result<Option<Organization>> {
        let row = sqlx::query("SELECT id, name, slug, created_at FROM organizations WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(org_from_row).transpose()
    }

    async fn find_org(&self, id: Uuid) -> Result<Option<Organization>> {
        let row = sqlx::query("SELECT id, name, slug, created_at FROM organizations WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(org_from_row).transpose()
    }

    async fn find_user_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT * FROM users WHERE organization_id = $1 AND lower(email) = lower($2)",
        )
        .bind(org_id)
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.as_ref().map(user_from_row).transpose()
    }

    async fn find_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<User>> {
        let row = sqlx::query("SELECT * FROM users WHERE organization_id = $1 AND id = $2")
            .bind(org_id)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(user_from_row).transpose()
    }

    async fn list_users(&self, org_id: Uuid) -> Result<Vec<User>> {
        let rows = sqlx::query("SELECT * FROM users WHERE organization_id = $1 ORDER BY email")
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        rows.iter().map(user_from_row).collect()
    }

    async fn insert_user(&self, user: &User) -> Result<()> {
        sqlx::query(
            "INSERT INTO users (id, organization_id, email, display_name, password_hash, status, \
             is_org_admin, failed_login_attempts, locked_until, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(user.id)
        .bind(user.organization_id)
        .bind(&user.email)
        .bind(&user.display_name)
        .bind(&user.password_hash)
        .bind(user.status.as_str())
        .bind(user.is_org_admin)
        .bind(user.failed_login_attempts as i32)
        .bind(user.locked_until)
        .bind(user.created_at)
        .bind(user.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                AuthError::Conflict("user already exists".into())
            } else {
                internal(err)
            }
        })?;
        Ok(())
    }

    async fn update_user(&self, user: &User) -> Result<()> {
        let result = sqlx::query(
            "UPDATE users SET email = $3, display_name = $4, password_hash = $5, status = $6, \
             is_org_admin = $7, failed_login_attempts = $8, locked_until = $9, updated_at = $10 \
             WHERE organization_id = $1 AND id = $2",
        )
        .bind(user.organization_id)
        .bind(user.id)
        .bind(&user.email)
        .bind(&user.display_name)
        .bind(&user.password_hash)
        .bind(user.status.as_str())
        .bind(user.is_org_admin)
        .bind(user.failed_login_attempts as i32)
        .bind(user.locked_until)
        .bind(user.updated_at)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn get_totp(&self, user_id: Uuid) -> Result<Option<TotpCredential>> {
        let row = sqlx::query(
            "SELECT user_id, secret_ciphertext, secret_nonce, confirmed_at, last_used_step \
             FROM totp_credentials WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.map(|row| {
            Ok(TotpCredential {
                user_id: row.try_get("user_id").map_err(internal)?,
                secret_ciphertext: row.try_get("secret_ciphertext").map_err(internal)?,
                secret_nonce: row.try_get("secret_nonce").map_err(internal)?,
                confirmed_at: row.try_get("confirmed_at").map_err(internal)?,
                last_used_step: row.try_get("last_used_step").map_err(internal)?,
            })
        })
        .transpose()
    }

    async fn upsert_totp(&self, cred: &TotpCredential) -> Result<()> {
        sqlx::query(
            "INSERT INTO totp_credentials (user_id, secret_ciphertext, secret_nonce, confirmed_at, \
             last_used_step) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (user_id) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext, \
             secret_nonce = EXCLUDED.secret_nonce, confirmed_at = EXCLUDED.confirmed_at, \
             last_used_step = EXCLUDED.last_used_step",
        )
        .bind(cred.user_id)
        .bind(&cred.secret_ciphertext)
        .bind(&cred.secret_nonce)
        .bind(cred.confirmed_at)
        .bind(cred.last_used_step)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn consume_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE totp_credentials SET last_used_step = $2 \
             WHERE user_id = $1 AND (last_used_step IS NULL OR last_used_step < $2) \
             RETURNING user_id",
        )
        .bind(user_id)
        .bind(step)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(result.rows_affected() == 1)
    }

    async fn create_session(&self, session: &Session) -> Result<()> {
        sqlx::query(
            "INSERT INTO sessions (id, organization_id, user_id, token_hash, trust_level, \
             created_at, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(session.id)
        .bind(session.organization_id)
        .bind(session.user_id)
        .bind(&session.token_hash)
        .bind(session.trust_level.as_str())
        .bind(session.created_at)
        .bind(session.expires_at)
        .bind(session.revoked_at)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn find_session_by_hash(&self, token_hash: &[u8]) -> Result<Option<Session>> {
        let row = sqlx::query("SELECT * FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(session_from_row).transpose()
    }

    async fn revoke_session(&self, org_id: Uuid, session_id: Uuid) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE organization_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(org_id)
        .bind(session_id)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(result.rows_affected() == 1)
    }

    async fn revoke_sessions_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Uuid>> {
        let rows = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE organization_id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING id",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter()
            .map(|row| row.try_get::<Uuid, _>("id").map_err(internal))
            .collect()
    }

    async fn create_challenge(&self, challenge: &MfaChallenge) -> Result<()> {
        sqlx::query(
            "INSERT INTO mfa_challenges (id, organization_id, user_id, created_at, expires_at, \
             consumed_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&challenge.id)
        .bind(challenge.organization_id)
        .bind(challenge.user_id)
        .bind(challenge.created_at)
        .bind(challenge.expires_at)
        .bind(challenge.consumed_at)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn take_challenge(&self, id: &str) -> Result<Option<MfaChallenge>> {
        let row = sqlx::query(
            "SELECT * FROM mfa_challenges \
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.as_ref().map(challenge_from_row).transpose()
    }

    async fn consume_challenge(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE mfa_challenges SET consumed_at = now() \
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(result.rows_affected() == 1)
    }

    async fn list_permissions(&self) -> Result<Vec<Permission>> {
        let rows = sqlx::query("SELECT code, description FROM permissions ORDER BY code")
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        rows.iter()
            .map(|row| {
                Ok(Permission {
                    code: row.try_get("code").map_err(internal)?,
                    description: row.try_get("description").map_err(internal)?,
                })
            })
            .collect()
    }

    async fn list_roles(&self, org_id: Uuid) -> Result<Vec<Role>> {
        let rows = sqlx::query(
            "SELECT id, organization_id, name, description, is_system FROM roles \
             WHERE organization_id = $1 ORDER BY name",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;

        let mut roles = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: Uuid = row.try_get("id").map_err(internal)?;
            let perms = sqlx::query(
                "SELECT p.code FROM role_permissions rp \
                 JOIN permissions p ON p.id = rp.permission_id \
                 WHERE rp.role_id = $1 ORDER BY p.code",
            )
            .bind(id)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
            roles.push(Role {
                id,
                organization_id: row.try_get("organization_id").map_err(internal)?,
                name: row.try_get("name").map_err(internal)?,
                description: row.try_get("description").map_err(internal)?,
                is_system: row.try_get("is_system").map_err(internal)?,
                permissions: perms
                    .iter()
                    .map(|p| p.try_get::<String, _>("code").map_err(internal))
                    .collect::<Result<Vec<_>>>()?,
            });
        }
        Ok(roles)
    }

    async fn find_role(&self, org_id: Uuid, role_id: Uuid) -> Result<Option<Role>> {
        let row = sqlx::query(
            "SELECT id, organization_id, name, description, is_system FROM roles \
             WHERE organization_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(role_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let perms = sqlx::query(
            "SELECT p.code FROM role_permissions rp \
             JOIN permissions p ON p.id = rp.permission_id \
             WHERE rp.role_id = $1 ORDER BY p.code",
        )
        .bind(role_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;

        Ok(Some(Role {
            id: role_id,
            organization_id: row.try_get("organization_id").map_err(internal)?,
            name: row.try_get("name").map_err(internal)?,
            description: row.try_get("description").map_err(internal)?,
            is_system: row.try_get("is_system").map_err(internal)?,
            permissions: perms
                .iter()
                .map(|p| p.try_get::<String, _>("code").map_err(internal))
                .collect::<Result<Vec<_>>>()?,
        }))
    }

    async fn insert_role(&self, role: &Role) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, description, is_system) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(role.id)
        .bind(role.organization_id)
        .bind(&role.name)
        .bind(&role.description)
        .bind(role.is_system)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                AuthError::Conflict("role name already exists".into())
            } else {
                internal(err)
            }
        })?;

        for code in &role.permissions {
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_id) \
                 SELECT $1, id FROM permissions WHERE code = $2",
            )
            .bind(role.id)
            .bind(code)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }

        tx.commit().await.map_err(internal)?;
        Ok(())
    }

    async fn set_role_permissions(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        perms: &[String],
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(internal)?;

        let exists = sqlx::query("SELECT 1 FROM roles WHERE organization_id = $1 AND id = $2")
            .bind(org_id)
            .bind(role_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
        if exists.is_none() {
            return Err(AuthError::NotFound);
        }

        sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;

        for code in perms {
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_id) \
                 SELECT $1, id FROM permissions WHERE code = $2",
            )
            .bind(role_id)
            .bind(code)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }

        tx.commit().await.map_err(internal)?;
        Ok(())
    }

    async fn permissions_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "SELECT DISTINCT p.code FROM role_grants g \
             JOIN role_permissions rp ON rp.role_id = g.role_id \
             JOIN permissions p ON p.id = rp.permission_id \
             WHERE g.organization_id = $1 AND g.user_id = $2 AND g.revoked_at IS NULL \
             ORDER BY p.code",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter()
            .map(|row| row.try_get::<String, _>("code").map_err(internal))
            .collect()
    }

    async fn insert_grant(&self, grant: &RoleGrant) -> Result<()> {
        sqlx::query(
            "INSERT INTO role_grants (id, organization_id, user_id, role_id, granted_by, \
             granted_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(grant.id)
        .bind(grant.organization_id)
        .bind(grant.user_id)
        .bind(grant.role_id)
        .bind(grant.granted_by)
        .bind(grant.granted_at)
        .bind(grant.revoked_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                AuthError::Conflict("role already granted".into())
            } else {
                internal(err)
            }
        })?;
        Ok(())
    }

    async fn list_grants(&self, org_id: Uuid, user_id: Option<Uuid>) -> Result<Vec<RoleGrant>> {
        let rows = sqlx::query(
            "SELECT * FROM role_grants WHERE organization_id = $1 \
             AND ($2::uuid IS NULL OR user_id = $2) ORDER BY granted_at",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter().map(grant_from_row).collect()
    }

    async fn revoke_grant(&self, org_id: Uuid, grant_id: Uuid) -> Result<Option<RoleGrant>> {
        let row = sqlx::query(
            "UPDATE role_grants SET revoked_at = now() \
             WHERE organization_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING *",
        )
        .bind(org_id)
        .bind(grant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.as_ref().map(grant_from_row).transpose()
    }

    async fn insert_device(&self, device: &Device) -> Result<()> {
        sqlx::query(
            "INSERT INTO devices (id, organization_id, user_id, name, ed25519_public_key, \
             x25519_public_key, status, approved_by, approved_at, revoked_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(device.id)
        .bind(device.organization_id)
        .bind(device.user_id)
        .bind(&device.name)
        .bind(&device.ed25519_public_key)
        .bind(&device.x25519_public_key)
        .bind(device.status.as_str())
        .bind(device.approved_by)
        .bind(device.approved_at)
        .bind(device.revoked_at)
        .bind(device.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                AuthError::Conflict("device key already enrolled".into())
            } else {
                internal(err)
            }
        })?;
        Ok(())
    }

    async fn find_device(&self, org_id: Uuid, device_id: Uuid) -> Result<Option<Device>> {
        let row = sqlx::query("SELECT * FROM devices WHERE organization_id = $1 AND id = $2")
            .bind(org_id)
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(device_from_row).transpose()
    }

    async fn list_devices(&self, org_id: Uuid, user_id: Option<Uuid>) -> Result<Vec<Device>> {
        let rows = sqlx::query(
            "SELECT * FROM devices WHERE organization_id = $1 \
             AND ($2::uuid IS NULL OR user_id = $2) ORDER BY created_at",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter().map(device_from_row).collect()
    }

    async fn update_device(&self, device: &Device) -> Result<()> {
        let result = sqlx::query(
            "UPDATE devices SET name = $3, status = $4, approved_by = $5, approved_at = $6, \
             revoked_at = $7 WHERE organization_id = $1 AND id = $2",
        )
        .bind(device.organization_id)
        .bind(device.id)
        .bind(&device.name)
        .bind(device.status.as_str())
        .bind(device.approved_by)
        .bind(device.approved_at)
        .bind(device.revoked_at)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    async fn insert_service(&self, service: &ServiceTarget) -> Result<()> {
        sqlx::query(
            "INSERT INTO service_targets (id, organization_id, name, protocol, host, port, \
             required_permission, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(service.id)
        .bind(service.organization_id)
        .bind(&service.name)
        .bind(service.protocol.as_str())
        .bind(&service.host)
        .bind(service.port as i32)
        .bind(&service.required_permission)
        .bind(service.enabled)
        .bind(service.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                AuthError::Conflict("service name already exists".into())
            } else {
                internal(err)
            }
        })?;
        Ok(())
    }

    async fn find_service(&self, org_id: Uuid, service_id: Uuid) -> Result<Option<ServiceTarget>> {
        let row =
            sqlx::query("SELECT * FROM service_targets WHERE organization_id = $1 AND id = $2")
                .bind(org_id)
                .bind(service_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?;
        row.as_ref().map(service_from_row).transpose()
    }

    async fn list_services(&self, org_id: Uuid) -> Result<Vec<ServiceTarget>> {
        let rows =
            sqlx::query("SELECT * FROM service_targets WHERE organization_id = $1 ORDER BY name")
                .bind(org_id)
                .fetch_all(&self.pool)
                .await
                .map_err(internal)?;
        rows.iter().map(service_from_row).collect()
    }

    async fn insert_vpn_session(&self, session: &VpnSession) -> Result<()> {
        sqlx::query(
            "INSERT INTO vpn_sessions (id, organization_id, user_id, device_id, service_target_id, \
             grant_token_hash, status, issued_at, expires_at, revoked_at, revoke_reason) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(session.id)
        .bind(session.organization_id)
        .bind(session.user_id)
        .bind(session.device_id)
        .bind(session.service_target_id)
        .bind(&session.grant_token_hash)
        .bind(session.status.as_str())
        .bind(session.issued_at)
        .bind(session.expires_at)
        .bind(session.revoked_at)
        .bind(&session.revoke_reason)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn find_vpn_session_by_grant_hash(&self, hash: &[u8]) -> Result<Option<VpnSession>> {
        let row = sqlx::query("SELECT * FROM vpn_sessions WHERE grant_token_hash = $1")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(vpn_session_from_row).transpose()
    }

    async fn revoke_vpn_session(&self, org_id: Uuid, id: Uuid, reason: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE vpn_sessions SET status = 'revoked', revoked_at = now(), revoke_reason = $3 \
             WHERE organization_id = $1 AND id = $2 AND status = 'active'",
        )
        .bind(org_id)
        .bind(id)
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(result.rows_affected() == 1)
    }

    async fn revoke_vpn_sessions_for_device(
        &self,
        org_id: Uuid,
        device_id: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>> {
        let rows = sqlx::query(
            "UPDATE vpn_sessions SET status = 'revoked', revoked_at = now(), revoke_reason = $3 \
             WHERE organization_id = $1 AND device_id = $2 AND status = 'active' RETURNING id",
        )
        .bind(org_id)
        .bind(device_id)
        .bind(reason)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter()
            .map(|row| row.try_get::<Uuid, _>("id").map_err(internal))
            .collect()
    }

    async fn revoke_vpn_sessions_for_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>> {
        let rows = sqlx::query(
            "UPDATE vpn_sessions SET status = 'revoked', revoked_at = now(), revoke_reason = $3 \
             WHERE organization_id = $1 AND user_id = $2 AND status = 'active' RETURNING id",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(reason)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter()
            .map(|row| row.try_get::<Uuid, _>("id").map_err(internal))
            .collect()
    }

    async fn append_audit(&self, entry: &AuditEntry) -> Result<()> {
        // `audit_logs.organization_id` is NOT NULL: every audit record is
        // tenant-scoped. Reject a missing tenant here instead of surfacing a
        // raw constraint violation.
        let organization_id = entry
            .organization_id
            .ok_or_else(|| AuthError::Internal("audit entry missing organization".into()))?;
        sqlx::query(
            "INSERT INTO audit_logs (organization_id, actor_user_id, action, target_kind, \
             target_id, outcome, detail, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(organization_id)
        .bind(entry.actor_user_id)
        .bind(&entry.action)
        .bind(&entry.target_kind)
        .bind(&entry.target_id)
        .bind(entry.outcome.as_str())
        .bind(sqlx::types::Json(entry.detail.clone()))
        .bind(entry.created_at)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn list_audit(&self, org_id: Uuid, limit: i64) -> Result<Vec<AuditEntry>> {
        let rows = sqlx::query(
            "SELECT * FROM audit_logs WHERE organization_id = $1 \
             ORDER BY created_at DESC, id DESC LIMIT $2",
        )
        .bind(org_id)
        .bind(limit.clamp(0, 1000))
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        rows.iter().map(audit_from_row).collect()
    }
}

/// Round-trip against a real PostgreSQL 17 instance.
///
/// The dev database was migrated with `psql`, so it has no `_sqlx_migrations`
/// ledger and `migrate()` would collide with the existing tables. The test
/// therefore provisions a throwaway database from `$DATABASE_URL` credentials,
/// migrates it from scratch and drops it afterwards.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::UserStatus;
    use crate::rbac;
    use chrono::Utc;

    fn scratch_url(base: &str, name: &str) -> (String, String) {
        let (prefix, _) = base.rsplit_once('/').expect("database url has a path");
        (format!("{prefix}/postgres"), format!("{prefix}/{name}"))
    }

    #[tokio::test]
    #[ignore = "requires a live PostgreSQL 17 instance ($DATABASE_URL)"]
    async fn pg_store_roundtrip() {
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let name = format!("cryptic_pgtest_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (admin_url, scratch) = scratch_url(&base, &name);

        let admin = PgStore::connect(&admin_url).await.expect("admin connect");
        sqlx::query(&format!("CREATE DATABASE \"{name}\""))
            .execute(admin.pool())
            .await
            .expect("create scratch database");

        let store = PgStore::connect(&scratch).await.expect("scratch connect");
        store.migrate().await.expect("migrate");

        let now = Utc::now();
        let org = Organization {
            id: Uuid::new_v4(),
            name: "Acme".into(),
            slug: "acme".into(),
            created_at: now,
        };
        let admin_user = User {
            id: Uuid::new_v4(),
            organization_id: org.id,
            email: "admin@acme.test".into(),
            display_name: "Admin".into(),
            password_hash: crate::crypto::hash_password("correct horse battery staple")
                .expect("hash"),
            status: UserStatus::Active,
            is_org_admin: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        let role = Role {
            id: Uuid::new_v4(),
            organization_id: org.id,
            name: "Owner".into(),
            description: "System owner".into(),
            is_system: true,
            permissions: rbac::ALL.iter().map(|p| (*p).to_string()).collect(),
        };
        let grant = RoleGrant {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            role_id: role.id,
            granted_by: None,
            granted_at: now,
            revoked_at: None,
        };

        store
            .complete_setup(&org, &admin_user, &role, &[grant])
            .await
            .expect("first setup wins");
        assert!(store.setup_completed().await.expect("status"));

        let found = store
            .find_user_by_email(org.id, "ADMIN@acme.test")
            .await
            .expect("lookup")
            .expect("user exists");
        assert!(crate::crypto::verify_password(
            &found.password_hash,
            "correct horse battery staple"
        )
        .expect("verify"));

        let perms = store
            .permissions_for_user(org.id, admin_user.id)
            .await
            .expect("permissions");
        assert_eq!(perms.len(), rbac::ALL.len());

        let err = store
            .complete_setup(&org, &admin_user, &role, &[])
            .await
            .expect_err("second setup rejected");
        assert!(matches!(err, AuthError::SetupCompleted));

        // --- TOTP compare-and-set -------------------------------------------
        let (ciphertext, nonce) =
            crate::crypto::seal_secret(&[0u8; 32], &[7u8; 20]).expect("seal");
        let cred = TotpCredential {
            user_id: admin_user.id,
            secret_ciphertext: ciphertext,
            secret_nonce: nonce,
            confirmed_at: Some(now),
            last_used_step: None,
        };
        store.upsert_totp(&cred).await.expect("upsert totp");
        assert!(store.consume_totp_step(admin_user.id, 100).await.expect("cas"));
        assert!(!store.consume_totp_step(admin_user.id, 100).await.expect("replay"));
        assert!(!store.consume_totp_step(admin_user.id, 99).await.expect("older"));
        assert!(store.consume_totp_step(admin_user.id, 101).await.expect("newer"));
        let stored = store
            .get_totp(admin_user.id)
            .await
            .expect("get totp")
            .expect("totp exists");
        assert_eq!(stored.last_used_step, Some(101));

        // --- sessions --------------------------------------------------------
        let token_hash = crate::crypto::hash_token("session-token");
        let session = Session {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            token_hash: token_hash.clone(),
            trust_level: TrustLevel::Green,
            created_at: now,
            expires_at: now + chrono::Duration::hours(8),
            revoked_at: None,
        };
        store.create_session(&session).await.expect("create session");
        let found_session = store
            .find_session_by_hash(&token_hash)
            .await
            .expect("find session")
            .expect("session exists");
        assert_eq!(found_session.id, session.id);
        assert_eq!(found_session.trust_level, TrustLevel::Green);
        assert!(store
            .revoke_session(org.id, session.id)
            .await
            .expect("revoke session"));
        assert!(!store
            .revoke_session(org.id, session.id)
            .await
            .expect("already revoked"));

        // --- MFA challenges --------------------------------------------------
        let challenge = MfaChallenge {
            id: crate::crypto::random_token(),
            organization_id: org.id,
            user_id: admin_user.id,
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            consumed_at: None,
        };
        store.create_challenge(&challenge).await.expect("challenge");
        assert!(store
            .take_challenge(&challenge.id)
            .await
            .expect("take")
            .is_some());
        assert!(store
            .consume_challenge(&challenge.id)
            .await
            .expect("consume"));
        assert!(!store
            .consume_challenge(&challenge.id)
            .await
            .expect("replay"));
        assert!(store
            .take_challenge(&challenge.id)
            .await
            .expect("take consumed")
            .is_none());

        // --- roles and grants ------------------------------------------------
        let custom = Role {
            id: Uuid::new_v4(),
            organization_id: org.id,
            name: "Auditor".into(),
            description: "Read only".into(),
            is_system: false,
            permissions: Vec::new(),
        };
        store.insert_role(&custom).await.expect("insert role");
        store
            .set_role_permissions(org.id, custom.id, &[rbac::AUDIT_READ.to_string()])
            .await
            .expect("set permissions");
        let reloaded = store
            .find_role(org.id, custom.id)
            .await
            .expect("find role")
            .expect("role exists");
        assert_eq!(reloaded.permissions, vec![rbac::AUDIT_READ.to_string()]);
        assert_eq!(store.list_roles(org.id).await.expect("list roles").len(), 2);

        let extra_grant = RoleGrant {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            role_id: custom.id,
            granted_by: Some(admin_user.id),
            granted_at: now,
            revoked_at: None,
        };
        store.insert_grant(&extra_grant).await.expect("insert grant");
        assert_eq!(
            store
                .list_grants(org.id, Some(admin_user.id))
                .await
                .expect("list grants")
                .len(),
            2
        );
        assert_eq!(
            store
                .list_grants(org.id, None)
                .await
                .expect("list all grants")
                .len(),
            2
        );
        let revoked = store
            .revoke_grant(org.id, extra_grant.id)
            .await
            .expect("revoke grant")
            .expect("grant existed");
        assert_eq!(revoked.id, extra_grant.id);
        assert!(store
            .revoke_grant(org.id, extra_grant.id)
            .await
            .expect("revoke twice")
            .is_none());

        // --- devices, services, VPN sessions ---------------------------------
        let device = Device {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            name: "laptop".into(),
            ed25519_public_key: vec![1u8; 32],
            x25519_public_key: vec![2u8; 32],
            status: DeviceStatus::Pending,
            approved_by: None,
            approved_at: None,
            revoked_at: None,
            created_at: now,
        };
        store.insert_device(&device).await.expect("insert device");
        let mut approved = store
            .find_device(org.id, device.id)
            .await
            .expect("find device")
            .expect("device exists");
        assert_eq!(approved.status, DeviceStatus::Pending);
        approved.status = DeviceStatus::Approved;
        approved.approved_by = Some(admin_user.id);
        approved.approved_at = Some(now);
        store.update_device(&approved).await.expect("update device");
        assert_eq!(
            store
                .list_devices(org.id, Some(admin_user.id))
                .await
                .expect("list devices")
                .len(),
            1
        );

        let target = ServiceTarget {
            id: Uuid::new_v4(),
            organization_id: org.id,
            name: "postgres".into(),
            protocol: Protocol::Tcp,
            host: "10.0.0.5".into(),
            port: 5432,
            required_permission: rbac::SERVICES_CONNECT.into(),
            enabled: true,
            created_at: now,
        };
        store.insert_service(&target).await.expect("insert service");
        assert_eq!(
            store
                .find_service(org.id, target.id)
                .await
                .expect("find service")
                .expect("service exists")
                .port,
            5432
        );
        assert_eq!(store.list_services(org.id).await.expect("list").len(), 1);

        let grant_hash = crate::crypto::hash_token("grant-token");
        let vpn = VpnSession {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            device_id: device.id,
            service_target_id: target.id,
            grant_token_hash: grant_hash.clone(),
            status: VpnSessionStatus::Active,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(60),
            revoked_at: None,
            revoke_reason: None,
        };
        store.insert_vpn_session(&vpn).await.expect("insert vpn");
        assert_eq!(
            store
                .find_vpn_session_by_grant_hash(&grant_hash)
                .await
                .expect("find vpn")
                .expect("vpn exists")
                .id,
            vpn.id
        );
        assert_eq!(
            store
                .revoke_vpn_sessions_for_device(org.id, device.id, "device revoked")
                .await
                .expect("revoke by device"),
            vec![vpn.id]
        );
        assert!(!store
            .revoke_vpn_session(org.id, vpn.id, "already revoked")
            .await
            .expect("revoke vpn"));

        // --- audit -----------------------------------------------------------
        let entry = AuditEntry {
            id: 0,
            organization_id: Some(org.id),
            actor_user_id: Some(admin_user.id),
            action: "setup.complete".into(),
            target_kind: Some("organization".into()),
            target_id: Some(org.id.to_string()),
            outcome: AuditOutcome::Success,
            detail: serde_json::json!({ "slug": "acme" }),
            created_at: now,
        };
        store.append_audit(&entry).await.expect("append audit");
        let audit = store.list_audit(org.id, 10).await.expect("list audit");
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "setup.complete");
        assert_eq!(audit[0].detail["slug"], "acme");

        // --- tenant isolation ------------------------------------------------
        let other_org = Uuid::new_v4();
        assert!(store
            .find_device(other_org, device.id)
            .await
            .expect("cross tenant device")
            .is_none());
        assert!(store
            .find_user(other_org, admin_user.id)
            .await
            .expect("cross tenant user")
            .is_none());
        assert!(store
            .permissions_for_user(other_org, admin_user.id)
            .await
            .expect("cross tenant perms")
            .is_empty());

        // --- remaining lookups -----------------------------------------------
        assert_eq!(
            store
                .find_org_by_slug("acme")
                .await
                .expect("find org by slug")
                .expect("org exists")
                .id,
            org.id
        );
        assert!(store
            .find_org_by_slug("ACME")
            .await
            .expect("case sensitive slug")
            .is_none());
        assert_eq!(
            store
                .find_org(org.id)
                .await
                .expect("find org")
                .expect("org exists")
                .slug,
            "acme"
        );
        assert_eq!(store.list_users(org.id).await.expect("list users").len(), 1);
        assert_eq!(
            store.list_permissions().await.expect("list permissions").len(),
            rbac::ALL.len()
        );
        assert_eq!(
            store
                .list_devices(org.id, None)
                .await
                .expect("list all devices")
                .len(),
            1
        );

        // --- bulk revocation --------------------------------------------------
        let second_session = Session {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            token_hash: crate::crypto::hash_token("second-session"),
            trust_level: TrustLevel::Yellow,
            created_at: now,
            expires_at: now + chrono::Duration::hours(8),
            revoked_at: None,
        };
        store
            .create_session(&second_session)
            .await
            .expect("second session");
        assert_eq!(
            store
                .revoke_sessions_for_user(org.id, admin_user.id)
                .await
                .expect("revoke user sessions"),
            vec![second_session.id]
        );

        let second_vpn = VpnSession {
            id: Uuid::new_v4(),
            organization_id: org.id,
            user_id: admin_user.id,
            device_id: device.id,
            service_target_id: target.id,
            grant_token_hash: crate::crypto::hash_token("second-grant"),
            status: VpnSessionStatus::Active,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(60),
            revoked_at: None,
            revoke_reason: None,
        };
        store
            .insert_vpn_session(&second_vpn)
            .await
            .expect("second vpn");
        assert_eq!(
            store
                .revoke_vpn_sessions_for_user(org.id, admin_user.id, "user suspended")
                .await
                .expect("revoke by user"),
            vec![second_vpn.id]
        );

        drop(store);
        sqlx::query(&format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"))
            .execute(admin.pool())
            .await
            .expect("drop scratch database");
    }
}
