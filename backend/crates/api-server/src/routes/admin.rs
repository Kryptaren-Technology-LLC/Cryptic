//! Administrative endpoints. Authorisation is enforced inside `AuthService`
//! (`require_permission`); handlers only translate.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use core_auth::service::{
    CreateRoleRequest, CreateServiceRequest, CreateUserRequest, ServiceView, UserView,
};
use core_auth::{AuditEntry, AuditOutcome, Permission, Role, UserStatus};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AuthRejection;
use crate::extract::{ApiJson, AuthSession};
use crate::state::AppState;

const DEFAULT_AUDIT_LIMIT: i64 = 50;

#[derive(Debug, Serialize)]
pub struct IdResponse {
    pub id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct ServiceListResponse {
    pub services: Vec<ServiceView>,
}

#[derive(Debug, Serialize)]
pub struct UserListResponse {
    pub users: Vec<AdminUserView>,
}

/// Contract-exact projection of `UserView` for the admin listing.
#[derive(Debug, Serialize)]
pub struct AdminUserView {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub status: UserStatus,
    pub is_org_admin: bool,
    pub trust_level: core_auth::TrustLevel,
    pub roles: Vec<String>,
}

impl From<UserView> for AdminUserView {
    fn from(view: UserView) -> Self {
        Self {
            id: view.id,
            email: view.email,
            display_name: view.display_name,
            status: view.status,
            is_org_admin: view.is_org_admin,
            trust_level: view.trust_level,
            roles: view.roles,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RoleListResponse {
    pub roles: Vec<RoleView>,
}

#[derive(Debug, Serialize)]
pub struct RoleView {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub is_system: bool,
    pub permissions: Vec<String>,
}

impl From<Role> for RoleView {
    fn from(role: Role) -> Self {
        Self {
            id: role.id,
            name: role.name,
            description: role.description,
            is_system: role.is_system,
            permissions: role.permissions,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PermissionListResponse {
    pub permissions: Vec<Permission>,
}

#[derive(Debug, Serialize)]
pub struct AuditLogView {
    pub id: i64,
    pub action: String,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub actor_user_id: Option<Uuid>,
}

impl From<AuditEntry> for AuditLogView {
    fn from(entry: AuditEntry) -> Self {
        Self {
            id: entry.id,
            action: entry.action,
            target_kind: entry.target_kind,
            target_id: entry.target_id,
            outcome: entry.outcome,
            detail: entry.detail,
            created_at: entry.created_at,
            actor_user_id: entry.actor_user_id,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AuditLogResponse {
    pub logs: Vec<AuditLogView>,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct RolePermissionsRequest {
    pub permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct GrantRequest {
    pub user_id: Uuid,
    pub role_id: Uuid,
}

// ------------------------------------------------------------------ devices

pub async fn approve_device(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(device_id): Path<Uuid>,
) -> Result<StatusCode, AuthRejection> {
    state.auth.approve_device(&session, device_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_device(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(device_id): Path<Uuid>,
) -> Result<StatusCode, AuthRejection> {
    state.auth.revoke_device(&session, device_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------- services

pub async fn list_services(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<ServiceListResponse>, AuthRejection> {
    let services = state.auth.list_services(&session).await?;
    Ok(Json(ServiceListResponse { services }))
}

pub async fn create_service(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(req): ApiJson<CreateServiceRequest>,
) -> Result<(StatusCode, Json<IdResponse>), AuthRejection> {
    let id = state.auth.create_service(&session, req).await?;
    Ok((StatusCode::CREATED, Json(IdResponse { id })))
}

// -------------------------------------------------------------------- users

pub async fn list_users(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<UserListResponse>, AuthRejection> {
    let users = state
        .auth
        .list_users(&session)
        .await?
        .into_iter()
        .map(AdminUserView::from)
        .collect();
    Ok(Json(UserListResponse { users }))
}

pub async fn create_user(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(req): ApiJson<CreateUserRequest>,
) -> Result<(StatusCode, Json<IdResponse>), AuthRejection> {
    let id = state.auth.create_user(&session, req).await?;
    Ok((StatusCode::CREATED, Json(IdResponse { id })))
}

pub async fn suspend_user(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, AuthRejection> {
    state
        .auth
        .set_user_status(&session, user_id, UserStatus::Suspended)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reactivate_user(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(user_id): Path<Uuid>,
) -> Result<StatusCode, AuthRejection> {
    state
        .auth
        .set_user_status(&session, user_id, UserStatus::Active)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------- roles

pub async fn list_roles(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<RoleListResponse>, AuthRejection> {
    let roles = state
        .auth
        .list_roles(&session)
        .await?
        .into_iter()
        .map(RoleView::from)
        .collect();
    Ok(Json(RoleListResponse { roles }))
}

pub async fn create_role(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(req): ApiJson<CreateRoleRequest>,
) -> Result<(StatusCode, Json<IdResponse>), AuthRejection> {
    let id = state.auth.create_role(&session, req).await?;
    Ok((StatusCode::CREATED, Json(IdResponse { id })))
}

pub async fn set_role_permissions(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(role_id): Path<Uuid>,
    ApiJson(req): ApiJson<RolePermissionsRequest>,
) -> Result<StatusCode, AuthRejection> {
    state
        .auth
        .set_role_permissions(&session, role_id, &req.permissions)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_permissions(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<PermissionListResponse>, AuthRejection> {
    let permissions = state.auth.list_permissions(&session).await?;
    Ok(Json(PermissionListResponse { permissions }))
}

// ------------------------------------------------------------------- grants

pub async fn create_grant(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(req): ApiJson<GrantRequest>,
) -> Result<(StatusCode, Json<IdResponse>), AuthRejection> {
    let id = state.auth.grant_role(&session, req.user_id, req.role_id).await?;
    Ok((StatusCode::CREATED, Json(IdResponse { id })))
}

pub async fn delete_grant(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(grant_id): Path<Uuid>,
) -> Result<StatusCode, AuthRejection> {
    state.auth.revoke_grant(&session, grant_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------- audit

pub async fn audit_logs(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditLogResponse>, AuthRejection> {
    let limit = query.limit.unwrap_or(DEFAULT_AUDIT_LIMIT);
    let logs = state
        .auth
        .list_audit(&session, limit)
        .await?
        .into_iter()
        .map(AuditLogView::from)
        .collect();
    Ok(Json(AuditLogResponse { logs }))
}
