//! HTTP surface. Every route is a thin adapter: it extracts, delegates to
//! `AuthService`, and serialises. No security decision lives here.

pub mod admin;
pub mod auth;
pub mod devices;
pub mod public;
pub mod services;
pub mod ws;

#[cfg(test)]
mod tests;

use axum::routing::{delete, get, post, put};
use axum::Router;

use crate::state::AppState;

/// Builds the full `/api/v1` router described by `docs/API-CONTRACT.md`.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        // ------------------------------------------------------------ public
        .route("/api/v1/health", get(public::health))
        .route("/api/v1/setup/status", get(public::setup_status))
        .route("/api/v1/setup/complete", post(public::setup_complete))
        .route("/api/v1/auth/login", post(public::login))
        .route("/api/v1/auth/totp/verify", post(public::totp_verify))
        // ------------------------------------------------------------ bearer
        .route(
            "/api/v1/auth/totp/enroll/begin",
            post(auth::totp_enroll_begin),
        )
        .route(
            "/api/v1/auth/totp/enroll/confirm",
            post(auth::totp_enroll_confirm),
        )
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/devices/enroll", post(devices::enroll))
        .route("/api/v1/devices", get(devices::list))
        .route("/api/v1/services", get(services::list))
        .route("/api/v1/services/{id}/connect", post(services::connect))
        // ------------------------------------------------------------- admin
        .route(
            "/api/v1/admin/devices/{id}/approve",
            post(admin::approve_device),
        )
        .route(
            "/api/v1/admin/devices/{id}/revoke",
            post(admin::revoke_device),
        )
        .route(
            "/api/v1/admin/services",
            get(admin::list_services).post(admin::create_service),
        )
        .route(
            "/api/v1/admin/users",
            get(admin::list_users).post(admin::create_user),
        )
        .route(
            "/api/v1/admin/users/{id}/suspend",
            post(admin::suspend_user),
        )
        .route(
            "/api/v1/admin/users/{id}/reactivate",
            post(admin::reactivate_user),
        )
        .route(
            "/api/v1/admin/roles",
            get(admin::list_roles).post(admin::create_role),
        )
        .route(
            "/api/v1/admin/roles/{id}/permissions",
            put(admin::set_role_permissions),
        )
        .route("/api/v1/admin/permissions", get(admin::list_permissions))
        .route("/api/v1/admin/grants", post(admin::create_grant))
        .route("/api/v1/admin/grants/{id}", delete(admin::delete_grant))
        .route("/api/v1/admin/audit-logs", get(admin::audit_logs))
        // ---------------------------------------------------------------- ws
        .route("/api/v1/events/revocations", get(ws::revocations))
        .with_state(state)
}
