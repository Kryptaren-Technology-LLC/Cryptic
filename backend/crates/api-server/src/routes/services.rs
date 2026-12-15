//! Service catalogue and single-target connection grants.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use core_auth::service::{GrantView, ServiceView};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AuthRejection;
use crate::extract::{ApiJson, AuthSession};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct ServiceListResponse {
    pub services: Vec<ServiceView>,
}

#[derive(Debug, Deserialize)]
pub struct ConnectRequest {
    pub device_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct GrantResponse {
    pub grant: GrantView,
}

pub async fn list(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<ServiceListResponse>, AuthRejection> {
    let services = state.auth.list_services(&session).await?;
    Ok(Json(ServiceListResponse { services }))
}

pub async fn connect(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(service_id): Path<Uuid>,
    ApiJson(req): ApiJson<ConnectRequest>,
) -> Result<(StatusCode, Json<GrantResponse>), AuthRejection> {
    let grant = state.auth.connect(&session, service_id, req.device_id).await?;
    Ok((StatusCode::CREATED, Json(GrantResponse { grant })))
}
