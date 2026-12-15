//! Device enrolment and listing for the calling user.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use core_auth::service::DeviceEnrollRequest;
use core_auth::{Device, DeviceStatus};
use serde::Serialize;
use uuid::Uuid;

use crate::error::AuthRejection;
use crate::extract::{ApiJson, AuthSession};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub id: Uuid,
    pub name: String,
    pub status: DeviceStatus,
    pub created_at: DateTime<Utc>,
    pub approved_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<Device> for DeviceView {
    fn from(device: Device) -> Self {
        Self {
            id: device.id,
            name: device.name,
            status: device.status,
            created_at: device.created_at,
            approved_at: device.approved_at,
            revoked_at: device.revoked_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DeviceEnrolledResponse {
    pub device: DeviceView,
}

#[derive(Debug, Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceView>,
}

pub async fn enroll(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(req): ApiJson<DeviceEnrollRequest>,
) -> Result<(StatusCode, Json<DeviceEnrolledResponse>), AuthRejection> {
    let device = state.auth.enroll_device(&session, req).await?;
    Ok((
        StatusCode::CREATED,
        Json(DeviceEnrolledResponse {
            device: device.into(),
        }),
    ))
}

pub async fn list(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<DeviceListResponse>, AuthRejection> {
    let devices = state
        .auth
        .list_devices(&session)
        .await?
        .into_iter()
        .map(DeviceView::from)
        .collect();
    Ok(Json(DeviceListResponse { devices }))
}
