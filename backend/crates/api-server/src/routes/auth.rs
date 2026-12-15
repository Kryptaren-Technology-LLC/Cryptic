//! Bearer-authenticated session endpoints.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use core_auth::service::{MeView, TotpEnrollment};
use serde::Deserialize;

use crate::error::AuthRejection;
use crate::extract::{ApiJson, AuthSession};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct TotpConfirmRequest {
    pub code: String,
}

pub async fn totp_enroll_begin(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<TotpEnrollment>, AuthRejection> {
    Ok(Json(state.auth.enroll_totp_begin(&session).await?))
}

pub async fn totp_enroll_confirm(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(req): ApiJson<TotpConfirmRequest>,
) -> Result<StatusCode, AuthRejection> {
    state.auth.enroll_totp_confirm(&session, &req.code).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn logout(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<StatusCode, AuthRejection> {
    state.auth.logout(&session).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn me(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<MeView>, AuthRejection> {
    Ok(Json(state.auth.me(&session).await?))
}
