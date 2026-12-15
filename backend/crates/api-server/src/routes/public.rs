//! Unauthenticated endpoints: health, setup wizard, login and TOTP challenge.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use core_auth::service::{
    LoginOutcome, LoginRequest, SessionIssued, SetupRequest, SetupResult, TotpVerifyRequest,
};
use core_auth::TrustLevel;
use serde::Serialize;

use crate::error::AuthRejection;
use crate::extract::ApiJson;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct SetupStatusResponse {
    pub completed: bool,
}

/// `mfa_required:true` carries only `challenge_id`; a direct session carries
/// the token triple. Absent fields are omitted rather than sent as `null`.
#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<TrustLevel>,
}

impl LoginResponse {
    fn challenge(challenge_id: String) -> Self {
        Self {
            mfa_required: true,
            challenge_id: Some(challenge_id),
            session_token: None,
            expires_at: None,
            trust_level: None,
        }
    }

    fn session(issued: SessionIssued) -> Self {
        Self {
            mfa_required: false,
            challenge_id: None,
            session_token: Some(issued.session_token),
            expires_at: Some(issued.expires_at),
            trust_level: Some(issued.trust_level),
        }
    }
}

pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: state.version.clone(),
    })
}

pub async fn setup_status(
    State(state): State<AppState>,
) -> Result<Json<SetupStatusResponse>, AuthRejection> {
    let completed = state.auth.setup_status().await?;
    Ok(Json(SetupStatusResponse { completed }))
}

pub async fn setup_complete(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<SetupRequest>,
) -> Result<(StatusCode, Json<SetupResult>), AuthRejection> {
    let result = state.auth.complete_setup(req).await?;
    Ok((StatusCode::CREATED, Json(result)))
}

pub async fn login(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<LoginRequest>,
) -> Result<Json<LoginResponse>, AuthRejection> {
    let response = match state.auth.login(req).await? {
        LoginOutcome::MfaRequired { challenge_id } => LoginResponse::challenge(challenge_id),
        LoginOutcome::Session(issued) => LoginResponse::session(issued),
    };
    Ok(Json(response))
}

pub async fn totp_verify(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<TotpVerifyRequest>,
) -> Result<Json<SessionIssued>, AuthRejection> {
    Ok(Json(state.auth.verify_totp(req).await?))
}
