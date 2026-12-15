//! HTTP error surface: the single JSON envelope from API-CONTRACT.md §2.
//!
//! `AuthError` already classifies every failure (`code()` / `status()`) and its
//! `Display` never carries secrets, so the mapping is mechanical. Internal
//! detail is forwarded to `tracing` only.
//!
//! `AuthError` lives in `core-auth`, so the orphan rule forbids implementing
//! `IntoResponse` for it directly; [`AuthRejection`] is the local newtype that
//! carries the same mapping.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use core_auth::AuthError;
use serde::{Deserialize, Serialize};

/// `{ "error": { "code": "...", "message": "..." } }`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

impl ErrorEnvelope {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: ErrorBody {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}

/// A `core-auth` failure rendered as the contract envelope.
#[derive(Debug)]
pub struct AuthRejection(pub AuthError);

impl From<AuthError> for AuthRejection {
    fn from(err: AuthError) -> Self {
        Self(err)
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let err = self.0;
        if let Some(detail) = err.detail() {
            tracing::error!(detail, "request failed");
        }
        let status = StatusCode::from_u16(err.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = ErrorEnvelope::new(err.code(), err.to_string());
        (status, Json(body)).into_response()
    }
}

/// Body/schema rejection: always `422 validation_error`.
#[derive(Debug, Clone)]
pub struct ApiError {
    message: String,
}

impl ApiError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(ErrorEnvelope::new("validation_error", self.message)),
        )
            .into_response()
    }
}
