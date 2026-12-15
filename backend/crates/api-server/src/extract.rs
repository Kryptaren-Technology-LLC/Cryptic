//! Request extractors: bearer authentication and validated JSON bodies.

use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::Json;
use core_auth::{AuthError, Session};
use serde::de::DeserializeOwned;

use crate::error::{ApiError, AuthRejection};
use crate::state::AppState;

/// A live session resolved from `Authorization: Bearer <token>`.
///
/// The token is opaque; only `AuthService::authenticate` decides whether it is
/// valid. Any failure is `401 unauthorized` (fail-closed).
pub struct AuthSession(pub Session);

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(parts).ok_or(AuthRejection(AuthError::Unauthorized))?;
        let session = state.auth.authenticate(token).await?;
        Ok(Self(session))
    }
}

fn bearer_token(parts: &Parts) -> Option<&str> {
    let value = parts.headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// `Json` whose rejection is the contract envelope instead of plain text.
pub struct ApiJson<T>(pub T);

impl<T> FromRequest<AppState> for ApiJson<T>
where
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state)
            .await
            .map_err(|rejection| ApiError::new(rejection.body_text()))?;
        Ok(Self(value))
    }
}
