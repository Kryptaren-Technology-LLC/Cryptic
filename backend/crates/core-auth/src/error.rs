//! Error surface shared by every `core-auth` consumer.
//!
//! `Display` never carries secrets: `Internal` renders as the literal
//! `"internal error"` and its detail is only reachable through [`AuthError::detail`]
//! so callers can forward it to `tracing` deliberately.

pub type Result<T> = std::result::Result<T, AuthError>;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("mfa required")]
    MfaRequired { challenge_id: String },
    #[error("mfa invalid")]
    MfaInvalid,
    #[error("mfa replay")]
    MfaReplay,
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("setup already completed")]
    SetupCompleted,
    #[error("validation: {0}")]
    Validation(String),
    #[error("device pending")]
    DevicePending,
    #[error("device revoked")]
    DeviceRevoked,
    #[error("grant expired")]
    GrantExpired,
    #[error("trust denied")]
    TrustDenied,
    #[error("internal error")]
    Internal(String),
}

impl AuthError {
    /// Stable wire code (API-CONTRACT.md §2).
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::MfaRequired { .. } => "mfa_required",
            Self::MfaInvalid => "mfa_invalid",
            Self::MfaReplay => "mfa_replay",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict(_) => "conflict",
            Self::SetupCompleted => "setup_completed",
            Self::Validation(_) => "validation_error",
            Self::DevicePending => "device_pending",
            Self::DeviceRevoked => "device_revoked",
            Self::GrantExpired => "grant_expired",
            Self::TrustDenied => "trust_denied",
            Self::Internal(_) => "internal",
        }
    }

    /// HTTP status for this error.
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidCredentials | Self::MfaRequired { .. } | Self::MfaInvalid => 401,
            Self::MfaReplay => 409,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict(_) | Self::SetupCompleted => 409,
            Self::Validation(_) => 422,
            Self::DevicePending
            | Self::DeviceRevoked
            | Self::GrantExpired
            | Self::TrustDenied => 403,
            Self::Internal(_) => 500,
        }
    }

    /// Diagnostic detail for server-side logging. Never send this to a client.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Internal(detail) => Some(detail),
            _ => None,
        }
    }
}

#[cfg(feature = "postgres")]
impl From<sqlx::Error> for AuthError {
    fn from(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &err {
            if db.code().as_deref() == Some("23505") {
                return Self::Conflict("duplicate value".into());
            }
        }
        match err {
            sqlx::Error::RowNotFound => Self::NotFound,
            other => {
                // Server-side detail (SQL text, constraint names, connection
                // strings) stays in the log; the error carries only a fixed
                // classification so it can never leak through a response.
                tracing::error!(error = %other, "database error");
                Self::Internal("database error".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_display_hides_detail() {
        let err = AuthError::Internal("connection string leaked".into());
        assert_eq!(err.to_string(), "internal error");
        assert_eq!(err.code(), "internal");
        assert_eq!(err.status(), 500);
        assert_eq!(err.detail(), Some("connection string leaked"));
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn sqlx_errors_do_not_leak_server_detail() {
        let err: AuthError = sqlx::Error::Protocol("postgres://user:pw@host/db".into()).into();
        assert_eq!(err.to_string(), "internal error");
        assert_eq!(err.code(), "internal");
        assert_eq!(err.detail(), Some("database error"));
        assert!(!format!("{err:?}").contains("pw@host"));
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn row_not_found_maps_to_not_found() {
        let err: AuthError = sqlx::Error::RowNotFound.into();
        assert!(matches!(err, AuthError::NotFound));
    }

    #[test]
    fn codes_and_statuses_are_stable() {
        let cases: &[(AuthError, &str, u16)] = &[
            (AuthError::InvalidCredentials, "invalid_credentials", 401),
            (
                AuthError::MfaRequired {
                    challenge_id: "c".into(),
                },
                "mfa_required",
                401,
            ),
            (AuthError::MfaInvalid, "mfa_invalid", 401),
            (AuthError::MfaReplay, "mfa_replay", 409),
            (AuthError::Unauthorized, "unauthorized", 401),
            (AuthError::Forbidden, "forbidden", 403),
            (AuthError::NotFound, "not_found", 404),
            (AuthError::Conflict("x".into()), "conflict", 409),
            (AuthError::SetupCompleted, "setup_completed", 409),
            (AuthError::Validation("x".into()), "validation_error", 422),
            (AuthError::DevicePending, "device_pending", 403),
            (AuthError::DeviceRevoked, "device_revoked", 403),
            (AuthError::GrantExpired, "grant_expired", 403),
            (AuthError::TrustDenied, "trust_denied", 403),
            (AuthError::Internal("x".into()), "internal", 500),
        ];
        for (err, code, status) in cases {
            assert_eq!(err.code(), *code);
            assert_eq!(err.status(), *status);
        }
    }
}
