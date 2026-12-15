//! CLI error type.
//!
//! `Display` is safe for terminals: it never carries passwords, private keys or
//! raw session tokens. Server-supplied messages are already sanitised by the
//! API contract (§2).

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {
    /// Non-2xx response carrying the contract error envelope.
    #[error("api error {status} ({code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    #[error("network error: {0}")]
    Network(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("state error: {0}")]
    State(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("not logged in; run `cryptic login` first")]
    NotLoggedIn,
    #[error("device not enrolled; run `cryptic enroll --name <device>` first")]
    NotEnrolled,
    #[error("connection grant revoked; tunnel closed")]
    GrantRevoked,
    #[error("trust level '{0}' denies this operation")]
    TrustDenied(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl CliError {
    /// Stable wire code when the failure came from the API, else `None`.
    pub fn api_code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => Some(code),
            _ => None,
        }
    }
}
