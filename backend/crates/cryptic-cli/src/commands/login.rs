//! `cryptic login` — password (+ TOTP) authentication.

use core_auth::service::{LoginRequest, SessionIssued};
use core_auth::TrustLevel;
use serde::{Deserialize, Serialize};

use crate::api;
use crate::error::CliError;
use crate::prompt;
use crate::state::CliState;

/// `POST /api/v1/auth/login` response. Absent fields are omitted by the server.
#[derive(Debug, Deserialize)]
pub struct LoginResponse {
    pub mfa_required: bool,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub session_token: Option<String>,
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub trust_level: Option<TrustLevel>,
}

#[derive(Debug, Serialize)]
struct TotpBody<'a> {
    challenge_id: &'a str,
    code: &'a str,
}

/// Runs the login flow and persists the session token.
pub async fn run(state: &mut CliState, org: &str, email: &str) -> Result<(), CliError> {
    let password = prompt::read_secret("Password: ")?;
    if password.is_empty() {
        return Err(CliError::Config("password must not be empty".into()));
    }

    let body = LoginRequest {
        org_slug: org.to_string(),
        email: email.to_string(),
        password,
    };

    let response: LoginResponse =
        api::post_json(&state.api_base, "/api/v1/auth/login", None, &body).await?;

    let issued = if response.mfa_required {
        let challenge_id = response
            .challenge_id
            .ok_or_else(|| CliError::Protocol("mfa_required without challenge_id".into()))?;
        let code = prompt::read_line("TOTP code: ")?;
        let code = code.trim().to_string();
        if code.is_empty() {
            return Err(CliError::Config("TOTP code must not be empty".into()));
        }

        let body = TotpBody {
            challenge_id: &challenge_id,
            code: &code,
        };
        api::post_json::<_, SessionIssued>(
            &state.api_base,
            "/api/v1/auth/totp/verify",
            None,
            &body,
        )
        .await?
    } else {
        SessionIssued {
            session_token: response
                .session_token
                .ok_or_else(|| CliError::Protocol("login returned no session token".into()))?,
            expires_at: response
                .expires_at
                .ok_or_else(|| CliError::Protocol("login returned no expiry".into()))?,
            trust_level: response
                .trust_level
                .ok_or_else(|| CliError::Protocol("login returned no trust level".into()))?,
        }
    };

    state.session_token = Some(issued.session_token);
    state.save()?;

    println!("Logged in as {email}.");
    println!("Trust level: {}", issued.trust_level.as_str());
    println!("Session expires at: {}", issued.expires_at.to_rfc3339());
    if issued.trust_level != TrustLevel::Green {
        println!(
            "Note: trust level '{}' is degraded — enrol MFA and get this device approved.",
            issued.trust_level.as_str()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_response_parses_direct_session() {
        let raw = r#"{"mfa_required":false,"session_token":"tok","expires_at":"2026-01-31T12:00:00Z","trust_level":"green"}"#;
        let parsed: LoginResponse = serde_json::from_str(raw).expect("parses");
        assert!(!parsed.mfa_required);
        assert_eq!(parsed.session_token.as_deref(), Some("tok"));
        assert_eq!(parsed.trust_level, Some(TrustLevel::Green));
    }

    #[test]
    fn login_response_parses_mfa_challenge() {
        let raw = r#"{"mfa_required":true,"challenge_id":"abc"}"#;
        let parsed: LoginResponse = serde_json::from_str(raw).expect("parses");
        assert!(parsed.mfa_required);
        assert_eq!(parsed.challenge_id.as_deref(), Some("abc"));
        assert!(parsed.session_token.is_none());
    }
}
