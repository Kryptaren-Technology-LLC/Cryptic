//! `cryptic enroll` — device key generation and enrolment.

use core_auth::model::DeviceStatus;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api;
use crate::error::CliError;
use crate::keys;
use crate::state::CliState;

#[derive(Debug, Deserialize)]
pub struct DeviceView {
    pub id: Uuid,
    pub name: String,
    pub status: DeviceStatus,
}

#[derive(Debug, Deserialize)]
pub struct EnrollResponse {
    pub device: DeviceView,
}

#[derive(Debug, Serialize)]
struct EnrollBody {
    name: String,
    ed25519_public_key: String,
    x25519_public_key: String,
}

/// Generates the device key pairs, enrols them and stores the secrets locally.
pub async fn run(state: &mut CliState, name: &str) -> Result<(), CliError> {
    let token = state.require_token()?.to_string();

    let (ed25519_secret, ed25519_public) = keys::generate_ed25519();
    let (x25519_secret, x25519_public) = keys::generate_x25519();

    let body = EnrollBody {
        name: name.to_string(),
        ed25519_public_key: keys::b64(&ed25519_public),
        x25519_public_key: keys::b64(&x25519_public),
    };

    let response: EnrollResponse = api::post_json(
        &state.api_base,
        "/api/v1/devices/enroll",
        Some(&token),
        &body,
    )
    .await?;

    // Only persist the private keys once the server has accepted the public ones.
    state.device_id = Some(response.device.id);
    state.ed25519_secret = Some(ed25519_secret);
    state.x25519_secret = Some(x25519_secret);
    state.save()?;

    println!("Device '{}' enrolled ({}).", response.device.name, response.device.id);
    match response.device.status {
        DeviceStatus::Approved => println!("Status: approved — you can run `cryptic up <service>`."),
        DeviceStatus::Pending => println!(
            "Status: pending — an administrator must approve this device before it can connect."
        ),
        DeviceStatus::Revoked => {
            return Err(CliError::Config(
                "device was revoked immediately after enrolment; contact an administrator".into(),
            ))
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_response_parses_pending_device() {
        let raw = r#"{"device":{"id":"6f1c1f9e-0f3a-4a1e-9a1e-2b3c4d5e6f70","name":"laptop","status":"pending"}}"#;
        let parsed: EnrollResponse = serde_json::from_str(raw).expect("parses");
        assert_eq!(parsed.device.name, "laptop");
        assert_eq!(parsed.device.status, DeviceStatus::Pending);
    }

    #[test]
    fn enroll_body_uses_standard_base64() {
        let body = EnrollBody {
            name: "laptop".into(),
            ed25519_public_key: keys::b64(&[0u8; 32]),
            x25519_public_key: keys::b64(&[1u8; 32]),
        };
        let json = serde_json::to_value(&body).expect("serialises");
        assert_eq!(json["ed25519_public_key"], keys::b64(&[0u8; 32]));
        assert_eq!(keys::unb64_key(json["x25519_public_key"].as_str().unwrap()).unwrap(), [1u8; 32]);
    }
}
