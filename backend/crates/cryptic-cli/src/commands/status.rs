//! `cryptic status` — session, trust level, devices and permissions.

use core_auth::model::DeviceStatus;
use core_auth::service::MeView;
use serde::Deserialize;

use crate::api;
use crate::error::CliError;
use crate::state::CliState;

#[derive(Debug, Deserialize)]
pub struct DeviceEntry {
    pub id: uuid::Uuid,
    pub name: String,
    pub status: DeviceStatus,
}

#[derive(Debug, Deserialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceEntry>,
}

/// Prints the server-computed identity state. Nothing here is client-asserted.
pub async fn run(state: &CliState) -> Result<(), CliError> {
    let token = state.require_token()?.to_string();

    let me: MeView = api::get_json(&state.api_base, "/api/v1/auth/me", Some(&token)).await?;
    let devices: DeviceListResponse =
        api::get_json(&state.api_base, "/api/v1/devices", Some(&token)).await?;

    println!("API:            {}", state.api_base);
    println!("User:           {} <{}>", me.user.display_name, me.user.email);
    println!("Organization:   {}", me.user.organization_id);
    println!("Org admin:      {}", if me.user.is_org_admin { "yes" } else { "no" });
    println!("Trust level:    {}", me.trust_level.as_str());
    println!("MFA enrolled:   {}", if me.mfa_enrolled { "yes" } else { "no" });
    println!("Session:        active");

    println!();
    println!("Permissions ({}):", me.permissions.len());
    if me.permissions.is_empty() {
        println!("  (none)");
    } else {
        for permission in &me.permissions {
            println!("  - {permission}");
        }
    }

    println!();
    println!("Devices ({}):", devices.devices.len());
    if devices.devices.is_empty() {
        println!("  (none — run `cryptic enroll --name <device>`)");
    } else {
        for device in &devices.devices {
            let marker = if Some(device.id) == state.device_id {
                " *"
            } else {
                ""
            };
            println!("  - {} [{}] {}{marker}", device.name, device.status.as_str(), device.id);
        }
    }

    if !me.trust_level.allows_vpn() {
        println!();
        println!(
            "Note: trust level '{}' denies VPN access; `cryptic up` will be refused.",
            me.trust_level.as_str()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_list_parses() {
        let raw = r#"{"devices":[{"id":"6f1c1f9e-0f3a-4a1e-9a1e-2b3c4d5e6f70","name":"laptop","status":"approved","created_at":"2026-01-31T12:00:00Z","approved_at":null,"revoked_at":null}]}"#;
        let parsed: DeviceListResponse = serde_json::from_str(raw).expect("parses");
        assert_eq!(parsed.devices.len(), 1);
        assert_eq!(parsed.devices[0].status, DeviceStatus::Approved);
    }

    #[test]
    fn me_view_parses() {
        let raw = r#"{"user":{"id":"6f1c1f9e-0f3a-4a1e-9a1e-2b3c4d5e6f70","email":"a@b.c","display_name":"A","organization_id":"6f1c1f9e-0f3a-4a1e-9a1e-2b3c4d5e6f71","is_org_admin":false,"status":"active","trust_level":"green","roles":[]},"trust_level":"green","permissions":["services.read"],"mfa_enrolled":true}"#;
        let parsed: MeView = serde_json::from_str(raw).expect("parses");
        assert_eq!(parsed.permissions, vec!["services.read".to_string()]);
        assert!(parsed.mfa_enrolled);
    }
}
