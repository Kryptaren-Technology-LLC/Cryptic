//! `cryptic up <service>` — single-target tunnel to one service.
//!
//! Fail-closed: the tunnel is bound to one grant with a short TTL. When the
//! grant is revoked or expires the proxy returns and the process exits non-zero.

use std::sync::Arc;

use core_auth::revoke::RevocationBus;
use core_auth::service::{GrantView, ServiceView};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use uuid::Uuid;
use vpn_gateway::grant::ValidatedGrant;
use vpn_gateway::tunnel::TunnelManager;
use vpn_gateway::wire::derive_keys;

use crate::api;
use crate::error::CliError;
use crate::keys;
use crate::state::CliState;

#[derive(Debug, Deserialize)]
pub struct ServiceListResponse {
    pub services: Vec<ServiceView>,
}

#[derive(Debug, Deserialize)]
pub struct GrantResponse {
    pub grant: GrantView,
}

#[derive(Debug, Serialize)]
struct ConnectBody {
    device_id: Uuid,
}

/// Resolves `service` by name or id, requests a grant and serves the tunnel.
pub async fn run(state: &CliState, service: &str) -> Result<(), CliError> {
    let token = state.require_token()?.to_string();
    let device_id = state.require_device()?;
    let x25519_secret = state
        .x25519_secret
        .ok_or(CliError::NotEnrolled)?;

    let list: ServiceListResponse =
        api::get_json(&state.api_base, "/api/v1/services", Some(&token)).await?;

    let target = list
        .services
        .iter()
        .find(|candidate| candidate.name == service || candidate.id.to_string() == service)
        .ok_or_else(|| CliError::Config(format!("service '{service}' not found")))?;

    if !target.allowed {
        return Err(CliError::TrustDenied(
            "service is not permitted for this identity".into(),
        ));
    }

    let body = ConnectBody { device_id };
    let path = format!("/api/v1/services/{}/connect", target.id);
    let response: GrantResponse =
        api::post_json(&state.api_base, &path, Some(&token), &body).await?;
    let grant = response.grant;

    // Derive the per-direction tunnel keys from the gateway's X25519 key. The
    // keys are never printed; `DirectionKeys` zeroizes on drop.
    let gateway_public = keys::unb64_key(&grant.gateway_x25519_public_key)?;
    let shared = x25519_shared(&x25519_secret, &gateway_public)?;
    let _direction_keys = derive_keys(&shared);

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|err| CliError::Network(format!("cannot bind local listener: {err}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| CliError::Network(format!("cannot read local address: {err}")))?;

    let manager = Arc::new(TunnelManager::new(RevocationBus::new()));
    let handle = manager
        .open(validated_grant(&grant, device_id))
        .await
        .map_err(|_| CliError::GrantRevoked)?;

    println!("Service: {} ({}:{})", grant.service_name, grant.host, grant.port);
    println!("Grant expires at: {}", grant.expires_at.to_rfc3339());
    println!("Listening on {local_addr} — press Ctrl-C to stop.");

    let proxy = vpn_gateway::proxy::run_tcp_proxy(
        listener,
        (grant.host.clone(), grant.port),
        handle.clone(),
    );

    tokio::select! {
        result = proxy => {
            result.map_err(|err| CliError::Network(format!("proxy failed: {err}")))?;
            // The proxy only returns when the tunnel closed: revoked or expired.
            Err(CliError::GrantRevoked)
        }
        _ = tokio::signal::ctrl_c() => {
            println!("Tunnel closed.");
            Ok(())
        }
    }
}

/// X25519 Diffie-Hellman. A low-order/zero shared secret is rejected.
fn x25519_shared(secret: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], CliError> {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    let peer = x25519_dalek::PublicKey::from(*peer_public);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(CliError::Protocol(
            "gateway key produced a degenerate shared secret".into(),
        ));
    }
    Ok(shared.to_bytes())
}

/// Builds the local tunnel descriptor. The grant carries no org/user ids, so
/// they stay nil; only `device_id` and the expiry drive local teardown.
fn validated_grant(grant: &GrantView, device_id: Uuid) -> ValidatedGrant {
    ValidatedGrant {
        vpn_session_id: grant.id,
        organization_id: Uuid::nil(),
        user_id: Uuid::nil(),
        device_id,
        service_id: grant.service_id,
        service_name: grant.service_name.clone(),
        protocol: grant.protocol,
        host: grant.host.clone(),
        port: grant.port,
        expires_at: grant.expires_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use core_auth::model::Protocol;

    fn grant() -> GrantView {
        GrantView {
            id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            service_name: "db".into(),
            protocol: Protocol::Tcp,
            host: "10.0.0.5".into(),
            port: 5432,
            expires_at: Utc::now() + chrono::Duration::seconds(60),
            gateway_x25519_public_key: keys::b64(&[3u8; 32]),
        }
    }

    #[test]
    fn grant_response_parses() {
        let raw = format!(
            r#"{{"grant":{{"id":"{}","service_id":"{}","service_name":"db","protocol":"tcp","host":"10.0.0.5","port":5432,"expires_at":"2026-01-31T12:00:00Z","gateway_x25519_public_key":"{}"}}}}"#,
            Uuid::new_v4(),
            Uuid::new_v4(),
            keys::b64(&[3u8; 32])
        );
        let parsed: GrantResponse = serde_json::from_str(&raw).expect("parses");
        assert_eq!(parsed.grant.port, 5432);
        assert_eq!(parsed.grant.protocol, Protocol::Tcp);
    }

    #[test]
    fn validated_grant_carries_single_target() {
        let g = grant();
        let device_id = Uuid::new_v4();
        let validated = validated_grant(&g, device_id);
        assert_eq!(validated.vpn_session_id, g.id);
        assert_eq!(validated.device_id, device_id);
        assert_eq!(validated.host, "10.0.0.5");
        assert_eq!(validated.port, 5432);
    }

    #[test]
    fn x25519_shared_secret_matches_both_sides() {
        let (a_secret, a_public) = keys::generate_x25519();
        let (b_secret, b_public) = keys::generate_x25519();
        let ab = x25519_shared(&a_secret, &b_public).expect("a->b");
        let ba = x25519_shared(&b_secret, &a_public).expect("b->a");
        assert_eq!(ab, ba);
    }

    #[test]
    fn x25519_rejects_degenerate_peer_key() {
        let (secret, _) = keys::generate_x25519();
        assert!(x25519_shared(&secret, &[0u8; 32]).is_err());
    }
}
