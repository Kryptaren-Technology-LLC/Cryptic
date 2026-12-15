//! Shared application state handed to every handler.

use std::sync::Arc;

use core_auth::{AuthService, RevocationBus};

/// Everything a handler may need. Cloning is cheap: the service is behind an
/// `Arc` and the bus is a broadcast sender.
#[derive(Clone)]
pub struct AppState {
    pub auth: Arc<AuthService>,
    pub bus: RevocationBus,
    /// Static X25519 public key clients pin for the gateway (base64).
    pub gateway_public_key: String,
    pub version: String,
}
