//! Cryptic Zero Trust VPN gateway crate.
//!
//! Four layers, each fail-closed:
//!
//! - [`grant`] — validates a short-lived connection grant against the store and
//!   resolves it to exactly one service target.
//! - [`wire`] — ChaCha20-Poly1305 framing with per-direction keys derived from
//!   the X25519 shared secret.
//! - [`tunnel`] — tunnel lifecycle, expiry and immediate teardown driven by the
//!   [`core_auth::revoke::RevocationBus`].
//! - [`proxy`] — single-target L4 TCP proxy bound to a tunnel handle.
//!
//! No RSA, no plaintext secrets in `Debug`/logs, no all-network access.

pub mod grant;
pub mod proxy;
pub mod tunnel;
pub mod wire;

pub use grant::{GrantError, GrantValidator, ValidatedGrant};
pub use proxy::run_tcp_proxy;
pub use tunnel::{TunnelError, TunnelHandle, TunnelInfo, TunnelManager};
pub use wire::{derive_keys, open_frame, seal_frame, DirectionKeys, WireError, MAX_FRAME};
