//! Cryptic core authentication crate.
//!
//! Errors, domain model, trust engine, RBAC catalogue, revocation fan-out,
//! cryptographic primitives, persistence (`store`) and orchestration
//! (`service`).

pub mod crypto;
pub mod error;
pub mod model;
pub mod rbac;
pub mod revoke;
pub mod service;
pub mod store;
pub mod trust;

pub use error::{AuthError, Result};
pub use model::*;
pub use revoke::{RevocationBus, RevocationEvent, RevocationRecv, RevokeScope};
pub use service::{AuthConfig, AuthService};
pub use store::{InMemoryStore, Store};
#[cfg(feature = "postgres")]
pub use store::PgStore;
pub use trust::{TrustInputs, TrustLevel};
