//! Cryptic API server crate.
//!
//! `build_router` wires the `/api/v1` surface from `docs/API-CONTRACT.md`; all
//! security decisions are delegated to `core_auth::AuthService`.

pub mod error;
pub mod extract;
pub mod routes;
pub mod state;

pub use routes::build_router;
pub use state::AppState;
