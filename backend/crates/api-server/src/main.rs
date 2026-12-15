//! `cryptic-api` binary: configuration, store selection and the HTTP listener.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use api_server::{build_router, AppState};
use axum::http::{header, HeaderValue, Method};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use core_auth::store::Store;
use core_auth::{AuthConfig, AuthService, InMemoryStore, RevocationBus};
use sha2::{Digest, Sha256};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const MASTER_KEY_LEN: usize = 32;

#[tokio::main]
async fn main() {
    init_tracing();

    let master_key = match master_key_from_env() {
        Ok(key) => key,
        Err(message) => {
            // Fail-closed: never start with a missing or malformed key.
            tracing::error!("{message}");
            std::process::exit(1);
        }
    };

    let store: Arc<dyn Store> = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => match connect_postgres(url.trim()).await {
            Ok(store) => store,
            Err(message) => {
                tracing::error!("{message}");
                std::process::exit(1);
            }
        },
        _ => {
            tracing::warn!(
                "DATABASE_URL is not set: using the in-memory store (state is lost on restart)"
            );
            Arc::new(InMemoryStore::new())
        }
    };

    let bus = RevocationBus::new();
    let config = AuthConfig {
        master_key,
        ..AuthConfig::default()
    };
    let auth = Arc::new(AuthService::new(store, bus.clone(), config));

    let state = AppState {
        auth,
        bus,
        gateway_public_key: gateway_public_key(&master_key),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };

    let app = build_router(state)
        .layer(TraceLayer::new_for_http())
        .layer(cors_layer());

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string());
    let addr: SocketAddr = match bind_addr.parse() {
        Ok(addr) => addr,
        Err(_) => {
            tracing::error!(bind_addr, "BIND_ADDR is not a valid socket address");
            std::process::exit(1);
        }
    };

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(error = %err, %addr, "bind failed");
            std::process::exit(1);
        }
    };
    tracing::info!(%addr, "cryptic-api listening");

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!(error = %err, "server error");
    }
    tracing::info!("cryptic-api stopped");
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn connect_postgres(url: &str) -> Result<Arc<dyn Store>, String> {
    let store = core_auth::PgStore::connect(url)
        .await
        .map_err(|err| format!("database connect failed: {err}"))?;
    store
        .migrate()
        .await
        .map_err(|err| format!("database migration failed: {err}"))?;
    tracing::info!("connected to PostgreSQL and applied migrations");
    Ok(Arc::new(store))
}

/// `CRYPTIC_MASTER_KEY` must be exactly 64 hex characters (32 raw bytes).
fn master_key_from_env() -> Result<[u8; MASTER_KEY_LEN], String> {
    let raw = std::env::var("CRYPTIC_MASTER_KEY")
        .map_err(|_| "CRYPTIC_MASTER_KEY is required (64 hex characters)".to_string())?;
    let raw = raw.trim();
    if raw.len() != MASTER_KEY_LEN * 2 {
        return Err("CRYPTIC_MASTER_KEY must be exactly 64 hex characters".into());
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    for (index, byte) in key.iter_mut().enumerate() {
        let pair = &raw[index * 2..index * 2 + 2];
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| "CRYPTIC_MASTER_KEY must be hexadecimal".to_string())?;
    }
    Ok(key)
}

/// Mirrors `AuthService`'s documented gateway key derivation so clients pin the
/// same value the grant response advertises.
fn gateway_public_key(master_key: &[u8; MASTER_KEY_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(master_key);
    hasher.update(b"gateway-x25519");
    STANDARD.encode(hasher.finalize())
}

fn cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("http://localhost:3000"),
            HeaderValue::from_static("http://127.0.0.1:3000"),
        ])
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .max_age(Duration::from_secs(600))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
