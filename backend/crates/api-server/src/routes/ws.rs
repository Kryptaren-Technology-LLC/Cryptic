//! Live revocation feed.
//!
//! Browsers cannot set headers on a WebSocket handshake, so the session token
//! arrives as `?token=`. It is authenticated exactly like a bearer token before
//! the upgrade; an invalid token never reaches the socket.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::Response;
use chrono::{DateTime, Utc};
use core_auth::{AuthError, RevocationBus, RevocationEvent, RevocationRecv, RevokeScope};
use futures_util::SinkExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AuthRejection;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct RevocationQuery {
    pub token: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum ServerFrame {
    Revoke {
        scope: RevokeScope,
        id: Uuid,
        reason: String,
        at: DateTime<Utc>,
    },
    Resync,
}

impl From<RevocationEvent> for ServerFrame {
    fn from(event: RevocationEvent) -> Self {
        Self::Revoke {
            scope: event.scope,
            id: event.id,
            reason: event.reason,
            at: event.at,
        }
    }
}

pub async fn revocations(
    State(state): State<AppState>,
    Query(query): Query<RevocationQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, AuthRejection> {
    let token = query.token.ok_or(AuthRejection(AuthError::Unauthorized))?;
    // Fail-closed: no socket is opened for an unverifiable session.
    state.auth.authenticate(&token).await?;
    let rx = state.bus.subscribe();
    Ok(upgrade.on_upgrade(move |socket| pump(socket, state.bus.clone(), rx)))
}

async fn pump(
    mut socket: WebSocket,
    _bus: RevocationBus,
    mut rx: tokio::sync::broadcast::Receiver<RevocationEvent>,
) {
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    // Client closed or errored: stop pumping.
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
            received = RevocationBus::recv(&mut rx) => {
                let frame = match received {
                    RevocationRecv::Event(event) => ServerFrame::from(event),
                    // Missed events: the client must resynchronise and tear
                    // down every tunnel rather than trust stale state.
                    RevocationRecv::Lagged => ServerFrame::Resync,
                    RevocationRecv::Closed => break,
                };
                let Ok(payload) = serde_json::to_string(&frame) else {
                    break;
                };
                if socket.send(Message::Text(payload.into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = socket.close().await;
}
