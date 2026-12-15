//! Revocation fan-out.
//!
//! `api-server` publishes; `vpn-gateway` and websocket subscribers listen and
//! tear down live tunnels immediately. Publishing with no listeners is a no-op.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

const BUS_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevokeScope {
    Device,
    Grant,
    User,
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEvent {
    pub scope: RevokeScope,
    pub id: Uuid,
    pub reason: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RevocationBus {
    tx: broadcast::Sender<RevocationEvent>,
}

/// Outcome of [`RevocationBus::recv`].
///
/// `Lagged` is a fail-closed signal: the subscriber missed events, so it must
/// close every open tunnel instead of trusting its local view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationRecv {
    Event(RevocationEvent),
    Lagged,
    Closed,
}

impl RevocationBus {
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(BUS_CAPACITY);
        Self { tx }
    }

    /// Never panics: a send with zero subscribers is intentionally ignored.
    pub fn publish(&self, event: RevocationEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RevocationEvent> {
        self.tx.subscribe()
    }

    /// Receives the next event, mapping every broadcast outcome to an explicit
    /// variant. `Lagged` means events were dropped: the caller must fail closed
    /// and tear down all live tunnels rather than continue with stale state.
    pub async fn recv(rx: &mut broadcast::Receiver<RevocationEvent>) -> RevocationRecv {
        match rx.recv().await {
            Ok(event) => RevocationRecv::Event(event),
            Err(broadcast::error::RecvError::Lagged(_)) => RevocationRecv::Lagged,
            Err(broadcast::error::RecvError::Closed) => RevocationRecv::Closed,
        }
    }
}

impl Default for RevocationBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(scope: RevokeScope) -> RevocationEvent {
        RevocationEvent {
            scope,
            id: Uuid::new_v4(),
            reason: "admin action".into(),
            at: Utc::now(),
        }
    }

    #[test]
    fn publish_without_subscribers_does_not_panic() {
        let bus = RevocationBus::new();
        bus.publish(event(RevokeScope::Device));
        bus.publish(event(RevokeScope::User));
    }

    #[tokio::test]
    async fn subscriber_receives_event() {
        let bus = RevocationBus::new();
        let mut rx = bus.subscribe();
        let sent = event(RevokeScope::Grant);
        let expected_id = sent.id;
        bus.publish(sent);

        let received = rx.recv().await.expect("event delivered");
        assert_eq!(received.id, expected_id);
        assert_eq!(received.scope, RevokeScope::Grant);
        assert_eq!(received.reason, "admin action");
    }

    #[tokio::test]
    async fn every_subscriber_receives_event() {
        let bus = RevocationBus::new();
        let mut a = bus.subscribe();
        let mut b = bus.subscribe();
        bus.publish(event(RevokeScope::Session));

        assert_eq!(a.recv().await.expect("a").scope, RevokeScope::Session);
        assert_eq!(b.recv().await.expect("b").scope, RevokeScope::Session);
    }

    #[test]
    fn default_matches_new() {
        let bus = RevocationBus::default();
        let _rx = bus.subscribe();
    }

    #[tokio::test]
    async fn slow_subscriber_observes_lagged() {
        let bus = RevocationBus::new();
        let mut rx = bus.subscribe();
        // Overflow the channel without ever reading: the receiver must report
        // `Lagged` instead of silently skipping events.
        for _ in 0..(BUS_CAPACITY + 8) {
            bus.publish(event(RevokeScope::User));
        }
        assert_eq!(RevocationBus::recv(&mut rx).await, RevocationRecv::Lagged);
    }

    #[tokio::test]
    async fn recv_maps_event_and_closed() {
        let bus = RevocationBus::new();
        let mut rx = bus.subscribe();
        let sent = event(RevokeScope::Device);
        let expected_id = sent.id;
        bus.publish(sent);
        match RevocationBus::recv(&mut rx).await {
            RevocationRecv::Event(received) => assert_eq!(received.id, expected_id),
            other => panic!("expected event, got {other:?}"),
        }

        drop(bus);
        assert_eq!(RevocationBus::recv(&mut rx).await, RevocationRecv::Closed);
    }
}
