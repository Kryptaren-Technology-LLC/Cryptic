//! Tunnel lifecycle: open, expire, and tear down on revocation.
//!
//! A tunnel is keyed by its `vpn_session_id`, so a `Grant` revocation event
//! (which carries the session id) maps directly onto the tunnel id. Every
//! tunnel carries exactly one target and one expiry; there is no shared state
//! between tunnels.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_auth::revoke::{RevocationBus, RevocationRecv, RevokeScope};
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;

use crate::grant::ValidatedGrant;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    #[error("grant expired")]
    Expired,
    #[error("tunnel already open")]
    AlreadyOpen,
    #[error("internal error")]
    Internal(String),
}

/// Public, secret-free view of a live tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub service_id: Uuid,
    pub service_name: String,
    pub opened_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

struct Tunnel {
    info: TunnelInfo,
    closed: Arc<Notify>,
    state: Arc<AtomicBool>,
}

impl Tunnel {
    fn close(&self) {
        // `swap` makes close idempotent and guarantees a single notification
        // burst per tunnel.
        if !self.state.swap(true, Ordering::SeqCst) {
            self.closed.notify_waiters();
        }
    }
}

/// Caller-facing handle. Holds no key material and no target address.
#[derive(Clone)]
pub struct TunnelHandle {
    pub id: Uuid,
    closed: Arc<Notify>,
    state: Arc<AtomicBool>,
}

impl TunnelHandle {
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Resolves as soon as the tunnel is closed (revocation or expiry).
    pub async fn closed(&self) {
        loop {
            let notified = self.closed.notified();
            tokio::pin!(notified);
            // Register before re-checking state so a close that lands between
            // the check and the await cannot be missed.
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
            if self.is_closed() {
                return;
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::SeqCst)
    }
}

impl std::fmt::Debug for TunnelHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelHandle")
            .field("id", &self.id)
            .field("closed", &self.is_closed())
            .finish()
    }
}

pub struct TunnelManager {
    bus: RevocationBus,
    tunnels: Arc<Mutex<HashMap<Uuid, Tunnel>>>,
}

impl TunnelManager {
    pub fn new(bus: RevocationBus) -> Self {
        Self {
            bus,
            tunnels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Opens a tunnel for an already-validated grant. Re-validates expiry here
    /// because a grant can expire between validation and open.
    pub async fn open(&self, grant: ValidatedGrant) -> Result<TunnelHandle, TunnelError> {
        let now = Utc::now();
        if grant.expires_at <= now {
            return Err(TunnelError::Expired);
        }

        let id = grant.vpn_session_id;
        let closed = Arc::new(Notify::new());
        let state = Arc::new(AtomicBool::new(false));

        let info = TunnelInfo {
            id,
            user_id: grant.user_id,
            device_id: grant.device_id,
            service_id: grant.service_id,
            service_name: grant.service_name.clone(),
            opened_at: now,
            expires_at: grant.expires_at,
        };

        {
            let mut tunnels = self.tunnels.lock().await;
            prune(&mut tunnels, now);
            // A closed tunnel stays as a tombstone until its grant expires, so a
            // stale `ValidatedGrant` can never re-open a revoked tunnel id.
            if tunnels.contains_key(&id) {
                return Err(TunnelError::AlreadyOpen);
            }
            tunnels.insert(
                id,
                Tunnel {
                    info,
                    closed: closed.clone(),
                    state: state.clone(),
                },
            );
        }

        let handle = TunnelHandle {
            id,
            closed: closed.clone(),
            state: state.clone(),
        };

        // Expiry task: closes the tunnel at `expires_at`, or exits early if the
        // tunnel is torn down first.
        let tunnels = self.tunnels.clone();
        let wait = (grant.expires_at - now).to_std().unwrap_or_default();
        let expiry_handle = handle.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = expiry_handle.closed() => return,
            }
            close_ids(&tunnels, &[id]).await;
        });

        tracing::info!(
            tunnel_id = %id,
            user_id = %grant.user_id,
            device_id = %grant.device_id,
            service_id = %grant.service_id,
            "tunnel opened"
        );

        Ok(handle)
    }

    pub async fn active(&self) -> Vec<TunnelInfo> {
        let mut tunnels = self.tunnels.lock().await;
        prune(&mut tunnels, Utc::now());
        let mut infos: Vec<TunnelInfo> = tunnels
            .values()
            .filter(|t| !t.state.load(Ordering::SeqCst))
            .map(|t| t.info.clone())
            .collect();
        infos.sort_by_key(|i| (i.opened_at, i.id));
        infos
    }

    pub async fn is_open(&self, tunnel_id: Uuid) -> bool {
        let tunnels = self.tunnels.lock().await;
        tunnels
            .get(&tunnel_id)
            .is_some_and(|t| !t.state.load(Ordering::SeqCst))
    }

    /// Background task: closes tunnels on matching `RevocationEvent`.
    ///
    /// `Lagged` is treated as a fail-closed signal and closes every tunnel.
    pub fn spawn_revocation_watcher(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let mut rx = self.bus.subscribe();
        tokio::spawn(async move {
            loop {
                match RevocationBus::recv(&mut rx).await {
                    RevocationRecv::Event(event) => {
                        let ids = {
                            let tunnels = self.tunnels.lock().await;
                            tunnels
                                .values()
                                .filter(|t| matches_event(&t.info, event.scope, event.id))
                                .map(|t| t.info.id)
                                .collect::<Vec<_>>()
                        };
                        if !ids.is_empty() {
                            tracing::info!(
                                scope = ?event.scope,
                                id = %event.id,
                                count = ids.len(),
                                "closing tunnels on revocation"
                            );
                            close_ids(&self.tunnels, &ids).await;
                        }
                    }
                    RevocationRecv::Lagged => {
                        // Missed events: local state is untrustworthy.
                        tracing::warn!("revocation stream lagged; closing all tunnels");
                        let ids = {
                            let tunnels = self.tunnels.lock().await;
                            tunnels.keys().copied().collect::<Vec<_>>()
                        };
                        close_ids(&self.tunnels, &ids).await;
                    }
                    RevocationRecv::Closed => break,
                }
            }
        })
    }
}

fn matches_event(info: &TunnelInfo, scope: RevokeScope, id: Uuid) -> bool {
    match scope {
        RevokeScope::Device => info.device_id == id,
        RevokeScope::User => info.user_id == id,
        // Tunnel id == vpn_session_id.
        RevokeScope::Grant => info.id == id,
        // Best effort: a session revocation closes that user's tunnels.
        RevokeScope::Session => info.user_id == id,
    }
}

async fn close_ids(tunnels: &Mutex<HashMap<Uuid, Tunnel>>, ids: &[Uuid]) {
    let guard = tunnels.lock().await;
    for id in ids {
        if let Some(tunnel) = guard.get(id) {
            tunnel.close();
        }
    }
}

/// Drops tombstones whose grant has expired. Closed tunnels are retained until
/// then so a revoked id cannot be re-opened with a stale grant.
fn prune(tunnels: &mut HashMap<Uuid, Tunnel>, now: DateTime<Utc>) {
    tunnels.retain(|_, t| t.info.expires_at > now);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_auth::model::Protocol;
    use core_auth::revoke::RevocationEvent;

    fn grant(user_id: Uuid, device_id: Uuid, expires_in: i64) -> ValidatedGrant {
        ValidatedGrant {
            vpn_session_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            user_id,
            device_id,
            service_id: Uuid::new_v4(),
            service_name: "internal-api".into(),
            protocol: Protocol::Tcp,
            host: "10.0.0.10".into(),
            port: 8443,
            expires_at: Utc::now() + chrono::Duration::seconds(expires_in),
        }
    }

    fn event(scope: RevokeScope, id: Uuid) -> RevocationEvent {
        RevocationEvent {
            scope,
            id,
            reason: "test".into(),
            at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn open_marks_tunnel_active() {
        let manager = TunnelManager::new(RevocationBus::new());
        let g = grant(Uuid::new_v4(), Uuid::new_v4(), 60);
        let id = g.vpn_session_id;

        let handle = manager.open(g).await.expect("opens");
        assert_eq!(handle.id(), id);
        assert!(manager.is_open(id).await);
        assert!(!handle.is_closed());
        assert_eq!(manager.active().await.len(), 1);
    }

    #[tokio::test]
    async fn duplicate_open_is_rejected() {
        let manager = TunnelManager::new(RevocationBus::new());
        let g = grant(Uuid::new_v4(), Uuid::new_v4(), 60);
        manager.open(g.clone()).await.expect("opens");
        assert_eq!(manager.open(g).await.unwrap_err(), TunnelError::AlreadyOpen);
    }

    #[tokio::test]
    async fn expired_grant_cannot_open() {
        let manager = TunnelManager::new(RevocationBus::new());
        let g = grant(Uuid::new_v4(), Uuid::new_v4(), -1);
        assert_eq!(manager.open(g).await.unwrap_err(), TunnelError::Expired);
        assert!(manager.active().await.is_empty());
    }

    #[tokio::test]
    async fn device_revocation_closes_tunnel() {
        let bus = RevocationBus::new();
        let manager = Arc::new(TunnelManager::new(bus.clone()));
        let _watcher = manager.clone().spawn_revocation_watcher();

        let device_id = Uuid::new_v4();
        let handle = manager
            .open(grant(Uuid::new_v4(), device_id, 60))
            .await
            .expect("opens");

        bus.publish(event(RevokeScope::Device, device_id));

        tokio::time::timeout(std::time::Duration::from_secs(2), handle.closed())
            .await
            .expect("closed resolves");
        assert!(handle.is_closed());
        assert!(!manager.is_open(handle.id()).await);
        assert!(manager.active().await.is_empty());
    }

    #[tokio::test]
    async fn user_revocation_only_closes_that_users_tunnel() {
        let bus = RevocationBus::new();
        let manager = Arc::new(TunnelManager::new(bus.clone()));
        let _watcher = manager.clone().spawn_revocation_watcher();

        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let alice_handle = manager
            .open(grant(alice, Uuid::new_v4(), 60))
            .await
            .expect("alice opens");
        let bob_handle = manager
            .open(grant(bob, Uuid::new_v4(), 60))
            .await
            .expect("bob opens");

        bus.publish(event(RevokeScope::User, alice));

        tokio::time::timeout(std::time::Duration::from_secs(2), alice_handle.closed())
            .await
            .expect("alice closed");
        assert!(alice_handle.is_closed());
        assert!(!bob_handle.is_closed());
        assert!(manager.is_open(bob_handle.id()).await);
    }

    #[tokio::test]
    async fn grant_revocation_closes_matching_tunnel() {
        let bus = RevocationBus::new();
        let manager = Arc::new(TunnelManager::new(bus.clone()));
        let _watcher = manager.clone().spawn_revocation_watcher();

        let g = grant(Uuid::new_v4(), Uuid::new_v4(), 60);
        let session_id = g.vpn_session_id;
        let handle = manager.open(g).await.expect("opens");

        bus.publish(event(RevokeScope::Grant, session_id));

        tokio::time::timeout(std::time::Duration::from_secs(2), handle.closed())
            .await
            .expect("closed resolves");
        assert!(!manager.is_open(session_id).await);
    }

    #[tokio::test]
    async fn lagged_stream_closes_every_tunnel() {
        let bus = RevocationBus::new();
        let manager = Arc::new(TunnelManager::new(bus.clone()));
        let _watcher = manager.clone().spawn_revocation_watcher();

        let handles = vec![
            manager
                .open(grant(Uuid::new_v4(), Uuid::new_v4(), 60))
                .await
                .expect("opens"),
            manager
                .open(grant(Uuid::new_v4(), Uuid::new_v4(), 60))
                .await
                .expect("opens"),
        ];

        // Let the watcher subscribe and block on `recv` before flooding.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Publishing is synchronous, so on the current-thread test runtime the
        // watcher cannot drain the channel and must observe `Lagged`.
        for _ in 0..300 {
            bus.publish(event(RevokeScope::User, Uuid::new_v4()));
        }

        for handle in &handles {
            tokio::time::timeout(std::time::Duration::from_secs(2), handle.closed())
                .await
                .expect("closed resolves");
            assert!(handle.is_closed());
        }
        assert!(manager.active().await.is_empty());
    }

    #[tokio::test]
    async fn revoked_tunnel_cannot_be_reopened_with_stale_grant() {
        let bus = RevocationBus::new();
        let manager = Arc::new(TunnelManager::new(bus.clone()));
        let _watcher = manager.clone().spawn_revocation_watcher();

        let g = grant(Uuid::new_v4(), Uuid::new_v4(), 60);
        let device_id = g.device_id;
        let handle = manager.open(g.clone()).await.expect("opens");

        bus.publish(event(RevokeScope::Device, device_id));
        tokio::time::timeout(std::time::Duration::from_secs(2), handle.closed())
            .await
            .expect("closed resolves");

        assert_eq!(manager.open(g).await.unwrap_err(), TunnelError::AlreadyOpen);
        assert!(!manager.is_open(handle.id()).await);
    }

    #[tokio::test]
    async fn tunnel_closes_at_expiry() {
        let manager = TunnelManager::new(RevocationBus::new());
        let handle = manager
            .open(grant(Uuid::new_v4(), Uuid::new_v4(), 1))
            .await
            .expect("opens");

        tokio::time::timeout(std::time::Duration::from_secs(5), handle.closed())
            .await
            .expect("expiry closes tunnel");
        assert!(handle.is_closed());
        assert!(!manager.is_open(handle.id()).await);
    }
}
