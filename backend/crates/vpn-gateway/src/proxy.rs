//! Single-target L4 TCP proxy.
//!
//! The listener accepts client connections and forwards each one to exactly one
//! upstream address taken from the validated grant. There is no routing table,
//! no DNS re-resolution per connection and no fallback target: when the tunnel
//! closes, every connection is dropped.

use std::io;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::tunnel::TunnelHandle;

/// Serves `listener` until the tunnel closes, proxying every accepted
/// connection to `target`.
pub async fn run_tcp_proxy(
    listener: TcpListener,
    target: (String, u16),
    handle: TunnelHandle,
) -> io::Result<()> {
    let target = Arc::new(target);
    let mut connections: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = handle.closed() => break,
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                let target = target.clone();
                let handle = handle.clone();
                connections.spawn(async move {
                    if let Err(err) = serve(client, target, handle).await {
                        tracing::debug!(peer = %peer, error = %err, "proxy connection ended");
                    }
                });
            }
            // Reap finished connections so the set does not grow unbounded.
            Some(_) = connections.join_next() => {}
        }
    }

    // Tunnel closed: drop every in-flight connection immediately.
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn serve(
    mut client: TcpStream,
    target: Arc<(String, u16)>,
    handle: TunnelHandle,
) -> io::Result<()> {
    // The only destination this proxy will ever dial.
    let mut upstream = TcpStream::connect((target.0.as_str(), target.1)).await?;

    tokio::select! {
        result = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
            result?;
        }
        _ = handle.closed() => {}
    }

    // Best-effort half-close so the peer sees a clean FIN rather than a reset.
    let _ = client.shutdown().await;
    let _ = upstream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::ValidatedGrant;
    use crate::tunnel::TunnelManager;
    use chrono::Utc;
    use core_auth::model::Protocol;
    use core_auth::revoke::RevocationBus;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use uuid::Uuid;

    async fn echo_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    fn grant(host: String, port: u16) -> ValidatedGrant {
        ValidatedGrant {
            vpn_session_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            service_name: "echo".into(),
            protocol: Protocol::Tcp,
            host,
            port,
            expires_at: Utc::now() + chrono::Duration::seconds(60),
        }
    }

    #[tokio::test]
    async fn proxies_to_the_single_target() {
        let echo = echo_server().await;
        let manager = TunnelManager::new(RevocationBus::new());
        let handle = manager
            .open(grant(echo.ip().to_string(), echo.port()))
            .await
            .expect("opens");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = listener.local_addr().expect("addr");
        let proxy = tokio::spawn(run_tcp_proxy(
            listener,
            (echo.ip().to_string(), echo.port()),
            handle.clone(),
        ));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        client.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");

        // Closing the tunnel must terminate the proxied connection.
        manager
            .open(grant("127.0.0.1".into(), echo.port()))
            .await
            .expect("second tunnel");
        drop(handle);
        proxy.abort();
    }

    #[tokio::test]
    async fn tunnel_close_ends_proxy_and_connections() {
        let echo = echo_server().await;
        let bus = RevocationBus::new();
        let manager = std::sync::Arc::new(TunnelManager::new(bus.clone()));
        let _watcher = manager.clone().spawn_revocation_watcher();

        let g = grant(echo.ip().to_string(), echo.port());
        let device_id = g.device_id;
        let handle = manager.open(g).await.expect("opens");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = listener.local_addr().expect("addr");
        let proxy = tokio::spawn(run_tcp_proxy(
            listener,
            (echo.ip().to_string(), echo.port()),
            handle.clone(),
        ));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        client.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");

        bus.publish(core_auth::revoke::RevocationEvent {
            scope: core_auth::revoke::RevokeScope::Device,
            id: device_id,
            reason: "test".into(),
            at: Utc::now(),
        });

        tokio::time::timeout(Duration::from_secs(2), proxy)
            .await
            .expect("proxy exits")
            .expect("join")
            .expect("io ok");

        // The client connection is gone: reads return EOF or an error.
        let mut tail = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut tail)).await;
        match read {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected closed connection, got {other:?}"),
        }
    }
}
