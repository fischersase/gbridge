//! Exponential-backoff auto-reconnect supervisor (`FR-PAIR-004`, `NFR-REL-001`, M1 Exit Gate).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::watch;

use crate::error::TransportError;
use crate::session::{PeerInfo, TransportClient, TransportSession};

/// Observable lifecycle state of a managed client connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting { attempt: usize },
    Connected(PeerInfo),
}

/// Bounded exponential-backoff configuration for reconnecting after sleep/roaming.
#[derive(Debug, Clone, Copy)]
pub struct ReconnectPolicy {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_attempts: Option<usize>,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(1000),
            max_attempts: None,
        }
    }
}

impl ReconnectPolicy {
    /// Compute the backoff delay for 1-based `attempt`, capped at `max_backoff`.
    #[must_use]
    pub fn backoff_for_attempt(&self, attempt: usize) -> Duration {
        let shift = u32::try_from(attempt.saturating_sub(1))
            .unwrap_or(16)
            .min(16);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// Managed client handle tracking connection state and performing automatic reconnection.
pub struct ReconnectingClient {
    client: TransportClient,
    policy: ReconnectPolicy,
    state_tx: watch::Sender<ConnectionState>,
}

impl ReconnectingClient {
    /// Wrap a [`TransportClient`] with a [`ReconnectPolicy`] and state broadcast channel.
    #[must_use]
    pub fn new(client: TransportClient, policy: ReconnectPolicy) -> Self {
        let (state_tx, _) = watch::channel(ConnectionState::Disconnected);
        Self {
            client,
            policy,
            state_tx,
        }
    }

    /// Subscribe to live [`ConnectionState`] transitions.
    #[must_use]
    pub fn subscribe_state(&self) -> watch::Receiver<ConnectionState> {
        self.state_tx.subscribe()
    }

    /// Current connection state snapshot.
    #[must_use]
    pub fn current_state(&self) -> ConnectionState {
        self.state_tx.borrow().clone()
    }

    /// Mark state as disconnected (e.g., after sleep/wake or peer socket drop).
    pub fn notify_disconnected(&self) {
        let _ = self.state_tx.send(ConnectionState::Disconnected);
    }

    /// Attempt to establish an authenticated [`TransportSession`] to `peer_addr`, retrying with
    /// bounded exponential backoff until connected or `policy.max_attempts` is reached.
    ///
    /// # Errors
    /// Returns the last [`TransportError`] if `max_attempts` is exhausted.
    pub async fn connect_with_retry(
        &self,
        peer_addr: SocketAddr,
    ) -> Result<TransportSession, TransportError> {
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let _ = self.state_tx.send(ConnectionState::Connecting { attempt });

            match self.client.connect(peer_addr).await {
                Ok(session) => {
                    let _ = self
                        .state_tx
                        .send(ConnectionState::Connected(session.peer().clone()));
                    return Ok(session);
                }
                Err(err) => {
                    if self.policy.max_attempts.is_some_and(|max| attempt >= max) {
                        let _ = self.state_tx.send(ConnectionState::Disconnected);
                        return Err(err);
                    }
                    let delay = self.policy.backoff_for_attempt(attempt);
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Instant;

    use gbridge_crypto::{DeviceIdentity, PairedPeer, PinnedPeerStore};
    use gbridge_proto::DevicePlatform;
    use gbridge_proto::v1::control_envelope::Payload;

    use super::*;
    use crate::session::{LocalNodeConfig, TransportServer};

    #[test]
    fn backoff_scales_exponentially_and_caps() {
        let policy = ReconnectPolicy {
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(300),
            max_attempts: Some(5),
        };
        assert_eq!(policy.backoff_for_attempt(1), Duration::from_millis(50));
        assert_eq!(policy.backoff_for_attempt(2), Duration::from_millis(100));
        assert_eq!(policy.backoff_for_attempt(3), Duration::from_millis(200));
        assert_eq!(policy.backoff_for_attempt(4), Duration::from_millis(300));
        assert_eq!(policy.backoff_for_attempt(20), Duration::from_millis(300));
    }

    /// M1 Exit Gate: Reconnect <= 3 s across 20 consecutive simulated sleep/wake cycles.
    #[tokio::test]
    async fn reconnects_across_20_sleep_wake_cycles_under_3s() {
        let desktop = DeviceIdentity::generate().expect("desktop");
        let pixel = DeviceIdentity::generate().expect("pixel");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Desktop"));
        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Pixel"));

        let server = Arc::new(
            TransportServer::bind(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                &pixel,
                server_trust,
                LocalNodeConfig::new("Pixel", DevicePlatform::Android),
            )
            .expect("bind"),
        );
        let addr = server.local_addr().expect("addr");

        let srv = Arc::clone(&server);
        let accept_loop = tokio::spawn(async move {
            for expected_cycle in 1u32..=20 {
                let mut session = srv
                    .accept_session()
                    .await
                    .expect("accept ok")
                    .expect("session");
                let env = session.recv_control().await.expect("recv heartbeat");
                match env.payload {
                    Some(Payload::Heartbeat(hb)) => assert_eq!(hb.seq, expected_cycle),
                    other => panic!("expected heartbeat #{expected_cycle}, got {other:?}"),
                }
                // Simulate sleep/wake abrupt connection drop from peer side.
                session.close(b"simulated sleep");
            }
        });

        let raw_client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Linux),
        )
        .expect("client");
        let manager = ReconnectingClient::new(
            raw_client,
            ReconnectPolicy {
                initial_backoff: Duration::from_millis(20),
                max_backoff: Duration::from_millis(250),
                max_attempts: Some(10),
            },
        );

        let mut max_cycle_ms = 0.0f64;
        for cycle in 1u32..=20 {
            let start = Instant::now();
            let mut session = manager
                .connect_with_retry(addr)
                .await
                .expect("reconnect must succeed");
            session
                .send_heartbeat(u64::from(cycle) * 100, cycle)
                .await
                .expect("send post-reconnect heartbeat");
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            if elapsed_ms > max_cycle_ms {
                max_cycle_ms = elapsed_ms;
            }
            assert!(
                elapsed_ms <= 3000.0,
                "cycle {cycle} exceeded 3 s reconnect gate: {elapsed_ms:.1} ms"
            );

            // Wait for simulated sleep drop before starting next wake cycle.
            session.wait_closed().await;
            manager.notify_disconnected();
        }

        assert!(max_cycle_ms <= 3000.0);
        accept_loop.await.expect("accept loop finished 20 cycles");
        server.close();
    }
}
