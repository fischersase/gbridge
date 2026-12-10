//! Pinned mutual-TLS 1.3 QUIC sessions (`quinn`) with stream-0 `Hello`/`HelloAck` handshake.
//!
//! Enforces `threat-model.md` Section 4 B1 controls:
//! - Mutual TLS 1.3 with pinned Ed25519 keys (no TLS 1.2, no session ticket bypass).
//! - Stream-0 `Hello`/`HelloAck` verification completed before transitioning to `Connected`
//!   (handling TLS 1.3 1-RTT post-client-cert alert timing discovered in Spike S1).
//! - Cryptographic binding between `Hello.device_id` and the mTLS peer certificate fingerprint.
//! - Bounded concurrent connection slots (`MAX_CONCURRENT_CONNECTIONS = 4`) and 3 s handshake deadline.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use gbridge_crypto::{
    DeviceFingerprint, DeviceIdentity, PinnedPeerStore, build_pinned_client_tls_config,
    build_pinned_server_tls_config, extract_ed25519_public_key_from_cert,
};
use gbridge_proto::v1::control_envelope::Payload;
use gbridge_proto::{
    Capabilities, DevicePlatform, FrameError, MAX_CONTROL_FRAME_BYTES,
    MIN_SUPPORTED_PROTOCOL_VERSION, Message, PROTOCOL_VERSION, encode_control_frame,
    negotiate_protocol_version, v1,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, IdleTimeout, RecvStream, SendStream, ServerConfig,
    TransportConfig,
};
use rustls::pki_types::CertificateDer;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::error::TransportError;

/// ALPN identifier for `gbridge` v1 multiplexed QUIC sessions.
pub const ALPN_GBRIDGE_V1: &[u8] = b"gbridge/1";

/// Maximum concurrent active connections accepted by a node (`threat-model.md` Section 4 B1).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 4;

/// Maximum time allowed for QUIC mTLS + stream-0 `Hello`/`HelloAck` completion.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// Adaptive heartbeat cadence while actively connected (`core-specification.md` Section 3.1).
pub const DEFAULT_ACTIVE_HEARTBEAT: Duration = Duration::from_secs(15);

/// Adaptive heartbeat cadence while idle to align with Android Doze maintenance windows.
pub const DEFAULT_IDLE_HEARTBEAT: Duration = Duration::from_secs(90);

/// Local endpoint metadata and QUIC timing configuration.
#[derive(Debug, Clone)]
pub struct LocalNodeConfig {
    pub display_name: String,
    pub platform: DevicePlatform,
    pub capabilities: Capabilities,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub keepalive_interval: Duration,
}

impl LocalNodeConfig {
    /// Construct a default configuration for the local OS platform.
    #[must_use]
    pub fn new(display_name: impl Into<String>, platform: DevicePlatform) -> Self {
        Self {
            display_name: display_name.into(),
            platform,
            capabilities: Capabilities {
                virtual_drive: true,
                notifications: true,
                clipboard_base: true,
                clipboard_enhanced: false,
                app_streaming: false,
                quick_share: false,
            },
            handshake_timeout: HANDSHAKE_TIMEOUT,
            idle_timeout: Duration::from_secs(30),
            keepalive_interval: DEFAULT_ACTIVE_HEARTBEAT,
        }
    }
}

/// Verified metadata for a connected peer after mTLS + stream-0 `Hello`/`HelloAck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub device_id: String,
    pub display_name: String,
    pub platform: DevicePlatform,
    pub capabilities: Capabilities,
    pub negotiated_version: u32,
    pub fingerprint: DeviceFingerprint,
}

/// Length-prefixed Protobuf stream-0 control channel (`MAX_CONTROL_FRAME_BYTES` bounded).
pub struct ControlStream {
    send: SendStream,
    recv: RecvStream,
    next_seq: AtomicU64,
}

impl ControlStream {
    const fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            next_seq: AtomicU64::new(1),
        }
    }

    /// Encode and send a control payload with a monotonically increasing sequence number.
    ///
    /// # Errors
    /// Returns [`TransportError`] if encoding exceeds frame bounds or writing fails.
    pub async fn send_payload(&mut self, payload: Payload) -> Result<u64, TransportError> {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let env = v1::ControlEnvelope {
            seq,
            payload: Some(payload),
        };
        self.send_envelope(&env).await?;
        Ok(seq)
    }

    /// Encode and write a complete framed [`v1::ControlEnvelope`].
    ///
    /// # Errors
    /// Returns [`TransportError`] on frame error or stream write failure.
    pub async fn send_envelope(
        &mut self,
        envelope: &v1::ControlEnvelope,
    ) -> Result<(), TransportError> {
        let framed = encode_control_frame(envelope)?;
        self.send
            .write_all(&framed)
            .await
            .map_err(|err| TransportError::Quic(err.to_string()))?;
        Ok(())
    }

    /// Read and decode one length-prefixed [`v1::ControlEnvelope`], rejecting oversized headers
    /// before allocating memory.
    ///
    /// # Errors
    /// Returns [`TransportError`] on disconnect, oversized header, or invalid Protobuf bytes.
    pub async fn recv_envelope(&mut self) -> Result<v1::ControlEnvelope, TransportError> {
        let mut header = [0u8; 4];
        self.recv
            .read_exact(&mut header)
            .await
            .map_err(|_| TransportError::Disconnected)?;
        let payload_len = u32::from_be_bytes(header) as usize;
        if payload_len > MAX_CONTROL_FRAME_BYTES {
            return Err(TransportError::Protocol(FrameError::FrameTooLarge {
                len: payload_len,
                max: MAX_CONTROL_FRAME_BYTES,
            }));
        }
        let mut body = vec![0u8; payload_len];
        self.recv
            .read_exact(&mut body)
            .await
            .map_err(|_| TransportError::Disconnected)?;
        v1::ControlEnvelope::decode(body.as_slice())
            .map_err(|err| TransportError::Protocol(FrameError::InvalidPayload(err.to_string())))
    }
}

/// Authenticated, handshake-verified QUIC/mTLS 1.3 session with a paired peer.
pub struct TransportSession {
    conn: Connection,
    control: ControlStream,
    peer: PeerInfo,
    _slot_permit: Option<OwnedSemaphorePermit>,
}

impl TransportSession {
    /// Verified remote peer metadata.
    #[must_use]
    pub const fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    /// Underlying QUIC connection for opening multiplexed feature streams (VFS, Clipboard, Notifs).
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Mutable handle to the stream-0 control channel.
    pub const fn control_mut(&mut self) -> &mut ControlStream {
        &mut self.control
    }

    /// Send a stream-0 `Heartbeat` control message.
    ///
    /// # Errors
    /// Returns [`TransportError`] if the stream is closed.
    pub async fn send_heartbeat(
        &mut self,
        monotonic_ms: u64,
        heartbeat_seq: u32,
    ) -> Result<u64, TransportError> {
        self.control
            .send_payload(Payload::Heartbeat(v1::Heartbeat {
                monotonic_ms,
                seq: heartbeat_seq,
            }))
            .await
    }

    /// Send a stream-0 `FeatureToggle` synchronization message (`FR-PAIR-006`).
    ///
    /// # Errors
    /// Returns [`TransportError`] if the stream is closed.
    pub async fn send_feature_toggle(
        &mut self,
        feature: v1::FeatureKind,
        enabled: bool,
    ) -> Result<u64, TransportError> {
        self.control
            .send_payload(Payload::FeatureToggle(v1::FeatureToggle {
                feature: feature as i32,
                enabled,
            }))
            .await
    }

    /// Send an immediate `Unpair` revocation message, flush stream 0, and close QUIC (`FR-PAIR-006`).
    ///
    /// # Errors
    /// Returns [`TransportError`] if writing the notice fails before closing.
    pub async fn send_unpair_and_close(
        &mut self,
        reason: impl Into<String>,
    ) -> Result<(), TransportError> {
        let res = self
            .control
            .send_payload(Payload::Unpair(v1::Unpair {
                reason: reason.into(),
            }))
            .await;
        // Finish stream 0 and wait briefly for peer acknowledgement/closure so the Unpair
        // notice is not aborted by an immediate QUIC CONNECTION_CLOSE frame.
        let _ = self.control.send.finish();
        let _ = timeout(Duration::from_millis(250), self.conn.closed()).await;
        self.close(b"unpaired");
        res.map(|_| ())
    }

    /// Receive the next stream-0 control envelope.
    ///
    /// # Errors
    /// Returns [`TransportError`] on disconnect or malformed frame.
    pub async fn recv_control(&mut self) -> Result<v1::ControlEnvelope, TransportError> {
        self.control.recv_envelope().await
    }

    /// Returns `true` if the QUIC connection has closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    /// Wait until the underlying QUIC connection closes.
    pub async fn wait_closed(&self) {
        let _ = self.conn.closed().await;
    }

    /// Gracefully close the QUIC session with an application reason.
    pub fn close(&self, reason: &[u8]) {
        self.conn.close(0u32.into(), reason);
    }
}

/// Pinned mTLS 1.3 QUIC server enforcing bounded slots and stream-0 `Hello` negotiation.
pub struct TransportServer {
    endpoint: Endpoint,
    local_device_id: String,
    node_cfg: LocalNodeConfig,
    slots: Arc<Semaphore>,
}

impl TransportServer {
    /// Bind a pinned mTLS 1.3 QUIC listener on `bind_addr`.
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS configuration or UDP binding fails.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &DeviceIdentity,
        trust: Arc<PinnedPeerStore>,
        node_cfg: LocalNodeConfig,
    ) -> Result<Self, TransportError> {
        let tls = build_pinned_server_tls_config(identity, trust, &[ALPN_GBRIDGE_V1])?;
        let quic_crypto =
            QuicServerConfig::try_from(tls).map_err(|err| TransportError::Quic(err.to_string()))?;
        let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_cfg.transport_config(build_quic_transport_config(
            node_cfg.idle_timeout,
            node_cfg.keepalive_interval,
        )?);

        let endpoint = Endpoint::server(server_cfg, bind_addr)?;
        Ok(Self {
            endpoint,
            local_device_id: identity.device_id(),
            node_cfg,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
        })
    }

    /// Bound local UDP socket address.
    ///
    /// # Errors
    /// Returns [`TransportError::Io`] if querying the OS socket address fails.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Accept the next incoming connection, enforcing slot bounds, mTLS pinning, and stream-0 `Hello`.
    ///
    /// Returns `Ok(None)` when the server endpoint has been shut down.
    /// Unauthenticated, timed-out, or over-capacity peers are rejected internally and return `Err`.
    ///
    /// # Errors
    /// Returns [`TransportError`] if an incoming peer fails mTLS, exceeds slot limits, or fails `Hello`.
    pub async fn accept_session(&self) -> Result<Option<TransportSession>, TransportError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };

        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            incoming.refuse();
            return Err(TransportError::HandshakeRejected(
                "max concurrent connections reached".to_owned(),
            ));
        };

        let handshake_limit = self.node_cfg.handshake_timeout;
        let conn = timeout(handshake_limit, incoming)
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
            .map_err(|err| TransportError::Quic(err.to_string()))?;

        let peer_fp = extract_peer_fingerprint(&conn)?;
        let (send, recv) = timeout(handshake_limit, conn.accept_bi())
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
            .map_err(|err| TransportError::Quic(err.to_string()))?;
        let mut control = ControlStream::new(send, recv);

        let hello_env = timeout(handshake_limit, control.recv_envelope())
            .await
            .map_err(|_| TransportError::HandshakeTimeout)??;
        let Some(Payload::Hello(hello)) = hello_env.payload else {
            conn.close(2u32.into(), b"expected Hello");
            return Err(TransportError::HandshakeRejected(
                "first stream-0 message was not Hello".to_owned(),
            ));
        };

        // Bind application-layer device_id strictly to the verified mTLS certificate fingerprint.
        if hello.device_id != peer_fp.short_device_id() {
            conn.close(3u32.into(), b"identity mismatch");
            return Err(TransportError::PeerIdentityMismatch);
        }

        let negotiated = negotiate_protocol_version(
            MIN_SUPPORTED_PROTOCOL_VERSION,
            PROTOCOL_VERSION,
            hello.min_supported_version,
            hello.protocol_version,
        );
        let Some(negotiated_version) = negotiated else {
            let _ = control
                .send_payload(Payload::HelloAck(v1::HelloAck {
                    negotiated_version: 0,
                    device_id: self.local_device_id.clone(),
                    display_name: self.node_cfg.display_name.clone(),
                    platform: v1::DevicePlatform::from(self.node_cfg.platform) as i32,
                    capabilities: Some(self.node_cfg.capabilities.into()),
                    accepted: false,
                    reject_reason: "incompatible protocol version".to_owned(),
                }))
                .await;
            conn.close(4u32.into(), b"version mismatch");
            return Err(TransportError::ProtocolVersionMismatch);
        };

        let peer_platform = v1::DevicePlatform::try_from(hello.platform)
            .map_err(|_| {
                TransportError::Protocol(FrameError::InvalidPayload("unknown platform".into()))
            })
            .and_then(|p| DevicePlatform::try_from(p).map_err(TransportError::Protocol))?;

        control
            .send_payload(Payload::HelloAck(v1::HelloAck {
                negotiated_version,
                device_id: self.local_device_id.clone(),
                display_name: self.node_cfg.display_name.clone(),
                platform: v1::DevicePlatform::from(self.node_cfg.platform) as i32,
                capabilities: Some(self.node_cfg.capabilities.into()),
                accepted: true,
                reject_reason: String::new(),
            }))
            .await?;

        let peer = PeerInfo {
            device_id: hello.device_id,
            display_name: hello.display_name,
            platform: peer_platform,
            capabilities: hello
                .capabilities
                .map(Capabilities::from)
                .unwrap_or_default(),
            negotiated_version,
            fingerprint: peer_fp,
        };

        Ok(Some(TransportSession {
            conn,
            control,
            peer,
            _slot_permit: Some(permit),
        }))
    }

    /// Close the server endpoint and reject further incoming connections.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"server shutdown");
    }
}

/// Pinned mTLS 1.3 QUIC client initiating authenticated sessions.
#[derive(Clone)]
pub struct TransportClient {
    endpoint: Endpoint,
    local_device_id: String,
    node_cfg: LocalNodeConfig,
}

impl TransportClient {
    /// Create a pinned mTLS 1.3 QUIC client endpoint bound to an ephemeral local UDP port.
    ///
    /// # Errors
    /// Returns [`TransportError`] if TLS configuration or UDP binding fails.
    pub fn new(
        identity: &DeviceIdentity,
        trust: Arc<PinnedPeerStore>,
        node_cfg: LocalNodeConfig,
    ) -> Result<Self, TransportError> {
        let tls = build_pinned_client_tls_config(identity, trust, &[ALPN_GBRIDGE_V1])?;
        let quic_crypto =
            QuicClientConfig::try_from(tls).map_err(|err| TransportError::Quic(err.to_string()))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_quic_transport_config(
            node_cfg.idle_timeout,
            node_cfg.keepalive_interval,
        )?);

        let mut endpoint = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self {
            endpoint,
            local_device_id: identity.device_id(),
            node_cfg,
        })
    }

    /// Connect to `peer_addr`, complete mTLS 1.3 + stream-0 `Hello`/`HelloAck`, and verify identity.
    ///
    /// # Errors
    /// Returns [`TransportError`] if mTLS fails, handshake times out, or peer rejects `Hello`.
    pub async fn connect(&self, peer_addr: SocketAddr) -> Result<TransportSession, TransportError> {
        let handshake_limit = self.node_cfg.handshake_timeout;
        let connecting = self
            .endpoint
            .connect(peer_addr, "localhost")
            .map_err(|err| TransportError::Quic(err.to_string()))?;

        let conn = timeout(handshake_limit, connecting)
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
            .map_err(|err| TransportError::Quic(err.to_string()))?;

        let server_fp = extract_peer_fingerprint(&conn)?;
        let (send, recv) = timeout(handshake_limit, conn.open_bi())
            .await
            .map_err(|_| TransportError::HandshakeTimeout)?
            .map_err(|err| TransportError::Quic(err.to_string()))?;
        let mut control = ControlStream::new(send, recv);

        control
            .send_payload(Payload::Hello(v1::Hello {
                protocol_version: PROTOCOL_VERSION,
                min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION,
                device_id: self.local_device_id.clone(),
                display_name: self.node_cfg.display_name.clone(),
                platform: v1::DevicePlatform::from(self.node_cfg.platform) as i32,
                capabilities: Some(self.node_cfg.capabilities.into()),
            }))
            .await?;

        // Waiting for HelloAck ensures post-client-cert TLS alerts are always observed before
        // reporting `Connected` (Spike S1 TLS 1.3 1-RTT finding).
        let ack_env = timeout(handshake_limit, control.recv_envelope())
            .await
            .map_err(|_| TransportError::HandshakeTimeout)??;
        let Some(Payload::HelloAck(ack)) = ack_env.payload else {
            conn.close(2u32.into(), b"expected HelloAck");
            return Err(TransportError::HandshakeRejected(
                "server response was not HelloAck".to_owned(),
            ));
        };

        if !ack.accepted {
            conn.close(4u32.into(), b"rejected");
            return Err(TransportError::HandshakeRejected(ack.reject_reason));
        }

        if ack.device_id != server_fp.short_device_id() {
            conn.close(3u32.into(), b"server identity mismatch");
            return Err(TransportError::PeerIdentityMismatch);
        }

        if !(MIN_SUPPORTED_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&ack.negotiated_version) {
            conn.close(4u32.into(), b"unsupported negotiated version");
            return Err(TransportError::ProtocolVersionMismatch);
        }

        let peer_platform = v1::DevicePlatform::try_from(ack.platform)
            .map_err(|_| {
                TransportError::Protocol(FrameError::InvalidPayload("unknown platform".into()))
            })
            .and_then(|p| DevicePlatform::try_from(p).map_err(TransportError::Protocol))?;

        let peer = PeerInfo {
            device_id: ack.device_id,
            display_name: ack.display_name,
            platform: peer_platform,
            capabilities: ack.capabilities.map(Capabilities::from).unwrap_or_default(),
            negotiated_version: ack.negotiated_version,
            fingerprint: server_fp,
        };

        Ok(TransportSession {
            conn,
            control,
            peer,
            _slot_permit: None,
        })
    }

    /// Close the client QUIC endpoint.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"client shutdown");
    }
}

fn build_quic_transport_config(
    idle_timeout: Duration,
    keepalive_interval: Duration,
) -> Result<Arc<TransportConfig>, TransportError> {
    let mut cfg = TransportConfig::default();
    let idle =
        IdleTimeout::try_from(idle_timeout).map_err(|err| TransportError::Quic(err.to_string()))?;
    cfg.max_idle_timeout(Some(idle));
    cfg.keep_alive_interval(Some(keepalive_interval));
    cfg.max_concurrent_bidi_streams(128u32.into());
    Ok(Arc::new(cfg))
}

fn extract_peer_fingerprint(conn: &Connection) -> Result<DeviceFingerprint, TransportError> {
    let identity = conn
        .peer_identity()
        .ok_or(TransportError::PeerIdentityMismatch)?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| TransportError::PeerIdentityMismatch)?;
    let leaf = certs.first().ok_or(TransportError::PeerIdentityMismatch)?;
    let pub_key = extract_ed25519_public_key_from_cert(leaf.as_ref())?;
    Ok(DeviceFingerprint::from_ed25519_public_key(&pub_key))
}

#[cfg(test)]
mod tests {
    use gbridge_crypto::PairedPeer;

    use super::*;

    fn loopback_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    #[tokio::test]
    async fn paired_peers_complete_mtls_hello_and_exchange_control_frames() {
        let desktop = DeviceIdentity::generate().expect("desktop id");
        let pixel = DeviceIdentity::generate().expect("pixel id");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Workstation"));

        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Pixel 10 Pro"));

        let server = TransportServer::bind(
            loopback_addr(),
            &pixel,
            server_trust,
            LocalNodeConfig::new("Pixel 10 Pro", DevicePlatform::Android),
        )
        .expect("bind server");
        let addr = server.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let mut session = server
                .accept_session()
                .await
                .expect("accept")
                .expect("session");
            assert_eq!(session.peer().display_name, "Workstation");
            assert_eq!(session.peer().platform, DevicePlatform::Linux);
            assert_eq!(session.peer().negotiated_version, PROTOCOL_VERSION);

            let hb = session.recv_control().await.expect("recv heartbeat");
            assert!(matches!(hb.payload, Some(Payload::Heartbeat(_))));

            let toggle = session.recv_control().await.expect("recv toggle");
            assert!(matches!(
                toggle.payload,
                Some(Payload::FeatureToggle(v1::FeatureToggle {
                    enabled: false,
                    ..
                }))
            ));

            let unpair = session.recv_control().await.expect("recv unpair");
            assert!(matches!(unpair.payload, Some(Payload::Unpair(_))));
            session.close(b"unpair ack");
            server.close();
        });

        let client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Workstation", DevicePlatform::Linux),
        )
        .expect("client");
        let mut session = client.connect(addr).await.expect("connect");
        assert_eq!(session.peer().display_name, "Pixel 10 Pro");
        assert_eq!(session.peer().fingerprint, pixel.fingerprint());

        session.send_heartbeat(1234, 1).await.expect("heartbeat");
        session
            .send_feature_toggle(v1::FeatureKind::Clipboard, false)
            .await
            .expect("toggle");
        session
            .send_unpair_and_close("user_revoked")
            .await
            .expect("unpair");

        server_task.await.expect("server join");
        client.close();
    }

    #[tokio::test]
    async fn unpaired_and_revoked_peers_are_rejected_with_zero_control_messages() {
        let desktop = DeviceIdentity::generate().expect("desktop");
        let pixel = DeviceIdentity::generate().expect("pixel");
        let rogue = DeviceIdentity::generate().expect("rogue");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Desktop"));

        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Pixel"));

        let server = Arc::new(
            TransportServer::bind(
                loopback_addr(),
                &pixel,
                Arc::clone(&server_trust),
                LocalNodeConfig::new("Pixel", DevicePlatform::Android),
            )
            .expect("bind"),
        );
        let addr = server.local_addr().expect("addr");

        // 1. Rogue unpaired client must fail connect() and server must reject it pre-control.
        let srv = Arc::clone(&server);
        let rogue_srv = tokio::spawn(async move { srv.accept_session().await });

        let rogue_client = TransportClient::new(
            &rogue,
            Arc::clone(&client_trust),
            LocalNodeConfig::new("Rogue", DevicePlatform::Windows),
        )
        .expect("rogue client");
        assert!(
            rogue_client.connect(addr).await.is_err(),
            "unpaired peer must fail handshake"
        );
        assert!(
            rogue_srv.await.expect("join").is_err(),
            "server must reject unpaired peer"
        );

        // 2. Revoking paired desktop immediately rejects subsequent reconnect (FR-PAIR-006).
        assert!(server_trust.revoke_peer(&desktop.fingerprint()));
        let srv2 = Arc::clone(&server);
        let revoked_srv = tokio::spawn(async move { srv2.accept_session().await });

        let desktop_client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Linux),
        )
        .expect("desktop client");
        assert!(
            desktop_client.connect(addr).await.is_err(),
            "revoked peer must fail handshake"
        );
        assert!(
            revoked_srv.await.expect("join").is_err(),
            "server must reject revoked peer"
        );
        server.close();
    }

    #[tokio::test]
    async fn enforces_bounded_concurrent_connection_slots() {
        let desktop = DeviceIdentity::generate().expect("desktop");
        let pixel = DeviceIdentity::generate().expect("pixel");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Desktop"));
        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Pixel"));

        let server = Arc::new(
            TransportServer::bind(
                loopback_addr(),
                &pixel,
                server_trust,
                LocalNodeConfig::new("Pixel", DevicePlatform::Android),
            )
            .expect("bind"),
        );
        let addr = server.local_addr().expect("addr");
        let client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Linux),
        )
        .expect("client");

        let mut server_sessions = Vec::new();
        let mut client_sessions = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            let srv = Arc::clone(&server);
            let accept_task = tokio::spawn(async move { srv.accept_session().await });
            let cs = client.connect(addr).await.expect("within slot limit");
            let ss = accept_task
                .await
                .expect("join")
                .expect("accept ok")
                .expect("some session");
            client_sessions.push(cs);
            server_sessions.push(ss);
        }

        // 5th concurrent connection must be refused while all 4 slots are held.
        let srv = Arc::clone(&server);
        let fifth_accept = tokio::spawn(async move { srv.accept_session().await });
        assert!(
            client.connect(addr).await.is_err(),
            "5th connection should be refused when slots are full"
        );
        assert!(matches!(
            fifth_accept.await.expect("join"),
            Err(TransportError::HandshakeRejected(_))
        ));

        drop(client_sessions);
        drop(server_sessions);
        server.close();
    }
}
