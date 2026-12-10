//! Encrypted QUIC/mTLS 1.3 transport, zero-PII mDNS LAN discovery, and auto-reconnect
//! for `gbridge` (`FR-PAIR-001`, `FR-PAIR-004`, `FR-PAIR-006`, `NFR-SEC-001`, `NFR-REL-001`).

pub mod discovery;
pub mod error;
pub mod reconnect;
pub mod session;

pub use discovery::{DiscoveredPeer, MdnsAdvertisement, MdnsDiscovery};
pub use error::TransportError;
pub use reconnect::{ConnectionState, ReconnectPolicy, ReconnectingClient};
pub use session::{
    ALPN_GBRIDGE_V1, ControlStream, DEFAULT_ACTIVE_HEARTBEAT, DEFAULT_IDLE_HEARTBEAT,
    HANDSHAKE_TIMEOUT, LocalNodeConfig, MAX_CONCURRENT_CONNECTIONS, PeerInfo, TransportClient,
    TransportServer, TransportSession,
};
