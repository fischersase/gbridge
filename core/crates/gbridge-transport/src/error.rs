//! Error types for `gbridge-transport`.

use std::{fmt, io};

use gbridge_crypto::CryptoError;
use gbridge_proto::FrameError;

/// Errors returned by QUIC transport, mDNS discovery, and control handshake operations.
#[derive(Debug)]
pub enum TransportError {
    /// Cryptographic or mTLS configuration failure.
    Crypto(CryptoError),
    /// Wire framing or Protobuf decode failure.
    Protocol(FrameError),
    /// Underlying OS socket or stream I/O error.
    Io(io::Error),
    /// QUIC connection initiation or runtime transport error.
    Quic(String),
    /// Handshake did not complete within [`crate::HANDSHAKE_TIMEOUT`].
    HandshakeTimeout,
    /// Peer rejected the stream-0 `Hello` handshake.
    HandshakeRejected(String),
    /// No overlapping wire protocol version exists with the peer.
    ProtocolVersionMismatch,
    /// Application-level `Hello.device_id` did not match the mTLS peer certificate fingerprint.
    PeerIdentityMismatch,
    /// mDNS service discovery or advertisement failed.
    Discovery(String),
    /// Session or server was closed.
    Disconnected,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Quic(msg) => write!(f, "QUIC error: {msg}"),
            Self::HandshakeTimeout => write!(f, "control handshake timed out"),
            Self::HandshakeRejected(reason) => write!(f, "handshake rejected: {reason}"),
            Self::ProtocolVersionMismatch => write!(f, "incompatible protocol version"),
            Self::PeerIdentityMismatch => {
                write!(
                    f,
                    "Hello device_id does not match mTLS certificate identity"
                )
            }
            Self::Discovery(msg) => write!(f, "mDNS discovery error: {msg}"),
            Self::Disconnected => write!(f, "transport disconnected"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<CryptoError> for TransportError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<FrameError> for TransportError {
    fn from(value: FrameError) -> Self {
        Self::Protocol(value)
    }
}

impl From<io::Error> for TransportError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
