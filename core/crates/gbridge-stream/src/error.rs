//! Error types for `gbridge-stream`.

use std::fmt;

use gbridge_proto::FrameError;

/// Errors returned by Cast My Apps catalog, session lifecycle, artifact verification, or transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    /// Wire framing or Protobuf error.
    Frame(FrameError),
    /// Package name failed strict Android identifier validation.
    InvalidPackageName(String),
    /// Stream session ID does not exist.
    SessionNotFound(String),
    /// Concurrent active window limit reached.
    ConcurrencyLimitReached { max: usize },
    /// Requested virtual display width, height, or DPI is out of bounds.
    InvalidGeometry(String),
    /// Legacy unencrypted ADB port `5555` is strictly forbidden (`NFR-SEC-007`).
    InsecureAdbForbidden,
    /// Pinned `scrcpy-server` binary failed SHA-256 verification (`ADR-0004`).
    ArtifactChecksumMismatch,
    /// QUIC Stream-4 transport error.
    Transport(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "stream frame error: {err}"),
            Self::InvalidPackageName(pkg) => write!(f, "invalid Android package name: {pkg}"),
            Self::SessionNotFound(id) => write!(f, "stream session not found: {id}"),
            Self::ConcurrencyLimitReached { max } => {
                write!(f, "maximum concurrent app windows ({max}) reached")
            }
            Self::InvalidGeometry(msg) => write!(f, "invalid virtual display geometry: {msg}"),
            Self::InsecureAdbForbidden => write!(
                f,
                "legacy unencrypted ADB port 5555 is strictly forbidden (NFR-SEC-007)"
            ),
            Self::ArtifactChecksumMismatch => {
                write!(
                    f,
                    "pinned scrcpy-server SHA-256 checksum verification failed"
                )
            }
            Self::Transport(msg) => write!(f, "stream QUIC transport error: {msg}"),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<FrameError> for StreamError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}
