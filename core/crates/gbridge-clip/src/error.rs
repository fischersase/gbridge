//! Error types for `gbridge-clip`.

use std::fmt;

use gbridge_proto::FrameError;

/// Errors returned by clipboard backend operations, framing, or QUIC stream transfers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipError {
    /// Local OS clipboard backend failed.
    Backend(String),
    /// Wire framing or Protobuf validation error.
    Frame(FrameError),
    /// Requested lazy offer was not found or expired from the bounded outbound cache.
    OfferNotFound(String),
    /// Requested byte offset or chunk length was out of bounds.
    InvalidRange { offset: u64, total: u64 },
    /// Reassembled payload exceeded the configured maximum size (`16 MiB`).
    PayloadTooLarge { size: usize, max: usize },
    /// Reassembled payload SHA-256 did not match the announced offer digest.
    DigestMismatch,
    /// Payload MIME type is not allowed for clipboard sync.
    UnsupportedMime(String),
    /// QUIC stream transport failed or closed unexpectedly.
    Transport(String),
}

impl fmt::Display for ClipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(msg) => write!(f, "clipboard backend error: {msg}"),
            Self::Frame(err) => write!(f, "clipboard frame error: {err}"),
            Self::OfferNotFound(id) => write!(f, "clipboard offer not found: {id}"),
            Self::InvalidRange { offset, total } => {
                write!(
                    f,
                    "clipboard range offset {offset} out of bounds for {total} bytes"
                )
            }
            Self::PayloadTooLarge { size, max } => {
                write!(f, "clipboard payload {size} bytes exceeds max {max} bytes")
            }
            Self::DigestMismatch => write!(f, "clipboard payload SHA-256 digest mismatch"),
            Self::UnsupportedMime(mime) => write!(f, "unsupported clipboard MIME type: {mime}"),
            Self::Transport(msg) => write!(f, "clipboard QUIC transport error: {msg}"),
        }
    }
}

impl std::error::Error for ClipError {}

impl From<FrameError> for ClipError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}
