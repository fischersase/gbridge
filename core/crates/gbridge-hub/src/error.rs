//! Error types for `gbridge-hub`.

use std::fmt;

use gbridge_proto::FrameError;

/// Errors returned by Phone Hub controls, notifications, or Enhanced Mode Wireless Debugging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    /// Protobuf framing or validation error.
    Frame(FrameError),
    /// Referenced notification key does not exist in the active notification store.
    NotificationNotFound(String),
    /// Referenced notification does not advertise a matching inline-reply action.
    ActionNotSupported(String),
    /// Inline reply payload was empty or exceeded length limits.
    InvalidReply(String),
    /// Enhanced Mode 6-digit Wireless Debugging pairing code failed validation.
    InvalidPairingCode(String),
    /// Wireless Debugging endpoint host or TLS port was invalid.
    InvalidEndpoint(String),
    /// Legacy plaintext ADB port 5555 (`adb tcpip 5555`) is strictly forbidden (`NFR-SEC-007`).
    InsecureAdbForbidden,
    /// QUIC stream transport error.
    Transport(String),
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "hub frame error: {err}"),
            Self::NotificationNotFound(key) => write!(f, "notification not found: {key}"),
            Self::ActionNotSupported(msg) => write!(f, "notification action unsupported: {msg}"),
            Self::InvalidReply(msg) => write!(f, "invalid inline reply: {msg}"),
            Self::InvalidPairingCode(msg) => write!(f, "invalid wireless ADB pairing code: {msg}"),
            Self::InvalidEndpoint(msg) => write!(f, "invalid wireless ADB endpoint: {msg}"),
            Self::InsecureAdbForbidden => write!(
                f,
                "legacy unencrypted ADB port 5555 is strictly forbidden (NFR-SEC-007); use Android Wireless Debugging over TLS"
            ),
            Self::Transport(msg) => write!(f, "hub QUIC transport error: {msg}"),
        }
    }
}

impl std::error::Error for HubError {}

impl From<FrameError> for HubError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}
