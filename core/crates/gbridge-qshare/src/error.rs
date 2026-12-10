//! Error types for `gbridge-qshare`.

use std::fmt;

/// Errors returned by Quick Share crypto, filename sanitization, Continue On, or USB transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QShareError {
    /// Cryptographic key exchange or AES-256-GCM encryption/decryption failed.
    Crypto(String),
    /// Proposed filename was empty, contained traversal/control chars, or used a reserved name.
    UnsafeFilename(String),
    /// Destination disk does not have sufficient free space for the incoming transfer.
    InsufficientDiskSpace { required: u64, available: u64 },
    /// Referenced Quick Share transfer ID was not found.
    TransferNotFound(String),
    /// Continue On handoff URL failed strict `http://` / `https://` scheme validation.
    UnsafeUrl(String),
}

impl fmt::Display for QShareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "quick share crypto error: {msg}"),
            Self::UnsafeFilename(name) => write!(f, "unsafe quick share filename rejected: {name}"),
            Self::InsufficientDiskSpace {
                required,
                available,
            } => write!(
                f,
                "insufficient disk space: transfer requires {required} bytes, only {available} available"
            ),
            Self::TransferNotFound(id) => write!(f, "quick share transfer not found: {id}"),
            Self::UnsafeUrl(url) => write!(f, "unsafe Continue On URL rejected: {url}"),
        }
    }
}

impl std::error::Error for QShareError {}
