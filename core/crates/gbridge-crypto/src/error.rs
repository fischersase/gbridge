//! Error types for `gbridge-crypto`.

use std::fmt;

/// Cryptographic, pairing, certificate, or keyring error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Failed to generate random bytes or cryptographic key material.
    KeyGeneration(String),
    /// Supplied key bytes, signature, or fingerprint were malformed.
    InvalidKeyMaterial(String),
    /// QR pairing URI failed syntax or field validation.
    InvalidPairingUri(String),
    /// Pairing confirmation MAC did not match (possible MITM or corrupted transcript).
    TranscriptVerificationFailed,
    /// X.509 certificate creation, parsing, or TLS config failed.
    Certificate(String),
    /// OS keyring / secret storage error.
    SecretStore(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyGeneration(msg) => write!(f, "key generation failed: {msg}"),
            Self::InvalidKeyMaterial(msg) => write!(f, "invalid key material: {msg}"),
            Self::InvalidPairingUri(msg) => write!(f, "invalid pairing URI: {msg}"),
            Self::TranscriptVerificationFailed => {
                write!(f, "pairing transcript verification failed")
            }
            Self::Certificate(msg) => write!(f, "certificate error: {msg}"),
            Self::SecretStore(msg) => write!(f, "secret store error: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}
