//! Cryptographic identity, QR + 6-digit SAS pairing, pinned mTLS 1.3 verification,
//! and OS keyring credential storage for `gbridge` (`NFR-SEC-001`, `NFR-SEC-002`).

pub mod error;
pub mod identity;
pub mod keystore;
pub mod pairing;
pub mod pinning;

pub use error::CryptoError;
pub use identity::{DeviceFingerprint, DeviceIdentity};
pub use keystore::{MemorySecretStore, OsKeyringStore, SecretStore};
pub use pairing::{
    PairingQrPayload, PairingSession, PairingTranscript, derive_sas_and_confirm_key,
    verify_transcript_mac,
};
pub use pinning::{
    PairedPeer, PinnedPeerStore, build_pinned_client_tls_config, build_pinned_server_tls_config,
    extract_ed25519_public_key_from_cert,
};

/// Installs the audited `ring` [`rustls::crypto::CryptoProvider`] process-wide so TLS clients
/// (`reqwest`, `quinn`, `rustls`) never panic on lazy provider selection.
#[allow(deprecated)]
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
