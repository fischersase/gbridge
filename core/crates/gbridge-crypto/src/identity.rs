//! Per-device Ed25519 identity, opaque zero-PII fingerprints, and self-signed TLS 1.3 certs.

use std::fmt;

use rcgen::{CertificateParams, DnType, IsCa, KeyPair, PKCS_ED25519};
use ring::digest::{self, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keystore::SecretStore;

/// Default keyring account name for the local device's Ed25519 identity key.
pub const IDENTITY_SECRET_ACCOUNT: &str = "device-ed25519-pkcs8-v1";

/// 32-byte SHA-256 fingerprint of a device's raw 32-byte Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceFingerprint([u8; 32]);

impl DeviceFingerprint {
    /// Derive a fingerprint directly from a raw 32-byte Ed25519 public key.
    #[must_use]
    pub fn from_ed25519_public_key(public_key: &[u8; 32]) -> Self {
        let digest = digest::digest(&SHA256, public_key);
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        Self(out)
    }

    /// Raw 32-byte fingerprint digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Full 64-character lowercase hexadecimal representation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// Parse a 64-character hexadecimal fingerprint.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeyMaterial`] if the string is not 64 valid hex digits.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        if hex.len() != 64 || !hex.is_ascii() {
            return Err(CryptoError::InvalidKeyMaterial(
                "fingerprint must be 64 ASCII hex characters".to_owned(),
            ));
        }
        let mut out = [0u8; 32];
        for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let s = std::str::from_utf8(chunk).map_err(|_| {
                CryptoError::InvalidKeyMaterial("non-UTF8 fingerprint bytes".to_owned())
            })?;
            out[idx] = u8::from_str_radix(s, 16).map_err(|_| {
                CryptoError::InvalidKeyMaterial("invalid hex digit in fingerprint".to_owned())
            })?;
        }
        Ok(Self(out))
    }

    /// Opaque 16-hex-character (64-bit) device identifier safe for zero-PII mDNS TXT records.
    #[must_use]
    pub fn short_device_id(&self) -> String {
        let mut out = String::with_capacity(16);
        for b in &self.0[..8] {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

impl fmt::Display for DeviceFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for DeviceFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceFingerprint({})", self.short_device_id())
    }
}

/// Long-lived Ed25519 identity for a `gbridge` desktop or Android device.
///
/// Private key bytes are held in a [`Zeroizing`] buffer and never exposed via `Debug`/`Display`.
pub struct DeviceIdentity {
    pkcs8_der: Zeroizing<Vec<u8>>,
    public_key: [u8; 32],
    fingerprint: DeviceFingerprint,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.fingerprint.short_device_id())
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl DeviceIdentity {
    /// Generate a fresh Ed25519 device identity using the OS CSPRNG.
    ///
    /// # Errors
    /// Returns [`CryptoError::KeyGeneration`] if CSPRNG or PKCS#8 generation fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        Self::from_pkcs8_der(doc.as_ref())
    }

    /// Reconstruct a [`DeviceIdentity`] from PKCS#8 DER bytes loaded from an OS keyring.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeyMaterial`] if the bytes are not a valid Ed25519 PKCS#8 key.
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self, CryptoError> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_der)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der))
            .map_err(|e| CryptoError::InvalidKeyMaterial(e.to_string()))?;
        let pub_bytes: [u8; 32] = key_pair.public_key().as_ref().try_into().map_err(|_| {
            CryptoError::InvalidKeyMaterial("unexpected Ed25519 public key length".to_owned())
        })?;
        let fingerprint = DeviceFingerprint::from_ed25519_public_key(&pub_bytes);
        Ok(Self {
            pkcs8_der: Zeroizing::new(pkcs8_der.to_vec()),
            public_key: pub_bytes,
            fingerprint,
        })
    }

    /// Load an existing identity from `store`, or generate and persist a new one if absent.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if secret storage or key generation fails.
    pub fn load_or_create(store: &dyn SecretStore, account: &str) -> Result<Self, CryptoError> {
        if let Some(existing) = store.get_secret(account)? {
            return Self::from_pkcs8_der(&existing);
        }
        let identity = Self::generate()?;
        store.set_secret(account, &identity.pkcs8_der)?;
        Ok(identity)
    }

    /// Raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// SHA-256 fingerprint of [`Self::public_key`].
    #[must_use]
    pub const fn fingerprint(&self) -> DeviceFingerprint {
        self.fingerprint
    }

    /// Opaque 16-char zero-PII device identifier.
    #[must_use]
    pub fn device_id(&self) -> String {
        self.fingerprint.short_device_id()
    }

    /// Sign an arbitrary message with this device's Ed25519 private key.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeyMaterial`] if the stored key fails to reload.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64], CryptoError> {
        let kp = Ed25519KeyPair::from_pkcs8(&self.pkcs8_der)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(&self.pkcs8_der))
            .map_err(|e| CryptoError::InvalidKeyMaterial(e.to_string()))?;
        let sig = kp.sign(message);
        let out: [u8; 64] = sig
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyMaterial("invalid signature length".to_owned()))?;
        Ok(out)
    }

    /// Derive a self-signed Ed25519 X.509 certificate and private key for mutual-TLS 1.3.
    ///
    /// # Errors
    /// Returns [`CryptoError::Certificate`] if certificate encoding fails.
    pub fn to_self_signed_tls_cert(
        &self,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), CryptoError> {
        let pkcs8 = PrivatePkcs8KeyDer::from(self.pkcs8_der.as_slice());
        let rcgen_key = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ED25519)
            .map_err(|e| CryptoError::Certificate(e.to_string()))?;

        let device_san = format!("{}.gbridge.local", self.device_id());
        let mut params = CertificateParams::new(vec![device_san, "localhost".to_owned()])
            .map_err(|e| CryptoError::Certificate(e.to_string()))?;
        params.is_ca = IsCa::NoCa;
        params
            .distinguished_name
            .push(DnType::CommonName, format!("gbridge-{}", self.device_id()));

        let cert = params
            .self_signed(&rcgen_key)
            .map_err(|e| CryptoError::Certificate(e.to_string()))?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.to_vec()));
        Ok((cert.der().clone(), key_der))
    }
}

/// Verify an Ed25519 signature using a raw 32-byte public key.
///
/// # Errors
/// Returns [`CryptoError::InvalidKeyMaterial`] if verification fails.
pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    message: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    let peer_key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
    peer_key.verify(message, sig).map_err(|_| {
        CryptoError::InvalidKeyMaterial("Ed25519 signature verification failed".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemorySecretStore;

    #[test]
    fn identity_persists_in_store_and_redacts_debug() {
        let store = MemorySecretStore::new();
        let created = DeviceIdentity::load_or_create(&store, IDENTITY_SECRET_ACCOUNT)
            .expect("create identity");
        let reloaded = DeviceIdentity::load_or_create(&store, IDENTITY_SECRET_ACCOUNT)
            .expect("reload identity");

        assert_eq!(created.public_key(), reloaded.public_key());
        assert_eq!(created.fingerprint(), reloaded.fingerprint());
        assert_eq!(created.device_id().len(), 16);

        let dbg = format!("{created:?}");
        assert!(dbg.contains(&created.device_id()));
        assert!(!dbg.contains("pkcs8"));

        let sig = created.sign(b"hello gbridge").expect("sign");
        verify_ed25519_signature(reloaded.public_key(), b"hello gbridge", &sig)
            .expect("verify signature");
        assert!(verify_ed25519_signature(reloaded.public_key(), b"tampered", &sig).is_err());
    }

    #[test]
    fn fingerprint_hex_roundtrips() {
        let id = DeviceIdentity::generate().expect("gen");
        let hex = id.fingerprint().to_hex();
        assert_eq!(hex.len(), 64);
        let parsed = DeviceFingerprint::from_hex(&hex).expect("parse");
        assert_eq!(parsed, id.fingerprint());
        assert!(DeviceFingerprint::from_hex("not-valid").is_err());
    }
}
