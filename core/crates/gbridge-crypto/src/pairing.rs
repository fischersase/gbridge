//! QR bootstrap URI encoding/parsing and 6-digit SAS pairing cryptography (`FR-PAIR-002`).
//!
//! Both peers exchange their long-lived Ed25519 public keys, ephemeral X25519 public keys,
//! and 16-byte random nonces. Both sides canonically sort the peer transcript, derive a shared
//! secret via X25519 ECDH + HKDF-SHA256, and display an identical 6-digit Short Authentication
//! String (`"XXX XXX"`) plus verify a constant-time HMAC-SHA256 confirmation tag.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::digest::{self, SHA256};
use ring::hkdf::{self, HKDF_SHA256, KeyType};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::identity::{DeviceFingerprint, DeviceIdentity};

const PAIRING_URI_PREFIX: &str = "gbridge://pair/v1?";
const SAS_HKDF_INFO: &[u8] = b"gbridge-v1-sas";
const CONFIRM_HKDF_INFO: &[u8] = b"gbridge-v1-confirm-key";

/// Parameters encoded in the onboarding QR code displayed by desktop (`FR-PAIR-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingQrPayload {
    pub version: u32,
    pub device_id: String,
    pub ed25519_public_key: [u8; 32],
    pub x25519_ephemeral_public_key: [u8; 32],
    pub nonce: [u8; 16],
    pub endpoint_hint: Option<String>,
}

impl PairingQrPayload {
    /// Serialize into a compact QR-friendly `gbridge://pair/v1?...` URI.
    #[must_use]
    pub fn to_uri(&self) -> String {
        let ed = URL_SAFE_NO_PAD.encode(self.ed25519_public_key);
        let x = URL_SAFE_NO_PAD.encode(self.x25519_ephemeral_public_key);
        let n = URL_SAFE_NO_PAD.encode(self.nonce);
        let mut uri = format!(
            "{PAIRING_URI_PREFIX}id={}&ed={ed}&x={x}&n={n}",
            self.device_id
        );
        if let Some(ep) = &self.endpoint_hint {
            let encoded_ep = URL_SAFE_NO_PAD.encode(ep.as_bytes());
            uri.push_str("&ep=");
            uri.push_str(&encoded_ep);
        }
        uri
    }

    /// Parse and strictly validate a `gbridge://pair/v1?...` QR URI.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidPairingUri`] if any required parameter is missing or invalid.
    pub fn parse_uri(uri: &str) -> Result<Self, CryptoError> {
        let Some(query) = uri.strip_prefix(PAIRING_URI_PREFIX) else {
            return Err(CryptoError::InvalidPairingUri(
                "URI must start with gbridge://pair/v1?".to_owned(),
            ));
        };

        let mut device_id: Option<String> = None;
        let mut ed_raw: Option<[u8; 32]> = None;
        let mut x_raw: Option<[u8; 32]> = None;
        let mut nonce_raw: Option<[u8; 16]> = None;
        let mut endpoint_hint: Option<String> = None;

        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                return Err(CryptoError::InvalidPairingUri(
                    "malformed query parameter".to_owned(),
                ));
            };
            match k {
                "id" => device_id = Some(v.to_owned()),
                "ed" => ed_raw = Some(decode_fixed_b64::<32>(v, "ed")?),
                "x" => x_raw = Some(decode_fixed_b64::<32>(v, "x")?),
                "n" => nonce_raw = Some(decode_fixed_b64::<16>(v, "n")?),
                "ep" => {
                    let bytes = URL_SAFE_NO_PAD.decode(v).map_err(|_| {
                        CryptoError::InvalidPairingUri("invalid base64url in ep".to_owned())
                    })?;
                    let ep = String::from_utf8(bytes).map_err(|_| {
                        CryptoError::InvalidPairingUri("non-UTF8 endpoint hint".to_owned())
                    })?;
                    endpoint_hint = Some(ep);
                }
                _ => {}
            }
        }

        let ed25519_public_key = ed_raw
            .ok_or_else(|| CryptoError::InvalidPairingUri("missing ed parameter".to_owned()))?;
        let x25519_ephemeral_public_key = x_raw
            .ok_or_else(|| CryptoError::InvalidPairingUri("missing x parameter".to_owned()))?;
        let nonce = nonce_raw
            .ok_or_else(|| CryptoError::InvalidPairingUri("missing n parameter".to_owned()))?;
        let device_id = device_id
            .ok_or_else(|| CryptoError::InvalidPairingUri("missing id parameter".to_owned()))?;

        // Bind `device_id` strictly to the Ed25519 public key fingerprint.
        let expected_id =
            DeviceFingerprint::from_ed25519_public_key(&ed25519_public_key).short_device_id();
        if device_id != expected_id {
            return Err(CryptoError::InvalidPairingUri(
                "device_id does not match Ed25519 public key fingerprint".to_owned(),
            ));
        }

        Ok(Self {
            version: 1,
            device_id,
            ed25519_public_key,
            x25519_ephemeral_public_key,
            nonce,
            endpoint_hint,
        })
    }
}

fn decode_fixed_b64<const N: usize>(value: &str, field: &str) -> Result<[u8; N], CryptoError> {
    let bytes = URL_SAFE_NO_PAD.decode(value).map_err(|_| {
        CryptoError::InvalidPairingUri(format!("invalid base64url in {field} parameter"))
    })?;
    bytes.try_into().map_err(|_| {
        CryptoError::InvalidPairingUri(format!("{field} parameter must decode to {N} bytes"))
    })
}

/// Public pairing parameters contributed by one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeerPairingContribution {
    pub ed25519_public_key: [u8; 32],
    pub x25519_ephemeral_public_key: [u8; 32],
    pub nonce: [u8; 16],
}

/// Derived pairing outcome containing the human-verifiable 6-digit SAS and confirmation key.
pub struct PairingTranscript {
    sas_code: String,
    transcript_hash: [u8; 32],
    confirm_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for PairingTranscript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingTranscript")
            .field("sas_code", &self.sas_code)
            .finish_non_exhaustive()
    }
}

impl PairingTranscript {
    /// Formatted 6-digit Short Authentication String (e.g., `"482 917"`).
    #[must_use]
    pub fn sas_code(&self) -> &str {
        &self.sas_code
    }

    /// Compute the 32-byte HMAC-SHA256 confirmation tag for `sender_ed25519_pub`.
    #[must_use]
    pub fn compute_confirm_mac(&self, sender_ed25519_pub: &[u8; 32]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.confirm_key.as_ref());
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"gbridge-v1-confirm");
        ctx.update(sender_ed25519_pub);
        ctx.update(&self.transcript_hash);
        let tag = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Verify a peer's 32-byte confirmation tag in constant time.
    ///
    /// # Errors
    /// Returns [`CryptoError::TranscriptVerificationFailed`] if the MAC does not match.
    pub fn verify_peer_mac(
        &self,
        peer_ed25519_pub: &[u8; 32],
        received_mac: &[u8],
    ) -> Result<(), CryptoError> {
        verify_transcript_mac(
            &self.confirm_key,
            &self.transcript_hash,
            peer_ed25519_pub,
            received_mac,
        )
    }
}

/// Ephemeral local pairing session owning a single-use X25519 private key.
pub struct PairingSession {
    local_ed25519_pub: [u8; 32],
    local_device_id: String,
    x25519_private: EphemeralPrivateKey,
    x25519_public: [u8; 32],
    nonce: [u8; 16],
}

impl fmt::Debug for PairingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingSession")
            .field("local_device_id", &self.local_device_id)
            .finish_non_exhaustive()
    }
}

impl PairingSession {
    /// Start a new ephemeral pairing session for `identity`.
    ///
    /// # Errors
    /// Returns [`CryptoError::KeyGeneration`] if CSPRNG or X25519 keygen fails.
    pub fn start(identity: &DeviceIdentity) -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let x25519_private = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        let pub_raw = x25519_private
            .compute_public_key()
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        let x25519_public: [u8; 32] = pub_raw
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::KeyGeneration("unexpected X25519 public key size".into()))?;
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;

        Ok(Self {
            local_ed25519_pub: *identity.public_key(),
            local_device_id: identity.device_id(),
            x25519_private,
            x25519_public,
            nonce,
        })
    }

    /// Build the [`PairingQrPayload`] to render in the desktop onboarding QR code.
    #[must_use]
    pub fn qr_payload(&self, endpoint_hint: Option<String>) -> PairingQrPayload {
        PairingQrPayload {
            version: 1,
            device_id: self.local_device_id.clone(),
            ed25519_public_key: self.local_ed25519_pub,
            x25519_ephemeral_public_key: self.x25519_public,
            nonce: self.nonce,
            endpoint_hint,
        }
    }

    /// Local public pairing parameters for sending over the wire.
    #[must_use]
    pub const fn local_contribution(&self) -> PeerPairingContribution {
        PeerPairingContribution {
            ed25519_public_key: self.local_ed25519_pub,
            x25519_ephemeral_public_key: self.x25519_public,
            nonce: self.nonce,
        }
    }

    /// Complete the X25519 key agreement with `peer`, consuming the single-use ephemeral private key.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeyMaterial`] if the peer's X25519 key is invalid.
    pub fn complete(self, peer: PeerPairingContribution) -> Result<PairingTranscript, CryptoError> {
        let local = self.local_contribution();
        let peer_x25519 = UnparsedPublicKey::new(&X25519, &peer.x25519_ephemeral_public_key);

        agreement::agree_ephemeral(self.x25519_private, &peer_x25519, |shared_secret| {
            Ok(derive_sas_and_confirm_key(shared_secret, local, peer))
        })
        .map_err(|_| CryptoError::InvalidKeyMaterial("X25519 key agreement failed".to_owned()))?
    }
}

/// Pure, deterministic derivation of the 6-digit SAS and confirmation key from an ECDH secret.
///
/// Order-independent over `(peer_a, peer_b)` so Desktop and Android always compute the exact
/// same SAS code and transcript hash. Exposed directly for cross-platform test vectors.
#[must_use]
pub fn derive_sas_and_confirm_key(
    shared_secret: &[u8],
    peer_a: PeerPairingContribution,
    peer_b: PeerPairingContribution,
) -> PairingTranscript {
    let (first, second) = if peer_a <= peer_b {
        (peer_a, peer_b)
    } else {
        (peer_b, peer_a)
    };

    let mut hash_ctx = digest::Context::new(&SHA256);
    hash_ctx.update(b"gbridge-pair-v1");
    hash_ctx.update(&first.ed25519_public_key);
    hash_ctx.update(&first.x25519_ephemeral_public_key);
    hash_ctx.update(&first.nonce);
    hash_ctx.update(&second.ed25519_public_key);
    hash_ctx.update(&second.x25519_ephemeral_public_key);
    hash_ctx.update(&second.nonce);
    let transcript_digest = hash_ctx.finish();
    let mut transcript_hash = [0u8; 32];
    transcript_hash.copy_from_slice(transcript_digest.as_ref());

    let salt = hkdf::Salt::new(HKDF_SHA256, &transcript_hash);
    let prk = salt.extract(shared_secret);

    let mut sas_bytes = [0u8; 4];
    let _ = prk
        .expand(&[SAS_HKDF_INFO], FixedLen(4))
        .and_then(|okm| okm.fill(&mut sas_bytes));
    let sas_num = u32::from_be_bytes(sas_bytes) % 1_000_000;
    let sas_code = format!("{:03} {:03}", sas_num / 1000, sas_num % 1000);

    let mut confirm_key = Zeroizing::new([0u8; 32]);
    let _ = prk
        .expand(&[CONFIRM_HKDF_INFO], FixedLen(32))
        .and_then(|okm| okm.fill(confirm_key.as_mut()));

    PairingTranscript {
        sas_code,
        transcript_hash,
        confirm_key,
    }
}

/// Constant-time HMAC-SHA256 verification of a peer's pairing confirmation tag.
///
/// # Errors
/// Returns [`CryptoError::TranscriptVerificationFailed`] if verification fails.
pub fn verify_transcript_mac(
    confirm_key: &[u8; 32],
    transcript_hash: &[u8; 32],
    peer_ed25519_pub: &[u8; 32],
    received_mac: &[u8],
) -> Result<(), CryptoError> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, confirm_key);
    let mut msg = Vec::with_capacity(18 + 32 + 32);
    msg.extend_from_slice(b"gbridge-v1-confirm");
    msg.extend_from_slice(peer_ed25519_pub);
    msg.extend_from_slice(transcript_hash);
    hmac::verify(&key, &msg, received_mac).map_err(|_| CryptoError::TranscriptVerificationFailed)
}

struct FixedLen(usize);

impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_payload_uri_roundtrips_and_rejects_tampered_id() {
        let id = DeviceIdentity::generate().expect("gen");
        let session = PairingSession::start(&id).expect("start");
        let qr = session.qr_payload(Some("192.168.1.10:42420".to_owned()));
        let uri = qr.to_uri();
        assert!(uri.starts_with("gbridge://pair/v1?"));

        let parsed = PairingQrPayload::parse_uri(&uri).expect("parse valid uri");
        assert_eq!(parsed, qr);

        // Tamper with `id` while keeping `ed` intact -> must fail binding check
        let tampered = uri.replacen(&qr.device_id, "0000000000000000", 1);
        assert!(matches!(
            PairingQrPayload::parse_uri(&tampered),
            Err(CryptoError::InvalidPairingUri(_))
        ));
    }

    #[test]
    fn symmetric_sas_and_mitm_detection() {
        let desktop_id = DeviceIdentity::generate().expect("desktop id");
        let pixel_id = DeviceIdentity::generate().expect("pixel id");
        let mitm_id = DeviceIdentity::generate().expect("mitm id");

        let desktop_sess = PairingSession::start(&desktop_id).expect("desktop start");
        let pixel_sess = PairingSession::start(&pixel_id).expect("pixel start");

        let desktop_pub = desktop_sess.local_contribution();
        let pixel_pub = pixel_sess.local_contribution();

        let desktop_tx = desktop_sess.complete(pixel_pub).expect("desktop complete");
        let pixel_tx = pixel_sess.complete(desktop_pub).expect("pixel complete");

        // Both peers derive the exact same 6-digit SAS ("XXX XXX").
        assert_eq!(desktop_tx.sas_code(), pixel_tx.sas_code());
        assert_eq!(desktop_tx.sas_code().len(), 7);
        assert_eq!(desktop_tx.sas_code().as_bytes()[3], b' ');

        // Mutual HMAC transcript confirmation succeeds.
        let desktop_mac = desktop_tx.compute_confirm_mac(desktop_id.public_key());
        let pixel_mac = pixel_tx.compute_confirm_mac(pixel_id.public_key());
        pixel_tx
            .verify_peer_mac(desktop_id.public_key(), &desktop_mac)
            .expect("pixel verifies desktop mac");
        desktop_tx
            .verify_peer_mac(pixel_id.public_key(), &pixel_mac)
            .expect("desktop verifies pixel mac");

        // MITM substituting an ephemeral/identity key fails MAC and produces different transcript.
        let mitm_sess = PairingSession::start(&mitm_id).expect("mitm start");
        let mitm_tx = mitm_sess.complete(desktop_pub).expect("mitm complete");
        let forged_mac = mitm_tx.compute_confirm_mac(pixel_id.public_key());
        assert!(matches!(
            desktop_tx.verify_peer_mac(pixel_id.public_key(), &forged_mac),
            Err(CryptoError::TranscriptVerificationFailed)
        ));
    }

    #[test]
    fn deterministic_cross_platform_test_vector() {
        let secret = [0x42u8; 32];
        let a = PeerPairingContribution {
            ed25519_public_key: [0x11u8; 32],
            x25519_ephemeral_public_key: [0x22u8; 32],
            nonce: [0x33u8; 16],
        };
        let b = PeerPairingContribution {
            ed25519_public_key: [0xAAu8; 32],
            x25519_ephemeral_public_key: [0xBBu8; 32],
            nonce: [0xCCu8; 16],
        };
        let tx_ab = derive_sas_and_confirm_key(&secret, a, b);
        let tx_ba = derive_sas_and_confirm_key(&secret, b, a);
        assert_eq!(tx_ab.sas_code(), tx_ba.sas_code());
        assert_eq!(
            tx_ab.compute_confirm_mac(&a.ed25519_public_key),
            tx_ba.compute_confirm_mac(&a.ed25519_public_key)
        );
    }
}
