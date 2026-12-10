//! Authenticated X25519 + HKDF-SHA256 + AES-256-GCM session framing and 4-digit PIN derivation
//! for Quick Share (`ADR-0006`, `FR-QSHARE-001`).

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::QShareError;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

struct FixedLen(usize);

impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Ephemeral X25519 handshake state for a single Quick Share transfer session.
pub struct QuickShareHandshake {
    private: EphemeralPrivateKey,
    public_bytes: [u8; 32],
}

impl QuickShareHandshake {
    /// Generate a fresh ephemeral X25519 keypair.
    ///
    /// # Errors
    /// Returns [`QShareError::Crypto`] if OS CSPRNG or keygen fails.
    pub fn start() -> Result<Self, QShareError> {
        let rng = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| QShareError::Crypto("X25519 keygen failed".to_owned()))?;
        let pub_key = private
            .compute_public_key()
            .map_err(|_| QShareError::Crypto("X25519 public key failed".to_owned()))?;
        let public_bytes: [u8; 32] = pub_key
            .as_ref()
            .try_into()
            .map_err(|_| QShareError::Crypto("unexpected X25519 pubkey length".to_owned()))?;
        Ok(Self {
            private,
            public_bytes,
        })
    }

    /// 32-byte raw X25519 public key to send to the peer.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_bytes
    }

    /// Complete the handshake with `peer_public_key` and derive both the 4-digit human-verifiable
    /// PIN and the AES-256-GCM session cipher (`ADR-0006`).
    ///
    /// # Errors
    /// Returns [`QShareError::Crypto`] if ECDH agreement or HKDF derivation fails.
    pub fn finish(
        self,
        peer_public_key: &[u8; 32],
    ) -> Result<(String, QuickShareCipher), QShareError> {
        // Canonical transcript order so both peers derive the identical PIN and session key.
        let (first, second) = if self.public_bytes <= *peer_public_key {
            (&self.public_bytes, peer_public_key)
        } else {
            (peer_public_key, &self.public_bytes)
        };
        let mut salt_bytes = [0u8; 64];
        salt_bytes[..32].copy_from_slice(first);
        salt_bytes[32..].copy_from_slice(second);

        let peer = UnparsedPublicKey::new(&X25519, peer_public_key);
        agree_ephemeral(self.private, &peer, |shared| {
            let salt = Salt::new(HKDF_SHA256, &salt_bytes);
            let prk = salt.extract(shared);

            let mut key_bytes = [0u8; KEY_LEN];
            prk.expand(&[b"gbridge-qshare-aes256gcm-v1"], FixedLen(KEY_LEN))
                .and_then(|okm| okm.fill(&mut key_bytes))
                .map_err(|_| QShareError::Crypto("HKDF key expansion failed".to_owned()))?;

            let mut pin_bytes = [0u8; 4];
            prk.expand(&[b"gbridge-qshare-pin4-v1"], FixedLen(4))
                .and_then(|okm| okm.fill(&mut pin_bytes))
                .map_err(|_| QShareError::Crypto("HKDF PIN expansion failed".to_owned()))?;

            let pin_num = u32::from_be_bytes(pin_bytes) % 10_000;
            let pin = format!("{pin_num:04}");
            let cipher = QuickShareCipher::from_key(&key_bytes)?;
            Ok((pin, cipher))
        })
        .map_err(|_| QShareError::Crypto("X25519 agreement failed".to_owned()))?
    }
}

/// AES-256-GCM authenticated payload cipher for Quick Share frames.
pub struct QuickShareCipher {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl QuickShareCipher {
    fn from_key(raw_key: &[u8; KEY_LEN]) -> Result<Self, QShareError> {
        let unbound = UnboundKey::new(&AES_256_GCM, raw_key)
            .map_err(|_| QShareError::Crypto("invalid AES-256-GCM key".to_owned()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            rng: SystemRandom::new(),
        })
    }

    /// Seal `plaintext` with a fresh random 96-bit nonce prepended to the returned ciphertext.
    ///
    /// # Errors
    /// Returns [`QShareError::Crypto`] if random nonce generation or encryption fails.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, QShareError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| QShareError::Crypto("nonce generation failed".to_owned()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| QShareError::Crypto("AES-256-GCM seal failed".to_owned()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Open a frame produced by [`Self::seal`], authenticating `aad` and ciphertext integrity.
    ///
    /// # Errors
    /// Returns [`QShareError::Crypto`] if the frame is truncated or tag verification fails.
    pub fn open(&self, aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, QShareError> {
        if frame.len() < NONCE_LEN + 16 {
            return Err(QShareError::Crypto("encrypted frame truncated".to_owned()));
        }
        let nonce_bytes: [u8; NONCE_LEN] = frame[..NONCE_LEN]
            .try_into()
            .map_err(|_| QShareError::Crypto("invalid nonce".to_owned()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = frame[NONCE_LEN..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| QShareError::Crypto("AES-256-GCM authentication failed".to_owned()))?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_identical_4digit_pin_and_authenticates_aes_gcm_frames() {
        let alice = QuickShareHandshake::start().expect("alice");
        let bob = QuickShareHandshake::start().expect("bob");
        let alice_pub = *alice.public_key();
        let bob_pub = *bob.public_key();

        let (pin_a, cipher_a) = alice.finish(&bob_pub).expect("alice finish");
        let (pin_b, cipher_b) = bob.finish(&alice_pub).expect("bob finish");
        assert_eq!(pin_a, pin_b);
        assert_eq!(pin_a.len(), 4);

        let sealed = cipher_a
            .seal(b"transfer-1", b"Pixel photo payload")
            .expect("seal");
        let opened = cipher_b.open(b"transfer-1", &sealed).expect("open");
        assert_eq!(opened, b"Pixel photo payload");

        // Tampered ciphertext or mismatched AAD MUST fail authentication
        assert!(cipher_b.open(b"wrong-aad", &sealed).is_err());
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(cipher_b.open(b"transfer-1", &tampered).is_err());
    }
}
