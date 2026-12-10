//! Pinned Ed25519 mutual-TLS 1.3 certificate verifiers (`NFR-SEC-001`, `FR-PAIR-006`).
//!
//! Enforces:
//! - TLS 1.3 only (zero TLS 1.2 fallback).
//! - Ed25519 signatures only.
//! - Explicit per-peer Ed25519 fingerprint pinning in [`PinnedPeerStore`] with instant revocation.
//! - Verification of both the certificate's own Ed25519 self-signature and the live TLS 1.3
//!   handshake `CertificateVerify` signature.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};

use crate::error::CryptoError;
use crate::identity::{DeviceFingerprint, DeviceIdentity, verify_ed25519_signature};

/// DER-encoded Ed25519 `AlgorithmIdentifier`: `SEQUENCE { OID 1.3.101.112 }`.
const ED25519_ALG_ID_DER: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];

/// Metadata persisted for a SAS-verified paired peer (no private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPeer {
    pub fingerprint: DeviceFingerprint,
    pub ed25519_public_key: [u8; 32],
    pub display_name: String,
}

impl PairedPeer {
    /// Construct a [`PairedPeer`] binding `fingerprint` strictly to `ed25519_public_key`.
    #[must_use]
    pub fn new(ed25519_public_key: [u8; 32], display_name: impl Into<String>) -> Self {
        let fingerprint = DeviceFingerprint::from_ed25519_public_key(&ed25519_public_key);
        Self {
            fingerprint,
            ed25519_public_key,
            display_name: display_name.into(),
        }
    }
}

/// Thread-safe trust store of paired peers supporting instant revocation (`FR-PAIR-006`).
#[derive(Debug, Default)]
pub struct PinnedPeerStore {
    peers: RwLock<HashMap<DeviceFingerprint, PairedPeer>>,
}

impl PinnedPeerStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a SAS-verified peer so future mTLS handshakes from its Ed25519 key are accepted.
    pub fn add_peer(&self, peer: PairedPeer) {
        if let Ok(mut guard) = self.peers.write() {
            guard.insert(peer.fingerprint, peer);
        }
    }

    /// Immediately revoke a peer's trust entry (`FR-PAIR-006`).
    ///
    /// Returns `true` if the peer was previously pinned.
    pub fn revoke_peer(&self, fingerprint: &DeviceFingerprint) -> bool {
        self.peers
            .write()
            .is_ok_and(|mut g| g.remove(fingerprint).is_some())
    }

    /// Check whether `fingerprint` is currently pinned.
    #[must_use]
    pub fn is_pinned(&self, fingerprint: &DeviceFingerprint) -> bool {
        self.peers.read().is_ok_and(|g| g.contains_key(fingerprint))
    }

    /// Snapshot all currently pinned peers.
    #[must_use]
    pub fn list_peers(&self) -> Vec<PairedPeer> {
        self.peers
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }
}

/// Build a mutual-TLS 1.3 [`ServerConfig`] accepting **only** clients pinned in `trust`.
///
/// # Errors
/// Returns [`CryptoError::Certificate`] if certificate derivation or TLS config fails.
pub fn build_pinned_server_tls_config(
    identity: &DeviceIdentity,
    trust: Arc<PinnedPeerStore>,
    alpn_protocols: &[&[u8]],
) -> Result<ServerConfig, CryptoError> {
    let provider = Arc::new(default_provider());
    let (cert, key) = identity.to_self_signed_tls_cert()?;
    let verifier = Arc::new(PinnedPeerVerifier::new(trust, Arc::clone(&provider)));

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::Certificate(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .map_err(|e| CryptoError::Certificate(e.to_string()))?;
    // Disable TLS 1.3 session tickets/resumption so revoking a peer in `PinnedPeerStore`
    // immediately rejects every subsequent reconnect without ticket bypass (FR-PAIR-006).
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| (*p).to_vec()).collect();
    Ok(cfg)
}

/// Build a mutual-TLS 1.3 [`ClientConfig`] accepting **only** servers pinned in `trust`.
///
/// # Errors
/// Returns [`CryptoError::Certificate`] if certificate derivation or TLS config fails.
pub fn build_pinned_client_tls_config(
    identity: &DeviceIdentity,
    trust: Arc<PinnedPeerStore>,
    alpn_protocols: &[&[u8]],
) -> Result<ClientConfig, CryptoError> {
    let provider = Arc::new(default_provider());
    let (cert, key) = identity.to_self_signed_tls_cert()?;
    let verifier = Arc::new(PinnedPeerVerifier::new(trust, Arc::clone(&provider)));

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CryptoError::Certificate(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key)
        .map_err(|e| CryptoError::Certificate(e.to_string()))?;
    // Disable session resumption so server-pin revocation is enforced on every handshake.
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| (*p).to_vec()).collect();
    Ok(cfg)
}

#[derive(Debug)]
struct PinnedPeerVerifier {
    trust: Arc<PinnedPeerStore>,
    provider: Arc<CryptoProvider>,
}

impl PinnedPeerVerifier {
    fn new(trust: Arc<PinnedPeerStore>, provider: Arc<CryptoProvider>) -> Self {
        Self { trust, provider }
    }

    fn verify_pinned_end_entity(&self, end_entity: &CertificateDer<'_>) -> Result<(), TlsError> {
        let parsed = parse_ed25519_self_signed_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;

        // 1. Verify the certificate's own Ed25519 self-signature over tbsCertificate.
        verify_ed25519_signature(&parsed.public_key, parsed.tbs_der, parsed.signature)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;

        // 2. Enforce explicit fingerprint pin in the paired-device trust store.
        let fp = DeviceFingerprint::from_ed25519_public_key(&parsed.public_key);
        if !self.trust.is_pinned(&fp) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }

        Ok(())
    }
}

impl ServerCertVerifier for PinnedPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verify_pinned_end_entity(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for PinnedPeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.verify_pinned_end_entity(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

struct ParsedEd25519Cert<'a> {
    tbs_der: &'a [u8],
    public_key: [u8; 32],
    signature: &'a [u8],
}

/// Extract the raw 32-byte Ed25519 public key from a DER-encoded X.509 certificate.
///
/// # Errors
/// Returns [`CryptoError::Certificate`] if the certificate is not a valid Ed25519 X.509 cert.
pub fn extract_ed25519_public_key_from_cert(cert_der: &[u8]) -> Result<[u8; 32], CryptoError> {
    Ok(parse_ed25519_self_signed_cert(cert_der)?.public_key)
}

fn parse_ed25519_self_signed_cert(cert_der: &[u8]) -> Result<ParsedEd25519Cert<'_>, CryptoError> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_body, rest) = read_tlv(cert_der, 0x30)?;
    if !rest.is_empty() {
        return Err(CryptoError::Certificate(
            "trailing bytes after X.509 Certificate".to_owned(),
        ));
    }

    let (tbs_tlv, after_tbs) = read_tlv_with_header(cert_body, 0x30)?;
    let (sig_alg_tlv, after_sig_alg) = read_tlv_with_header(after_tbs, 0x30)?;
    if sig_alg_tlv != ED25519_ALG_ID_DER {
        return Err(CryptoError::Certificate(
            "certificate signatureAlgorithm is not Ed25519".to_owned(),
        ));
    }
    let (sig_bits, after_sig) = read_tlv(after_sig_alg, 0x03)?;
    if !after_sig.is_empty() || sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        return Err(CryptoError::Certificate(
            "malformed Ed25519 signatureValue BIT STRING".to_owned(),
        ));
    }
    let signature = &sig_bits[1..];

    // Parse TBSCertificate SEQUENCE to reach field 7: subjectPublicKeyInfo.
    let (mut tbs_inner, _) = read_tlv(tbs_tlv, 0x30)?;

    // Optional [0] EXPLICIT version (tag 0xA0)
    if tbs_inner.first() == Some(&0xA0) {
        let (_, next) = read_tlv(tbs_inner, 0xA0)?;
        tbs_inner = next;
    }
    // serialNumber (INTEGER 0x02)
    let (_, next) = read_tlv(tbs_inner, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (_, next) = read_tlv(next, 0x30)?;
    // issuer (Name SEQUENCE 0x30)
    let (_, next) = read_tlv(next, 0x30)?;
    // validity (Validity SEQUENCE 0x30)
    let (_, next) = read_tlv(next, 0x30)?;
    // subject (Name SEQUENCE 0x30)
    let (_, next) = read_tlv(next, 0x30)?;
    // subjectPublicKeyInfo (SEQUENCE 0x30)
    let (spki_body, _) = read_tlv(next, 0x30)?;

    let (spki_alg, spki_after_alg) = read_tlv_with_header(spki_body, 0x30)?;
    if spki_alg != ED25519_ALG_ID_DER {
        return Err(CryptoError::Certificate(
            "subjectPublicKeyInfo algorithm is not Ed25519".to_owned(),
        ));
    }
    let (pk_bits, spki_tail) = read_tlv(spki_after_alg, 0x03)?;
    if !spki_tail.is_empty() || pk_bits.len() != 33 || pk_bits[0] != 0x00 {
        return Err(CryptoError::Certificate(
            "malformed Ed25519 subjectPublicKey BIT STRING".to_owned(),
        ));
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&pk_bits[1..]);

    Ok(ParsedEd25519Cert {
        tbs_der: tbs_tlv,
        public_key,
        signature,
    })
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), CryptoError> {
    let (full, rest) = read_tlv_with_header(input, expected_tag)?;
    let header_len = full.len() - read_value_len(full)?;
    Ok((&full[header_len..], rest))
}

fn read_tlv_with_header(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), CryptoError> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(CryptoError::Certificate(format!(
            "unexpected DER tag (expected 0x{expected_tag:02x})"
        )));
    }
    let (header_len, value_len) = parse_der_length(input)?;
    let total = header_len
        .checked_add(value_len)
        .ok_or_else(|| CryptoError::Certificate("DER length overflow".to_owned()))?;
    if total > input.len() {
        return Err(CryptoError::Certificate("truncated DER element".to_owned()));
    }
    Ok((&input[..total], &input[total..]))
}

fn read_value_len(tlv: &[u8]) -> Result<usize, CryptoError> {
    let (_, value_len) = parse_der_length(tlv)?;
    Ok(value_len)
}

fn parse_der_length(input: &[u8]) -> Result<(usize, usize), CryptoError> {
    let first = *input
        .get(1)
        .ok_or_else(|| CryptoError::Certificate("missing DER length".to_owned()))?;
    if first < 0x80 {
        return Ok((2, usize::from(first)));
    }
    let num_octets = usize::from(first & 0x7F);
    if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
        return Err(CryptoError::Certificate(
            "invalid DER multi-byte length".to_owned(),
        ));
    }
    let mut len = 0usize;
    for &b in &input[2..2 + num_octets] {
        len = (len << 8) | usize::from(b);
    }
    if len < 0x80 {
        return Err(CryptoError::Certificate(
            "non-canonical DER length encoding".to_owned(),
        ));
    }
    Ok((2 + num_octets, len))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use rustls::{ClientConnection, ServerConnection};

    use super::*;

    fn drive_tls_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), TlsError> {
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();

        for _ in 0..16 {
            while client.wants_write() {
                let _ = client.write_tls(&mut c2s);
            }
            if !c2s.is_empty() {
                let mut slice = c2s.as_slice();
                let _ = server.read_tls(&mut slice);
                c2s.clear();
                server.process_new_packets()?;
            }

            while server.wants_write() {
                let _ = server.write_tls(&mut s2c);
            }
            if !s2c.is_empty() {
                let mut slice = s2c.as_slice();
                let _ = client.read_tls(&mut slice);
                s2c.clear();
                client.process_new_packets()?;
            }

            if !client.is_handshaking() && !server.is_handshaking() {
                // Exchange one application byte so post-handshake client-auth alerts are delivered.
                let _ = client.writer().write_all(b"ping");
                let _ = client.write_tls(&mut c2s);
                let mut slice = c2s.as_slice();
                let _ = server.read_tls(&mut slice);
                server.process_new_packets()?;
                let mut buf = [0u8; 4];
                let _ = server.reader().read(&mut buf);
                return Ok(());
            }
        }
        Err(TlsError::General("handshake did not converge".to_owned()))
    }

    #[test]
    fn extracts_matching_ed25519_key_from_self_signed_cert() {
        let id = DeviceIdentity::generate().expect("gen");
        let (cert, _) = id.to_self_signed_tls_cert().expect("cert");
        let extracted = extract_ed25519_public_key_from_cert(cert.as_ref()).expect("extract");
        assert_eq!(&extracted, id.public_key());
    }

    #[test]
    fn pinned_mtls_accepts_paired_and_rejects_unpaired_or_revoked_peers() {
        let desktop = DeviceIdentity::generate().expect("desktop");
        let pixel = DeviceIdentity::generate().expect("pixel");
        let rogue = DeviceIdentity::generate().expect("rogue");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Desktop"));

        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Pixel"));

        let server_cfg = Arc::new(
            build_pinned_server_tls_config(&pixel, Arc::clone(&server_trust), &[b"gbridge/1"])
                .expect("server cfg"),
        );
        let client_cfg = Arc::new(
            build_pinned_client_tls_config(&desktop, Arc::clone(&client_trust), &[b"gbridge/1"])
                .expect("client cfg"),
        );

        // 1. Paired peers complete TLS 1.3 mutual authentication.
        let sni = ServerName::try_from("localhost").expect("sni");
        let mut c = ClientConnection::new(Arc::clone(&client_cfg), sni.clone()).expect("client");
        let mut s = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
        drive_tls_handshake(&mut c, &mut s).expect("paired handshake must succeed");

        // 2. Unpaired rogue client is rejected by server.
        let rogue_cfg = Arc::new(
            build_pinned_client_tls_config(&rogue, Arc::clone(&client_trust), &[b"gbridge/1"])
                .expect("rogue cfg"),
        );
        let mut rc = ClientConnection::new(rogue_cfg, sni.clone()).expect("rogue client");
        let mut rs = ServerConnection::new(Arc::clone(&server_cfg)).expect("server");
        assert!(
            drive_tls_handshake(&mut rc, &mut rs).is_err(),
            "unpaired rogue peer must be rejected"
        );

        // 3. Revoking desktop immediately rejects subsequent reconnects (FR-PAIR-006).
        assert!(server_trust.revoke_peer(&desktop.fingerprint()));
        let mut c2 = ClientConnection::new(client_cfg, sni).expect("client 2");
        let mut s2 = ServerConnection::new(server_cfg).expect("server 2");
        assert!(
            drive_tls_handshake(&mut c2, &mut s2).is_err(),
            "revoked peer must be rejected immediately"
        );
    }

    #[test]
    fn rejects_tampered_certificate_bytes() {
        let id = DeviceIdentity::generate().expect("id");
        let (cert, _) = id.to_self_signed_tls_cert().expect("cert");
        let mut tampered = cert.as_ref().to_vec();
        // Flip a bit in the Ed25519 signature tail.
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;

        let trust = Arc::new(PinnedPeerStore::new());
        trust.add_peer(PairedPeer::new(*id.public_key(), "Self"));
        let verifier = PinnedPeerVerifier::new(trust, Arc::new(default_provider()));

        let res = verifier.verify_pinned_end_entity(&CertificateDer::from(tampered));
        assert!(matches!(
            res,
            Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
        ));
    }
}
