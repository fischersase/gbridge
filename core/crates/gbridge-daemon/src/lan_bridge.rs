//! Zero-Trust `LanBridgeV2` encrypted LAN client and [`VfsBackend`] talking directly to
//! `LanBridgeServer.kt` on the paired Google Pixel (`chromebook-parity-e2e-spec.md` Section 3).
//!
//! Cryptographic properties:
//! - Long-term mutual `Ed25519` identity pinning (stored in OS keyring / Android Keystore).
//! - Per-connection Perfect Forward Secrecy via ephemeral `X25519` ECDH signed by both `Ed25519` keys.
//! - `HKDF-SHA256` directional keys (`c2s_key`, `s2c_key`, `c2s_salt`, `s2c_salt`).
//! - Monotonic 64-bit sequence counter `AES-256-GCM` framing defeating replay, reflection, and reorder.

#![allow(clippy::missing_errors_doc)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use gbridge_crypto::DeviceIdentity;
use gbridge_proto::v1;
use gbridge_vfs::{VfsBackend, VfsError, rpc::BoxFuture};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{EphemeralPrivateKey, UnparsedPublicKey as UnparsedDhKey, X25519},
    digest::{SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey as UnparsedSigKey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroize;

use crate::remote_transport::{
    BridgeStream, RelayWsStream, RemoteRelayConfig, TransportMode, is_public_routable_ip,
};

pub const UDP_DISCOVERY_PORT: u16 = 42_420;
pub const TCP_RPC_PORT: u16 = 42_421;
pub const DISCOVERY_MAGIC_V2: &[u8] = b"GBRIDGE_DISCOVER_V2";

const GCM_TAG_LEN: usize = 16;
const MAX_FRAME_BYTES: usize = 20 * 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

pub const FRAME_AUTH_ERR: u8 = 0x1F;
pub const FRAME_V2_ENROLL_REQ: u8 = 0x21;
pub const FRAME_V2_ENROLL_POLL: u8 = 0x22;
pub const FRAME_V2_HELLO: u8 = 0x23;
pub const FRAME_V2_SERVER_HELLO: u8 = 0x24;
pub const FRAME_V2_DATA: u8 = 0x25;
pub const FRAME_V2_ENROLL_TOKEN: u8 = 0x26;
pub const FRAME_V2_ENROLL_RESP: u8 = 0x27;

pub const DIR_CLIENT_TO_SERVER: u8 = 0x01;
pub const DIR_SERVER_TO_CLIENT: u8 = 0x02;

const HKDF_INFO_PREFIX: &[u8] = b"gbridge-lan-v2-keys";
const DOMAIN_ENROLL_REQ: &[u8] = b"gbridge-v2-enroll-req";
const DOMAIN_ENROLL_POLL: &[u8] = b"gbridge-v2-enroll-poll";
const DOMAIN_ENROLL_OK: &[u8] = b"gbridge-v2-enroll-ok";
const DOMAIN_ENROLL_TOKEN: &[u8] = b"gbridge-v2-enroll-tok";
const DOMAIN_CLIENT_HELLO: &[u8] = b"gbridge-v2-c-hello";
const DOMAIN_SERVER_HELLO: &[u8] = b"gbridge-v2-s-hello";
const ENROLL_OIDC_HKDF_INFO: &[u8] = b"gbridge-oidc-enroll-v1";

/// Discovered Android phone responding to a local Wi-Fi zero-PII probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPhone {
    pub host: String,
    pub tcp_port: u16,
    pub device_id: String,
    pub ed25519_pub_hex: String,
    pub model_name: String,
    #[serde(default)]
    pub enroll_x25519_pub_hex: Option<String>,
    #[serde(default)]
    pub oidc_tag_hex: Option<String>,
    #[serde(default)]
    pub same_google_account: bool,
    #[serde(default)]
    pub stun_endpoint: Option<String>,
    #[serde(default)]
    pub relay_available: bool,
    #[serde(default = "default_local_wifi_hint")]
    pub transport_hint: String,
}

fn default_local_wifi_hint() -> String {
    TransportMode::LocalWifi.as_str().to_owned()
}

/// Optional key-bound Google OIDC credentials sealed with `X25519 + HKDF-SHA256 + AES-256-GCM`
/// during `FRAME_V2_ENROLL_REQ` for zero-click, zero-PII same-account auto-pairing.
#[derive(Debug, Clone, Copy)]
pub struct OidcEnrollCredentials<'a> {
    pub raw_id_token: &'a str,
    pub email: &'a str,
    pub phone_enroll_x25519_pub_hex: Option<&'a str>,
}

/// Persisted pinned peer trust metadata (zero static symmetric secrets; session keys are derived
/// per TCP connection via ephemeral `X25519` ECDH + `Ed25519` mutual signatures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedLanPhoneSession {
    pub host: String,
    pub tcp_port: u16,
    pub phone_id: String,
    pub model_name: String,
    pub phone_ed25519_pub_hex: String,
}

/// Active 1-Tap Phone Approval handshake handle while waiting for user confirmation on the Pixel.
#[derive(Clone, Serialize, Deserialize)]
pub struct EnrollmentTicket {
    pub host: String,
    pub tcp_port: u16,
    pub phone_id: String,
    pub model_name: String,
    pub phone_ed25519_pub_hex: String,
    pub shield_code: String,
    pub nonce_hex: String,
    pub immediately_approved: Option<SavedLanPhoneSession>,
}

impl fmt::Debug for EnrollmentTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentTicket")
            .field("host", &self.host)
            .field("model_name", &self.model_name)
            .field("shield_code", &self.shield_code)
            .finish_non_exhaustive()
    }
}

/// Live telemetry & permission status returned by `get_info` on the paired Pixel.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivePhoneInfo {
    pub model_name: String,
    pub battery_percent: u32,
    pub charging: bool,
    pub network_label: String,
    pub dnd_enabled: bool,
    pub storage_granted: bool,
    pub google_email: Option<String>,
    #[serde(default)]
    pub stream_active: bool,
    #[serde(default)]
    pub stream_ready: bool,
    #[serde(default)]
    pub input_ready: bool,
}

/// Zero-ADB H.264 stream status + binary packet batch returned by `stream_start` / `stream_poll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanRemoteStreamPoll {
    pub state: String,
    pub latest_seq: u64,
    pub width: u32,
    pub height: u32,
    pub target_package: String,
    pub input_ready: bool,
    pub batch_bytes: Vec<u8>,
}

/// Launchable app entry with real rendered PNG icon data URL from the paired Pixel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivePhoneApp {
    pub package_name: String,
    pub label: String,
    pub icon_data_url: Option<String>,
    #[serde(default = "default_version_code")]
    pub version_code: u64,
    #[serde(default = "default_true")]
    pub apk_exportable: bool,
}

const fn default_version_code() -> u64 {
    1
}

const fn default_true() -> bool {
    true
}

/// Single `.apk` split entry inside a [`RemoteAppApkManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteApkSplitEntry {
    pub index: usize,
    pub split_name: String,
    pub file_name: String,
    pub byte_size: u64,
}

/// Public `.apk` split manifest exported over `LanBridgeV2` by `gbridge-companion` on the Pixel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppApkManifest {
    pub package_name: String,
    pub version_code: u64,
    pub exportable: bool,
    pub is_system_app: bool,
    pub splits: Vec<RemoteApkSplitEntry>,
}

/// Clipboard item transferred over `LanBridgeV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteClipboardItem {
    pub kind: String,
    pub mime_type: String,
    pub sha256_hex: String,
    pub bytes: Vec<u8>,
}

/// Binary screenshot item transferred instantaneously over `LanBridgeV2` (`v5.3.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteScreenshotItem {
    pub seq: u64,
    pub file_name: String,
    pub mime_type: String,
    pub sha256_hex: String,
    pub bytes: Vec<u8>,
}

/// Long-poll response from `screenshot_wait_next`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteScreenshotWaitResult {
    pub latest_seq: u64,
    pub item: Option<RemoteScreenshotItem>,
}

/// Pending file or URL share item queued on the paired Android phone (`v6.1.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePcInboxEntry {
    pub id: u64,
    pub kind: String,
    pub file_name: String,
    pub mime_type: String,
    pub byte_size: u64,
    pub url: String,
    pub text: String,
}

pub struct V2SessionKeys {
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
    pub c2s_salt: [u8; 4],
    pub s2c_salt: [u8; 4],
}

impl Drop for V2SessionKeys {
    fn drop(&mut self) {
        self.c2s_key.zeroize();
        self.s2c_key.zeroize();
        self.c2s_salt.zeroize();
        self.s2c_salt.zeroize();
    }
}

#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[must_use]
pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    let clean = hex.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) || !clean.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

#[must_use]
pub fn from_hex_32(hex: &str) -> Option<[u8; 32]> {
    from_hex(hex)?.try_into().ok()
}

#[must_use]
pub fn from_hex_64(hex: &str) -> Option<[u8; 64]> {
    from_hex(hex)?.try_into().ok()
}

/// Compute visual 4-hex-digit shield code (`"A7•4F"`) matching Kotlin `LanBridgeCrypto.computeShieldCode`.
#[must_use]
pub fn compute_shield_code(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let mut buf = [0u8; 64];
    if pub_a <= pub_b {
        buf[..32].copy_from_slice(pub_a);
        buf[32..].copy_from_slice(pub_b);
    } else {
        buf[..32].copy_from_slice(pub_b);
        buf[32..].copy_from_slice(pub_a);
    }
    let d = digest(&SHA256, &buf);
    let b = d.as_ref();
    format!("{:02X}•{:02X}", b[0], b[1])
}

/// Derive directional `LanBridgeV2` session keys via `HKDF-SHA256` matching Kotlin byte-for-byte.
#[must_use]
pub fn derive_v2_session_keys(
    dh_secret: &[u8; 32],
    client_random: &[u8; 16],
    server_random: &[u8; 16],
    client_ed_pub: &[u8; 32],
    server_ed_pub: &[u8; 32],
) -> V2SessionKeys {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(client_random);
    salt[16..].copy_from_slice(server_random);

    let prk_key = hmac::Key::new(hmac::HMAC_SHA256, &salt);
    let prk_tag = hmac::sign(&prk_key, dh_secret);
    let prk = hmac::Key::new(hmac::HMAC_SHA256, prk_tag.as_ref());

    let mut info = Vec::with_capacity(HKDF_INFO_PREFIX.len() + 64);
    info.extend_from_slice(HKDF_INFO_PREFIX);
    info.extend_from_slice(client_ed_pub);
    info.extend_from_slice(server_ed_pub);

    let mut okm = [0u8; 72];
    let mut prev: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < okm.len() {
        let mut ctx = hmac::Context::with_key(&prk);
        ctx.update(&prev);
        ctx.update(&info);
        ctx.update(&[counter]);
        let block = ctx.sign();
        prev = block.as_ref().to_vec();
        let take = prev.len().min(okm.len() - offset);
        okm[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter += 1;
    }

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut c2s_salt = [0u8; 4];
    let mut s2c_salt = [0u8; 4];
    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_salt.copy_from_slice(&okm[64..68]);
    s2c_salt.copy_from_slice(&okm[68..72]);
    okm.zeroize();

    V2SessionKeys {
        c2s_key,
        s2c_key,
        c2s_salt,
        s2c_salt,
    }
}

pub fn seal_counter_gcm(
    key_bytes: &[u8; 32],
    salt4: &[u8; 4],
    seq: u64,
    direction: u8,
    client_ed_pub: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let seq_be = seq.to_be_bytes();
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(salt4);
    iv[4..].copy_from_slice(&seq_be);

    let mut aad_bytes = [0u8; 41];
    aad_bytes[0] = direction;
    aad_bytes[1..9].copy_from_slice(&seq_be);
    aad_bytes[9..41].copy_from_slice(client_ed_pub);

    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| "bad AES key".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(iv),
        Aad::from(&aad_bytes),
        &mut in_out,
    )
    .map_err(|_| "AES-GCM seal failed".to_owned())?;

    let mut out = Vec::with_capacity(8 + in_out.len());
    out.extend_from_slice(&seq_be);
    out.extend_from_slice(&in_out);
    Ok(out)
}

pub fn open_counter_gcm(
    key_bytes: &[u8; 32],
    salt4: &[u8; 4],
    expected_seq: u64,
    direction: u8,
    client_ed_pub: &[u8; 32],
    wire_body: &[u8],
) -> Result<Vec<u8>, String> {
    if wire_body.len() < 8 + GCM_TAG_LEN {
        return Err("truncated encrypted frame".to_owned());
    }
    let mut seq_be = [0u8; 8];
    seq_be.copy_from_slice(&wire_body[..8]);
    let got_seq = u64::from_be_bytes(seq_be);
    if got_seq != expected_seq {
        return Err("replay or out-of-order frame detected".to_owned());
    }

    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(salt4);
    iv[4..].copy_from_slice(&seq_be);

    let mut aad_bytes = [0u8; 41];
    aad_bytes[0] = direction;
    aad_bytes[1..9].copy_from_slice(&seq_be);
    aad_bytes[9..41].copy_from_slice(client_ed_pub);

    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| "bad AES key".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let mut buf = wire_body[8..].to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(iv),
            Aad::from(&aad_bytes),
            &mut buf,
        )
        .map_err(|_| "AES-GCM authentication failed".to_owned())?;
    Ok(plain.to_vec())
}

#[must_use]
pub fn verify_ed25519(pub_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    UnparsedSigKey::new(&ED25519, pub_key)
        .verify(msg, sig)
        .is_ok()
}

#[must_use]
pub fn pack_envelope(header_json: &str, binary_payload: &[u8]) -> Vec<u8> {
    let jb = header_json.as_bytes();
    let len = u32::try_from(jb.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(4 + jb.len() + binary_payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(jb);
    out.extend_from_slice(binary_payload);
    out
}

pub fn unpack_envelope(raw: &[u8]) -> Result<(String, Vec<u8>), String> {
    if raw.len() < 4 {
        return Err("envelope header truncated".to_owned());
    }
    let json_len =
        usize::try_from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])).unwrap_or(usize::MAX);
    if json_len > raw.len() - 4 {
        return Err("invalid envelope json length".to_owned());
    }
    let json_str = std::str::from_utf8(&raw[4..4 + json_len])
        .map_err(|_| "invalid UTF-8 in RPC header".to_owned())?
        .to_owned();
    let bin = raw[4 + json_len..].to_vec();
    Ok((json_str, bin))
}

async fn write_wire_frame(
    stream: &mut BridgeStream,
    kind: u8,
    body: &[u8],
) -> Result<(), String> {
    let total = 1usize.saturating_add(body.len());
    if total > MAX_FRAME_BYTES {
        return Err("frame exceeds maximum size".to_owned());
    }
    stream.write_wire_frame(kind, body).await
}

async fn read_wire_frame(stream: &mut BridgeStream) -> Result<(u8, Vec<u8>), String> {
    stream.read_wire_frame().await
}

async fn open_enrollment_stream(
    host: &str,
    tcp_port: u16,
    relay_cfg: Option<&RemoteRelayConfig>,
) -> Result<BridgeStream, String> {
    let clean_host = host.trim();
    let is_relay_sentinel = clean_host.starts_with("relay://");
    if !is_relay_sentinel && !clean_host.is_empty() {
        let addr = format!("{clean_host}:{tcp_port}");
        let lan_timeout = if relay_cfg.is_some() {
            Duration::from_millis(1_400)
        } else {
            RPC_TIMEOUT
        };
        if let Ok(Ok(tcp)) = tokio::time::timeout(lan_timeout, TcpStream::connect(&addr)).await {
            let _ = tcp.set_nodelay(true);
            return Ok(BridgeStream::Tcp(tcp));
        } else if relay_cfg.is_none() {
            return Err(format!("Verbindung zu {addr} fehlgeschlagen."));
        }
    }
    if let Some(rcfg) = relay_cfg {
        let ws = RelayWsStream::connect(rcfg, Duration::from_secs(7)).await?;
        return Ok(BridgeStream::RelayWs(ws));
    }
    Err(format!(
        "Verbindung zu {clean_host}:{tcp_port} fehlgeschlagen."
    ))
}

fn local_subnet_broadcast() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:80").ok()?;
    if let IpAddr::V4(v4) = probe.local_addr().ok()?.ip()
        && !v4.is_loopback()
    {
        let o = v4.octets();
        return Some(Ipv4Addr::new(o[0], o[1], o[2], 255));
    }
    None
}

/// Broadcast a zero-PII UDP discovery probe across the local Wi-Fi subnet (`UDP 42420`).
#[must_use]
pub fn discover_phones_on_lan(timeout: Duration) -> Vec<DiscoveredPhone> {
    discover_phones_on_port(UDP_DISCOVERY_PORT, None, timeout)
}

#[must_use]
pub fn discover_phones_on_port(
    udp_port: u16,
    unicast_target: Option<IpAddr>,
    timeout: Duration,
) -> Vec<DiscoveredPhone> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));

    if let Some(ip) = unicast_target {
        let _ = sock.send_to(DISCOVERY_MAGIC_V2, SocketAddr::new(ip, udp_port));
    } else {
        let _ = sock.send_to(
            DISCOVERY_MAGIC_V2,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), udp_port),
        );
        if let Some(subnet_bcast) = local_subnet_broadcast() {
            let _ = sock.send_to(
                DISCOVERY_MAGIC_V2,
                SocketAddr::new(IpAddr::V4(subnet_bcast), udp_port),
            );
        }
    }

    let deadline = Instant::now() + timeout;
    let mut out: Vec<DiscoveredPhone> = Vec::new();
    let mut buf = [0u8; 1024];

    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Ok(val) = serde_json::from_slice::<Value>(&buf[..n])
                    && let Some(id) = val.get("device_id").and_then(Value::as_str)
                    && let Some(pub_hex) = val.get("ed25519_pub_hex").and_then(Value::as_str)
                    && pub_hex.len() == 64
                {
                    let model = val
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("Google Pixel")
                        .to_owned();
                    let tcp_port = val
                        .get("tcp_port")
                        .and_then(Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(TCP_RPC_PORT);
                    let host = src.ip().to_string();
                    let enroll_x25519_pub_hex = val
                        .get("enroll_x25519_pub_hex")
                        .and_then(Value::as_str)
                        .filter(|s| s.len() == 64)
                        .map(str::to_lowercase);
                    let oidc_tag_hex = val
                        .get("oidc_tag_hex")
                        .and_then(Value::as_str)
                        .filter(|s| s.len() == 64)
                        .map(str::to_lowercase);
                    if !out
                        .iter()
                        .any(|p| p.ed25519_pub_hex.eq_ignore_ascii_case(pub_hex))
                    {
                        out.push(DiscoveredPhone {
                            host,
                            tcp_port,
                            device_id: id.to_owned(),
                            ed25519_pub_hex: pub_hex.to_lowercase(),
                            model_name: model,
                            enroll_x25519_pub_hex,
                            oidc_tag_hex,
                            same_google_account: false,
                            stun_endpoint: None,
                            relay_available: false,
                            transport_hint: TransportMode::LocalWifi.as_str().to_owned(),
                        });
                    }
                }
            }
            Err(_) => {
                if unicast_target.is_some() && !out.is_empty() {
                    break;
                }
            }
        }
    }
    out
}

fn derive_oidc_enroll_seal_key(
    x25519_shared_32: &[u8; 32],
    client_ed_pub: &[u8; 32],
    phone_ed_pub: &[u8; 32],
) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_ed_pub);
    salt[32..].copy_from_slice(phone_ed_pub);
    let prk_tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &salt), x25519_shared_32);
    let prk_key = hmac::Key::new(hmac::HMAC_SHA256, prk_tag.as_ref());
    let mut ctx = hmac::Context::with_key(&prk_key);
    ctx.update(ENROLL_OIDC_HKDF_INFO);
    ctx.update(&[0x01]);
    let okm = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(okm.as_ref());
    out
}

fn build_oidc_enroll_aad(
    client_ed_pub: &[u8; 32],
    enroll_nonce_16: &[u8; 16],
    phone_ed_pub: &[u8; 32],
    eph_x25519_pub: &[u8; 32],
) -> [u8; 112] {
    let mut aad = [0u8; 112];
    aad[0..32].copy_from_slice(client_ed_pub);
    aad[32..48].copy_from_slice(enroll_nonce_16);
    aad[48..80].copy_from_slice(phone_ed_pub);
    aad[80..112].copy_from_slice(eph_x25519_pub);
    aad
}

/// Seal a key-bound Google OIDC `id_token` + `email` using `X25519 + HKDF-SHA256 + AES-256-GCM`
/// so neither email nor JWT ever traverses local Wi-Fi in cleartext.
pub fn seal_oidc_enrollment_proof(
    raw_id_token: &str,
    email: &str,
    client_ed_pub: &[u8; 32],
    enroll_nonce_16: &[u8; 16],
    phone_ed_pub: &[u8; 32],
    phone_enroll_x25519_pub: &[u8; 32],
) -> Result<(String, String, String), String> {
    let rng = SystemRandom::new();
    let eph_priv =
        EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| "X25519-Fehler".to_owned())?;
    let eph_pub_bytes = eph_priv
        .compute_public_key()
        .map_err(|_| "X25519-Pubkey-Fehler".to_owned())?;
    let eph_pub: [u8; 32] = eph_pub_bytes
        .as_ref()
        .try_into()
        .map_err(|_| "X25519-Längenfehler".to_owned())?;

    let mut key_32 = ring::agreement::agree_ephemeral(
        eph_priv,
        &UnparsedDhKey::new(&X25519, phone_enroll_x25519_pub),
        |shared| {
            let mut s = [0u8; 32];
            if shared.len() != 32 || shared.iter().all(|&b| b == 0) {
                return Err("ungültiges X25519-Geheimnis".to_owned());
            }
            s.copy_from_slice(shared);
            let k = derive_oidc_enroll_seal_key(&s, client_ed_pub, phone_ed_pub);
            s.zeroize();
            Ok(k)
        },
    )
    .map_err(|_| "X25519-Handshake fehlgeschlagen".to_owned())??;

    let mut iv = [0u8; 12];
    let fill_res = rng.fill(&mut iv);
    if fill_res.is_err() {
        key_32.zeroize();
        return Err("CSPRNG-Fehler".to_owned());
    }

    let aad = build_oidc_enroll_aad(client_ed_pub, enroll_nonce_16, phone_ed_pub, &eph_pub);
    let mut buf = json!({
        "id_token": raw_id_token.trim(),
        "email": email.trim(),
    })
    .to_string()
    .into_bytes();

    let seal_res = (|| -> Result<(), String> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, &key_32).map_err(|_| "AES-GCM-Keyfehler".to_owned())?;
        let key = LessSafeKey::new(unbound);
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(&aad), &mut buf)
            .map_err(|_| "AES-GCM-Verschlüsselung fehlgeschlagen".to_owned())
    })();
    key_32.zeroize();
    seal_res?;

    Ok((to_hex(&eph_pub), to_hex(&iv), to_hex(&buf)))
}

/// Initiate 1-Tap Phone Approval (or zero-click auto-approve when both devices share the same
/// verified Google Account `sub` via an `X25519`-sealed RS256 OIDC `id_token`), returning an
/// [`EnrollmentTicket`].
///
/// # Errors
/// Returns a user-facing German error string if the phone cannot be reached or signature verification fails.
#[allow(clippy::too_many_lines)]
pub async fn request_one_tap_enrollment(
    host: &str,
    tcp_port: u16,
    udp_port: u16,
    known_phone_pub_hex: Option<&str>,
    identity: &DeviceIdentity,
    client_name: &str,
    oidc_credentials: Option<OidcEnrollCredentials<'_>>,
) -> Result<EnrollmentTicket, String> {
    request_one_tap_enrollment_with_relay(
        host,
        tcp_port,
        udp_port,
        known_phone_pub_hex,
        identity,
        client_name,
        oidc_credentials,
        None,
    )
    .await
}

/// Same as [`request_one_tap_enrollment`], with optional Tier-3 Zero-Knowledge E2EE Relay fallback
/// so zero-click Google Sign-In auto-pairing works across completely separate networks (`v7.0.0`).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn request_one_tap_enrollment_with_relay(
    host: &str,
    tcp_port: u16,
    udp_port: u16,
    known_phone_pub_hex: Option<&str>,
    identity: &DeviceIdentity,
    client_name: &str,
    oidc_credentials: Option<OidcEnrollCredentials<'_>>,
    relay_cfg: Option<&RemoteRelayConfig>,
) -> Result<EnrollmentTicket, String> {
    let clean_host = host.trim();
    if clean_host.is_empty() {
        return Err("Bitte wähle dein Google Pixel aus.".to_owned());
    }

    let known_x25519_hex = oidc_credentials
        .and_then(|c| c.phone_enroll_x25519_pub_hex)
        .filter(|s| s.len() == 64)
        .map(str::to_lowercase);

    let (phone_pub_hex, resolved_enroll_x25519_hex) = if let Some(h) =
        known_phone_pub_hex.filter(|s| s.len() == 64)
    {
        if oidc_credentials.is_some() && known_x25519_hex.is_none() {
            let probed_x25519 = if let Ok(ip) = clean_host.parse::<IpAddr>() {
                tokio::task::spawn_blocking(move || {
                    discover_phones_on_port(udp_port, Some(ip), Duration::from_millis(450))
                })
                .await
                .ok()
                .and_then(|v| v.into_iter().next())
                .and_then(|p| p.enroll_x25519_pub_hex)
            } else {
                None
            };
            (h.to_lowercase(), probed_x25519)
        } else {
            (h.to_lowercase(), known_x25519_hex)
        }
    } else {
        let ip: IpAddr = clean_host
            .parse()
            .map_err(|_| format!("Ungültige IP-Adresse: {clean_host}"))?;
        let found = tokio::task::spawn_blocking(move || {
            discover_phones_on_port(udp_port, Some(ip), Duration::from_millis(900))
        })
        .await
        .map_err(|e| e.to_string())?;
        let first = found.into_iter().next().ok_or_else(|| {
                format!(
                    "Kein Google Pixel unter {clean_host} erreichbar. Bitte öffne kurz die gbridge-App auf deinem Pixel."
                )
            })?;
        (first.ed25519_pub_hex, first.enroll_x25519_pub_hex)
    };

    let phone_pub =
        from_hex_32(&phone_pub_hex).ok_or_else(|| "Ungültiger Pixel-Schlüssel".to_owned())?;
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce)
        .map_err(|_| "CSPRNG-Fehler".to_owned())?;

    let client_pub = identity.public_key();
    let mut to_sign = Vec::with_capacity(DOMAIN_ENROLL_REQ.len() + 32 + 16 + 32);
    to_sign.extend_from_slice(DOMAIN_ENROLL_REQ);
    to_sign.extend_from_slice(client_pub);
    to_sign.extend_from_slice(&nonce);
    to_sign.extend_from_slice(&phone_pub);
    let sig = identity.sign(&to_sign).map_err(|e| e.to_string())?;

    let mut req_obj = json!({
        "client_ed25519_pub_hex": to_hex(client_pub),
        "client_name": client_name,
        "nonce_hex": to_hex(&nonce),
        "sig_hex": to_hex(&sig),
    });

    if let Some(creds) = oidc_credentials
        && !creds.raw_id_token.trim().is_empty()
        && let Some(x_hex) = resolved_enroll_x25519_hex.as_deref()
        && let Some(phone_x25519_pub) = from_hex_32(x_hex)
        && let Ok((eph_hex, iv_hex, sealed_hex)) = seal_oidc_enrollment_proof(
            creds.raw_id_token,
            creds.email,
            client_pub,
            &nonce,
            &phone_pub,
            &phone_x25519_pub,
        )
    {
        req_obj["oidc_eph_x25519_pub_hex"] = Value::String(eph_hex);
        req_obj["oidc_iv_hex"] = Value::String(iv_hex);
        req_obj["oidc_sealed_hex"] = Value::String(sealed_hex);
    }

    let mut stream = open_enrollment_stream(clean_host, tcp_port, relay_cfg).await?;

    write_wire_frame(
        &mut stream,
        FRAME_V2_ENROLL_REQ,
        req_obj.to_string().as_bytes(),
    )
    .await?;
    let (kind, resp_body) = tokio::time::timeout(RPC_TIMEOUT, read_wire_frame(&mut stream))
        .await
        .map_err(|_| "Zeitüberschreitung bei Verbindungsanfrage.".to_owned())??;
    if kind != FRAME_V2_ENROLL_RESP {
        return Err("Unerwartete Antwort vom Smartphone.".to_owned());
    }
    let resp: Value =
        serde_json::from_slice(&resp_body).map_err(|_| "Ungültige JSON-Antwort.".to_owned())?;
    if resp.get("ok").and_then(Value::as_bool) != Some(true) {
        let reason = resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(format!("Verbindungsanfrage abgelehnt ({reason})."));
    }

    let status = resp
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("pending_approval");
    let model_name = resp
        .get("model_name")
        .and_then(Value::as_str)
        .unwrap_or("Google Pixel")
        .to_owned();
    let phone_id = resp
        .get("phone_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let shield_code = compute_shield_code(client_pub, &phone_pub);

    let immediately_approved = if status == "approved" {
        verify_approved_response(&resp, client_pub, &phone_pub, &nonce)?;
        Some(SavedLanPhoneSession {
            host: clean_host.to_owned(),
            tcp_port,
            phone_id: phone_id.clone(),
            model_name: model_name.clone(),
            phone_ed25519_pub_hex: phone_pub_hex.clone(),
        })
    } else {
        None
    };

    Ok(EnrollmentTicket {
        host: clean_host.to_owned(),
        tcp_port,
        phone_id,
        model_name,
        phone_ed25519_pub_hex: phone_pub_hex,
        shield_code,
        nonce_hex: to_hex(&nonce),
        immediately_approved,
    })
}

/// Poll whether the user tapped **"Verbinden erlauben"** on their Google Pixel.
///
/// Returns `Ok(Some(SavedLanPhoneSession))` once approved and `Ed25519`-verified, `Ok(None)` while
/// still pending, or `Err` if declined/expired.
pub async fn poll_one_tap_enrollment(
    ticket: &EnrollmentTicket,
    identity: &DeviceIdentity,
) -> Result<Option<SavedLanPhoneSession>, String> {
    poll_one_tap_enrollment_with_relay(ticket, identity, None).await
}

pub async fn poll_one_tap_enrollment_with_relay(
    ticket: &EnrollmentTicket,
    identity: &DeviceIdentity,
    relay_cfg: Option<&RemoteRelayConfig>,
) -> Result<Option<SavedLanPhoneSession>, String> {
    if let Some(done) = &ticket.immediately_approved {
        return Ok(Some(done.clone()));
    }
    let phone_pub = from_hex_32(&ticket.phone_ed25519_pub_hex)
        .ok_or_else(|| "Ungültiger Pixel-Schlüssel".to_owned())?;
    let nonce_vec =
        from_hex(&ticket.nonce_hex).ok_or_else(|| "Ungültiges Enrollment-Nonce".to_owned())?;
    let nonce: [u8; 16] = nonce_vec
        .try_into()
        .map_err(|_| "Ungültige Nonce-Länge".to_owned())?;
    let client_pub = identity.public_key();

    let mut to_sign = Vec::with_capacity(DOMAIN_ENROLL_POLL.len() + 32 + 16);
    to_sign.extend_from_slice(DOMAIN_ENROLL_POLL);
    to_sign.extend_from_slice(client_pub);
    to_sign.extend_from_slice(&nonce);
    let sig = identity.sign(&to_sign).map_err(|e| e.to_string())?;

    let req_obj = json!({
        "client_ed25519_pub_hex": to_hex(client_pub),
        "nonce_hex": ticket.nonce_hex,
        "sig_hex": to_hex(&sig),
    });

    let mut stream = open_enrollment_stream(&ticket.host, ticket.tcp_port, relay_cfg).await?;

    write_wire_frame(
        &mut stream,
        FRAME_V2_ENROLL_POLL,
        req_obj.to_string().as_bytes(),
    )
    .await?;
    let (kind, resp_body) = tokio::time::timeout(RPC_TIMEOUT, read_wire_frame(&mut stream))
        .await
        .map_err(|_| "Zeitüberschreitung beim Abfragen.".to_owned())??;
    if kind != FRAME_V2_ENROLL_RESP {
        return Err("Ungültiges Antwortpaket.".to_owned());
    }
    let resp: Value =
        serde_json::from_slice(&resp_body).map_err(|_| "Ungültiges JSON.".to_owned())?;
    let status = resp
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("declined_or_expired");
    match status {
        "pending_approval" => Ok(None),
        "approved" => {
            verify_approved_response(&resp, client_pub, &phone_pub, &nonce)?;
            let model_name = resp
                .get("model_name")
                .and_then(Value::as_str)
                .unwrap_or(&ticket.model_name)
                .to_owned();
            let phone_id = resp
                .get("phone_id")
                .and_then(Value::as_str)
                .unwrap_or(&ticket.phone_id)
                .to_owned();
            Ok(Some(SavedLanPhoneSession {
                host: ticket.host.clone(),
                tcp_port: ticket.tcp_port,
                phone_id,
                model_name,
                phone_ed25519_pub_hex: ticket.phone_ed25519_pub_hex.clone(),
            }))
        }
        _ => Err(
            "Die Verbindungsanfrage wurde auf dem Pixel abgelehnt oder ist abgelaufen.".to_owned(),
        ),
    }
}

/// Enroll immediately using a 256-bit optical QR token (`gbridge://enroll/v2?...`).
///
/// # Errors
/// Returns an error if the token HMAC or mutual `Ed25519` verification fails.
pub async fn enroll_with_optical_token(
    host: &str,
    tcp_port: u16,
    phone_ed25519_pub_hex: &str,
    token_hex: &str,
    identity: &DeviceIdentity,
    client_name: &str,
) -> Result<SavedLanPhoneSession, String> {
    let phone_pub = from_hex_32(phone_ed25519_pub_hex)
        .ok_or_else(|| "Ungültiger Pixel-Schlüssel im Kopplungscode.".to_owned())?;
    let token_bytes =
        from_hex_32(token_hex).ok_or_else(|| "Ungültiger 256-Bit-Kopplungstoken.".to_owned())?;
    let client_pub = identity.public_key();

    let rng = SystemRandom::new();
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce)
        .map_err(|_| "CSPRNG-Fehler".to_owned())?;

    let tkey = hmac::Key::new(hmac::HMAC_SHA256, &token_bytes);
    let mut hctx = hmac::Context::with_key(&tkey);
    hctx.update(client_pub);
    hctx.update(&nonce);
    hctx.update(&phone_pub);
    let token_hmac = hctx.sign();

    let mut to_sign = Vec::with_capacity(DOMAIN_ENROLL_TOKEN.len() + 32 + 16 + 32);
    to_sign.extend_from_slice(DOMAIN_ENROLL_TOKEN);
    to_sign.extend_from_slice(client_pub);
    to_sign.extend_from_slice(&nonce);
    to_sign.extend_from_slice(token_hmac.as_ref());
    let sig = identity.sign(&to_sign).map_err(|e| e.to_string())?;

    let req_obj = json!({
        "client_ed25519_pub_hex": to_hex(client_pub),
        "client_name": client_name,
        "nonce_hex": to_hex(&nonce),
        "token_hmac_hex": to_hex(token_hmac.as_ref()),
        "sig_hex": to_hex(&sig),
    });

    let addr = format!("{}:{tcp_port}", host.trim());
    let tcp = tokio::time::timeout(RPC_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| "Smartphone nicht erreichbar.".to_owned())?
        .map_err(|e| format!("Verbindung fehlgeschlagen: {e}"))?;
    let mut stream = BridgeStream::Tcp(tcp);

    write_wire_frame(
        &mut stream,
        FRAME_V2_ENROLL_TOKEN,
        req_obj.to_string().as_bytes(),
    )
    .await?;
    let (kind, resp_body) = tokio::time::timeout(RPC_TIMEOUT, read_wire_frame(&mut stream))
        .await
        .map_err(|_| "Zeitüberschreitung.".to_owned())??;
    if kind != FRAME_V2_ENROLL_RESP {
        return Err("Ungültige Antwort vom Pixel.".to_owned());
    }
    let resp: Value =
        serde_json::from_slice(&resp_body).map_err(|_| "Ungültiges JSON.".to_owned())?;
    if resp.get("status").and_then(Value::as_str) != Some("approved") {
        return Err("Kopplungstoken ungültig oder bereits verwendet.".to_owned());
    }
    verify_approved_response(&resp, client_pub, &phone_pub, &nonce)?;
    let model_name = resp
        .get("model_name")
        .and_then(Value::as_str)
        .unwrap_or("Google Pixel")
        .to_owned();
    let phone_id = resp
        .get("phone_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    Ok(SavedLanPhoneSession {
        host: host.trim().to_owned(),
        tcp_port,
        phone_id,
        model_name,
        phone_ed25519_pub_hex: phone_ed25519_pub_hex.to_lowercase(),
    })
}

fn verify_approved_response(
    resp: &Value,
    client_pub: &[u8; 32],
    expected_phone_pub: &[u8; 32],
    nonce: &[u8; 16],
) -> Result<(), String> {
    let got_pub = resp
        .get("phone_ed25519_pub_hex")
        .and_then(Value::as_str)
        .and_then(from_hex_32)
        .ok_or_else(|| "Antwort enthält keinen gültigen Ed25519-Schlüssel.".to_owned())?;
    if &got_pub != expected_phone_pub {
        return Err(
            "MITM-Warnung: Ed25519-Schlüssel des Smartphones stimmt nicht überein!".to_owned(),
        );
    }
    let server_sig = resp
        .get("server_sig_hex")
        .and_then(Value::as_str)
        .and_then(from_hex_64)
        .ok_or_else(|| "Server-Signatur fehlt.".to_owned())?;

    let mut transcript = Vec::with_capacity(DOMAIN_ENROLL_OK.len() + 32 + 32 + 16);
    transcript.extend_from_slice(DOMAIN_ENROLL_OK);
    transcript.extend_from_slice(client_pub);
    transcript.extend_from_slice(expected_phone_pub);
    transcript.extend_from_slice(nonce);

    if !verify_ed25519(expected_phone_pub, &transcript, &server_sig) {
        return Err("Ed25519-Signaturprüfung des Smartphones fehlgeschlagen.".to_owned());
    }
    Ok(())
}

struct ActiveV2Conn {
    stream: BridgeStream,
    keys: V2SessionKeys,
    next_seq: u64,
}

/// Pooled, forward-secret `LanBridgeV2` client with 3-tier automatic transport selection
/// (`Local Wi-Fi` -> `Direct P2P` -> `Zero-Knowledge E2EE Relay`).
pub struct LanPhoneClient {
    endpoint: StdMutex<(String, u16)>,
    phone_id: String,
    model_name: String,
    phone_ed25519_pub: [u8; 32],
    identity: Arc<DeviceIdentity>,
    remote_relay: StdMutex<Option<RemoteRelayConfig>>,
    active_transport: StdMutex<TransportMode>,
    conn: AsyncMutex<Option<ActiveV2Conn>>,
    stream_conn: AsyncMutex<Option<ActiveV2Conn>>,
    audio_conn: AsyncMutex<Option<ActiveV2Conn>>,
    input_conn: AsyncMutex<Option<ActiveV2Conn>>,
    push_conn: AsyncMutex<Option<ActiveV2Conn>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanRemoteAudioPoll {
    pub state: String,
    pub sample_rate: u32,
    pub channels: u8,
    pub latest_seq: u64,
    pub pcm_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanStreamInputAck {
    pub ok: bool,
    pub input_ready: bool,
}

impl LanPhoneClient {
    /// Construct a client bound to `identity` and the pinned `saved` Pixel public key.
    ///
    /// # Errors
    /// Returns an error if `saved.phone_ed25519_pub_hex` is malformed.
    pub fn from_saved(
        saved: &SavedLanPhoneSession,
        identity: Arc<DeviceIdentity>,
    ) -> Result<Self, String> {
        let phone_ed25519_pub = from_hex_32(&saved.phone_ed25519_pub_hex)
            .ok_or_else(|| "Gespeicherter Pixel-Schlüssel ist ungültig".to_owned())?;
        Ok(Self {
            endpoint: StdMutex::new((saved.host.clone(), saved.tcp_port)),
            phone_id: saved.phone_id.clone(),
            model_name: saved.model_name.clone(),
            phone_ed25519_pub,
            identity,
            remote_relay: StdMutex::new(None),
            active_transport: StdMutex::new(if saved.host.starts_with("relay://") {
                TransportMode::EncryptedRelay
            } else {
                TransportMode::LocalWifi
            }),
            conn: AsyncMutex::new(None),
            stream_conn: AsyncMutex::new(None),
            audio_conn: AsyncMutex::new(None),
            input_conn: AsyncMutex::new(None),
            push_conn: AsyncMutex::new(None),
        })
    }

    pub fn set_remote_relay_config(&self, cfg: Option<RemoteRelayConfig>) {
        if let Ok(mut g) = self.remote_relay.lock() {
            *g = cfg;
        }
    }

    #[must_use]
    pub fn transport_mode(&self) -> TransportMode {
        self.active_transport
            .lock()
            .map_or(TransportMode::LocalWifi, |g| *g)
    }

    fn set_transport_mode(&self, mode: TransportMode) {
        if let Ok(mut g) = self.active_transport.lock() {
            *g = mode;
        }
    }

    #[must_use]
    pub fn host(&self) -> String {
        self.endpoint
            .lock()
            .map_or_else(|_| String::new(), |g| g.0.clone())
    }

    #[must_use]
    pub fn phone_id(&self) -> &str {
        &self.phone_id
    }

    #[must_use]
    pub fn model_name(&self) -> &str {
        &self.model_name
    }

    pub fn update_endpoint(&self, host: String, tcp_port: u16) {
        if let Ok(mut g) = self.endpoint.lock() {
            *g = (host, tcp_port);
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn open_fresh_v2_conn(&self) -> Result<ActiveV2Conn, String> {
        let (host, port) = self
            .endpoint
            .lock()
            .map_err(|_| "endpoint lock poisoned".to_owned())?
            .clone();
        let relay_cfg = self.remote_relay.lock().ok().and_then(|g| g.clone());
        let is_relay_sentinel = host.starts_with("relay://");

        let mut stream: Option<BridgeStream> = None;

        // Tier 1: Local Wi-Fi Direct TCP (< 2 ms, $0 traffic)
        if !is_relay_sentinel && !host.is_empty() {
            let addr = format!("{host}:{port}");
            let lan_timeout = if relay_cfg.is_some() {
                Duration::from_millis(950)
            } else {
                Duration::from_secs(2)
            };
            if let Ok(Ok(s)) = tokio::time::timeout(lan_timeout, TcpStream::connect(&addr)).await {
                self.set_transport_mode(TransportMode::LocalWifi);
                stream = Some(BridgeStream::Tcp(s));
            } else {
                // Attempt zero-PII UDP re-discovery in case the Pixel roamed to a new DHCP IP:
                let expected_hex = to_hex(&self.phone_ed25519_pub);
                let rediscovered = tokio::task::spawn_blocking(move || {
                    discover_phones_on_lan(Duration::from_millis(500))
                        .into_iter()
                        .find(|p| p.ed25519_pub_hex.eq_ignore_ascii_case(&expected_hex))
                })
                .await
                .ok()
                .flatten();

                if let Some(found) = rediscovered {
                    self.update_endpoint(found.host.clone(), found.tcp_port);
                    let new_addr = format!("{}:{}", found.host, found.tcp_port);
                    if let Ok(Ok(s)) =
                        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&new_addr))
                            .await
                    {
                        self.set_transport_mode(TransportMode::LocalWifi);
                        stream = Some(BridgeStream::Tcp(s));
                    }
                }
            }
        }

        // Tier 2: Direct Internet P2P (when STUN public IP is directly reachable on tcp_port)
        if stream.is_none()
            && let Some(rcfg) = relay_cfg.as_ref()
            && let Some(stun_ep) = rcfg.phone_stun_endpoint.as_deref()
            && let Ok(parsed_addr) = stun_ep.parse::<SocketAddr>()
            && is_public_routable_ip(parsed_addr.ip())
        {
            let p2p_target = SocketAddr::new(parsed_addr.ip(), port);
            if let Ok(Ok(s)) =
                tokio::time::timeout(Duration::from_millis(550), TcpStream::connect(p2p_target))
                    .await
            {
                self.set_transport_mode(TransportMode::DirectP2p);
                stream = Some(BridgeStream::Tcp(s));
            }
        }

        // Tier 3: Zero-Knowledge E2EE WebSocket Relay fallback (100% reachable across 5G / CGNAT)
        if stream.is_none()
            && let Some(rcfg) = relay_cfg.as_ref()
        {
            let ws = RelayWsStream::connect(rcfg, Duration::from_secs(6)).await?;
            self.set_transport_mode(TransportMode::EncryptedRelay);
            stream = Some(BridgeStream::RelayWs(ws));
        }

        let mut stream = stream.ok_or_else(|| {
            format!("Pixel unter {host}:{port} momentan weder lokal noch remote erreichbar")
        })?;
        stream.set_nodelay(true);

        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| "X25519 keygen failed".to_owned())?;
        let eph_pub_bytes: [u8; 32] = eph_priv
            .compute_public_key()
            .map_err(|_| "X25519 pubkey failed".to_owned())?
            .as_ref()
            .try_into()
            .map_err(|_| "X25519 length mismatch".to_owned())?;
        let mut client_random = [0u8; 16];
        rng.fill(&mut client_random)
            .map_err(|_| "CSPRNG failure".to_owned())?;

        let client_ed_pub = self.identity.public_key();
        let mut hello_transcript = Vec::with_capacity(DOMAIN_CLIENT_HELLO.len() + 32 + 32 + 16);
        hello_transcript.extend_from_slice(DOMAIN_CLIENT_HELLO);
        hello_transcript.extend_from_slice(client_ed_pub);
        hello_transcript.extend_from_slice(&eph_pub_bytes);
        hello_transcript.extend_from_slice(&client_random);
        let client_sig = self
            .identity
            .sign(&hello_transcript)
            .map_err(|e| e.to_string())?;

        let mut hello_body = Vec::with_capacity(144);
        hello_body.extend_from_slice(client_ed_pub);
        hello_body.extend_from_slice(&eph_pub_bytes);
        hello_body.extend_from_slice(&client_random);
        hello_body.extend_from_slice(&client_sig);

        write_wire_frame(&mut stream, FRAME_V2_HELLO, &hello_body).await?;
        let (kind, s_body) = tokio::time::timeout(RPC_TIMEOUT, read_wire_frame(&mut stream))
            .await
            .map_err(|_| "Handshake timeout".to_owned())??;
        if kind == FRAME_AUTH_ERR {
            return Err("AUTH_REVOKED_OR_UNPAIRED".to_owned());
        }
        if kind != FRAME_V2_SERVER_HELLO || s_body.len() != 144 {
            return Err("Invalid ServerHello from phone".to_owned());
        }

        let s_ed_pub: [u8; 32] = s_body[0..32].try_into().unwrap();
        let s_eph_pub: [u8; 32] = s_body[32..64].try_into().unwrap();
        let s_random: [u8; 16] = s_body[64..80].try_into().unwrap();
        let s_sig: [u8; 64] = s_body[80..144].try_into().unwrap();

        if s_ed_pub != self.phone_ed25519_pub {
            return Err("Pinned phone Ed25519 key mismatch (MITM blocked)".to_owned());
        }

        let mut s_transcript =
            Vec::with_capacity(DOMAIN_SERVER_HELLO.len() + 32 + 32 + 32 + 32 + 16 + 16);
        s_transcript.extend_from_slice(DOMAIN_SERVER_HELLO);
        s_transcript.extend_from_slice(client_ed_pub);
        s_transcript.extend_from_slice(&s_ed_pub);
        s_transcript.extend_from_slice(&eph_pub_bytes);
        s_transcript.extend_from_slice(&s_eph_pub);
        s_transcript.extend_from_slice(&client_random);
        s_transcript.extend_from_slice(&s_random);
        if !verify_ed25519(&s_ed_pub, &s_transcript, &s_sig) {
            return Err("ServerHello Ed25519 signature invalid".to_owned());
        }

        let peer_dh = UnparsedDhKey::new(&X25519, s_eph_pub);
        let keys = ring::agreement::agree_ephemeral(eph_priv, &peer_dh, |shared_slice| {
            let mut dh = [0u8; 32];
            if shared_slice.len() != 32 || shared_slice.iter().all(|&b| b == 0) {
                return Err("weak X25519 shared secret".to_owned());
            }
            dh.copy_from_slice(shared_slice);
            let derived =
                derive_v2_session_keys(&dh, &client_random, &s_random, client_ed_pub, &s_ed_pub);
            dh.zeroize();
            Ok(derived)
        })
        .map_err(|_| "X25519 key agreement failed".to_owned())??;

        Ok(ActiveV2Conn {
            stream,
            keys,
            next_seq: 0,
        })
    }

    async fn rpc_once_on_conn(
        &self,
        active: &mut ActiveV2Conn,
        req_json: &Value,
        binary_in: &[u8],
        timeout: Duration,
    ) -> Result<(Value, Vec<u8>), String> {
        let seq = active.next_seq;
        let client_ed_pub = self.identity.public_key();
        let plain = pack_envelope(&req_json.to_string(), binary_in);
        let sealed = seal_counter_gcm(
            &active.keys.c2s_key,
            &active.keys.c2s_salt,
            seq,
            DIR_CLIENT_TO_SERVER,
            client_ed_pub,
            &plain,
        )?;

        write_wire_frame(&mut active.stream, FRAME_V2_DATA, &sealed).await?;
        let (kind, resp_wire) = tokio::time::timeout(timeout, read_wire_frame(&mut active.stream))
            .await
            .map_err(|_| "RPC timeout".to_owned())??;
        if kind == FRAME_AUTH_ERR {
            return Err("AUTH_REVOKED_OR_UNPAIRED".to_owned());
        }
        if kind != FRAME_V2_DATA {
            return Err(format!("unexpected RPC frame kind: 0x{kind:02x}"));
        }

        let plain_resp = open_counter_gcm(
            &active.keys.s2c_key,
            &active.keys.s2c_salt,
            seq,
            DIR_SERVER_TO_CLIENT,
            client_ed_pub,
            &resp_wire,
        )?;
        active.next_seq = seq + 1;

        let (resp_json_str, bin_out) = unpack_envelope(&plain_resp)?;
        let val: Value = serde_json::from_str(&resp_json_str)
            .map_err(|_| "invalid RPC response JSON".to_owned())?;
        Ok((val, bin_out))
    }

    /// Execute an encrypted, replay-protected RPC over the pooled `LanBridgeV2` session,
    /// transparently reconnecting once if an idle TCP socket was closed.
    pub async fn rpc_call(
        &self,
        req_json: &Value,
        binary_in: &[u8],
    ) -> Result<(Value, Vec<u8>), String> {
        self.rpc_call_with_timeout(req_json, binary_in, RPC_TIMEOUT)
            .await
    }

    pub async fn rpc_call_with_timeout(
        &self,
        req_json: &Value,
        binary_in: &[u8],
        timeout: Duration,
    ) -> Result<(Value, Vec<u8>), String> {
        let mut guard = self.conn.lock().await;
        if let Some(existing) = guard.as_mut() {
            match self
                .rpc_once_on_conn(existing, req_json, binary_in, timeout)
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) if err == "AUTH_REVOKED_OR_UNPAIRED" => {
                    *guard = None;
                    return Err(err);
                }
                Err(_) => {
                    *guard = None;
                }
            }
        }

        let mut fresh = self.open_fresh_v2_conn().await?;
        let res = self
            .rpc_once_on_conn(&mut fresh, req_json, binary_in, timeout)
            .await;
        if res.is_ok() {
            *guard = Some(fresh);
        }
        res
    }

    /// Execute a dedicated video-streaming RPC on a separate `LanBridgeV2` TCP socket so 60fps
    /// `stream_poll` calls never block VFS Explorer file transfers or instant pointer/key input.
    pub async fn stream_rpc_call(
        &self,
        req_json: &Value,
        binary_in: &[u8],
    ) -> Result<(Value, Vec<u8>), String> {
        let mut guard = self.stream_conn.lock().await;
        if let Some(existing) = guard.as_mut() {
            match self
                .rpc_once_on_conn(existing, req_json, binary_in, RPC_TIMEOUT)
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) if err == "AUTH_REVOKED_OR_UNPAIRED" => {
                    *guard = None;
                    return Err(err);
                }
                Err(_) => {
                    *guard = None;
                }
            }
        }

        let mut fresh = self.open_fresh_v2_conn().await?;
        let res = self
            .rpc_once_on_conn(&mut fresh, req_json, binary_in, RPC_TIMEOUT)
            .await;
        if res.is_ok() {
            *guard = Some(fresh);
        }
        res
    }

    /// Dedicated fourth `LanBridgeV2` TCP lane (`TCP_NODELAY`) exclusively for interactive mouse
    /// taps, drags, scrolls, and keyboard input so clicks never wait behind clipboard polling,
    /// hub telemetry, or Windows Explorer file transfers.
    pub async fn input_rpc_call(
        &self,
        req_json: &Value,
        binary_in: &[u8],
    ) -> Result<(Value, Vec<u8>), String> {
        let mut guard = self.input_conn.lock().await;
        if let Some(existing) = guard.as_mut() {
            match self
                .rpc_once_on_conn(existing, req_json, binary_in, RPC_TIMEOUT)
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) if err == "AUTH_REVOKED_OR_UNPAIRED" => {
                    *guard = None;
                    return Err(err);
                }
                Err(_) => {
                    *guard = None;
                }
            }
        }

        let mut fresh = self.open_fresh_v2_conn().await?;
        let res = self
            .rpc_once_on_conn(&mut fresh, req_json, binary_in, RPC_TIMEOUT)
            .await;
        if res.is_ok() {
            *guard = Some(fresh);
        }
        res
    }

    /// Dedicated third `LanBridgeV2` lane for zero-traffic background long-polling
    /// (`screenshot_wait_next`), never contending with 60fps video or interactive pointer input.
    pub async fn push_rpc_call(
        &self,
        req_json: &Value,
        binary_in: &[u8],
        timeout: Duration,
    ) -> Result<(Value, Vec<u8>), String> {
        let mut guard = self.push_conn.lock().await;
        if let Some(existing) = guard.as_mut() {
            match self
                .rpc_once_on_conn(existing, req_json, binary_in, timeout)
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) if err == "AUTH_REVOKED_OR_UNPAIRED" => {
                    *guard = None;
                    return Err(err);
                }
                Err(_) => {
                    *guard = None;
                }
            }
        }

        let mut fresh = self.open_fresh_v2_conn().await?;
        let res = self
            .rpc_once_on_conn(&mut fresh, req_json, binary_in, timeout)
            .await;
        if res.is_ok() {
            *guard = Some(fresh);
        }
        res
    }

    /// Dedicated fourth `LanBridgeV2` lane for low-latency 48 kHz stereo PCM audio streaming
    /// (`audio_poll`), isolated from H.264 video frames, touch input, and background file sync.
    pub async fn audio_rpc_call(
        &self,
        req_json: &Value,
        binary_in: &[u8],
    ) -> Result<(Value, Vec<u8>), String> {
        let mut guard = self.audio_conn.lock().await;
        if let Some(existing) = guard.as_mut() {
            match self
                .rpc_once_on_conn(existing, req_json, binary_in, RPC_TIMEOUT)
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) if err == "AUTH_REVOKED_OR_UNPAIRED" => {
                    *guard = None;
                    return Err(err);
                }
                Err(_) => {
                    *guard = None;
                }
            }
        }

        let mut fresh = self.open_fresh_v2_conn().await?;
        let res = self
            .rpc_once_on_conn(&mut fresh, req_json, binary_in, RPC_TIMEOUT)
            .await;
        if res.is_ok() {
            *guard = Some(fresh);
        }
        res
    }

    pub async fn get_info(&self) -> Result<LivePhoneInfo, String> {
        let (val, _) = self.rpc_call(&json!({ "op": "get_info" }), &[]).await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err("get_info failed".to_owned());
        }
        Ok(LivePhoneInfo {
            model_name: val
                .get("model_name")
                .and_then(Value::as_str)
                .unwrap_or(&self.model_name)
                .to_owned(),
            battery_percent: val
                .get("battery_percent")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(100),
            charging: val
                .get("charging")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            network_label: val
                .get("network_label")
                .and_then(Value::as_str)
                .unwrap_or("Wi-Fi")
                .to_owned(),
            dnd_enabled: val
                .get("dnd_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            storage_granted: val
                .get("storage_granted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            google_email: val
                .get("google_email")
                .and_then(Value::as_str)
                .map(str::to_owned),
            stream_active: val
                .get("stream_active")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            stream_ready: val
                .get("stream_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            input_ready: val
                .get("input_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    pub async fn list_apps(&self) -> Result<Vec<LivePhoneApp>, String> {
        let (val, _) = self.rpc_call(&json!({ "op": "list_apps" }), &[]).await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err("list_apps failed".to_owned());
        }
        let mut apps = Vec::new();
        if let Some(arr) = val.get("apps").and_then(Value::as_array) {
            for item in arr {
                let Some(pkg) = item.get("package_name").and_then(Value::as_str) else {
                    continue;
                };
                let label = item
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or(pkg)
                    .to_owned();
                let icon_data_url = item
                    .get("icon_png_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && B64.decode(s).is_ok())
                    .map(|b64| format!("data:image/png;base64,{b64}"));
                let version_code = item
                    .get("version_code")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let apk_exportable = item
                    .get("apk_exportable")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                apps.push(LivePhoneApp {
                    package_name: pkg.to_owned(),
                    label,
                    icon_data_url,
                    version_code,
                    apk_exportable,
                });
            }
        }
        Ok(apps)
    }

    pub async fn set_ring(&self, active: bool) -> Result<bool, String> {
        let (val, _) = self
            .rpc_call(&json!({ "op": "set_ring", "active": active }), &[])
            .await?;
        Ok(val.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn set_dnd(&self, enabled: bool) -> Result<bool, String> {
        let (val, _) = self
            .rpc_call(&json!({ "op": "set_dnd", "enabled": enabled }), &[])
            .await?;
        Ok(val.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn clipboard_get(&self) -> Result<Option<RemoteClipboardItem>, String> {
        let (val, bytes) = self
            .rpc_call(&json!({ "op": "clipboard_get" }), &[])
            .await?;
        if val.get("has_item").and_then(Value::as_bool) != Some(true) || bytes.is_empty() {
            return Ok(None);
        }
        Ok(Some(RemoteClipboardItem {
            kind: val
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("text")
                .to_owned(),
            mime_type: val
                .get("mime_type")
                .and_then(Value::as_str)
                .unwrap_or("text/plain;charset=utf-8")
                .to_owned(),
            sha256_hex: val
                .get("sha256_hex")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            bytes,
        }))
    }

    pub async fn clipboard_set(
        &self,
        kind: &str,
        mime_type: &str,
        payload: &[u8],
    ) -> Result<bool, String> {
        let (val, _) = self
            .rpc_call(
                &json!({
                    "op": "clipboard_set",
                    "kind": kind,
                    "mime_type": mime_type,
                }),
                payload,
            )
            .await?;
        Ok(val.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    /// Long-poll for the next screenshot taken on the paired Google Pixel (`< 50 ms` LAN delivery
    /// on trigger, `0` packets while idle).
    pub async fn screenshot_wait_next(
        &self,
        after_seq: u64,
        wait_ms: u64,
    ) -> Result<RemoteScreenshotWaitResult, String> {
        let clamped_wait = wait_ms.min(12_000);
        let timeout = Duration::from_millis(clamped_wait + 8_000);
        let (val, bytes) = self
            .push_rpc_call(
                &json!({
                    "op": "screenshot_wait_next",
                    "after_seq": after_seq,
                    "wait_ms": clamped_wait,
                }),
                &[],
                timeout,
            )
            .await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err("screenshot_wait_next failed".to_owned());
        }
        let latest_seq = val
            .get("latest_seq")
            .and_then(Value::as_u64)
            .unwrap_or(after_seq);
        let has_item = val
            .get("has_screenshot")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_item || bytes.is_empty() {
            return Ok(RemoteScreenshotWaitResult {
                latest_seq,
                item: None,
            });
        }
        let item = RemoteScreenshotItem {
            seq: val.get("seq").and_then(Value::as_u64).unwrap_or(latest_seq),
            file_name: val
                .get("file_name")
                .and_then(Value::as_str)
                .unwrap_or("Screenshot_Pixel.png")
                .to_owned(),
            mime_type: val
                .get("mime_type")
                .and_then(Value::as_str)
                .unwrap_or("image/png")
                .to_owned(),
            sha256_hex: val
                .get("sha256_hex")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            bytes,
        };
        Ok(RemoteScreenshotWaitResult {
            latest_seq,
            item: Some(item),
        })
    }

    /// Push a local Windows 11 screenshot directly into the paired Google Pixel's
    /// `Pictures/Screenshots` gallery & Android clipboard.
    pub async fn screenshot_push(
        &self,
        file_name: &str,
        mime_type: &str,
        payload: &[u8],
    ) -> Result<bool, String> {
        let (val, _) = self
            .rpc_call_with_timeout(
                &json!({
                    "op": "screenshot_push",
                    "file_name": file_name,
                    "mime_type": mime_type,
                }),
                payload,
                Duration::from_secs(15),
            )
            .await?;
        Ok(val.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    /// List pending files or URLs shared from Android apps via `"Send to Windows PC"` (`v6.1.0`).
    pub async fn pc_inbox_list(&self) -> Result<Vec<RemotePcInboxEntry>, String> {
        let (val, _) = self
            .rpc_call(&json!({ "op": "pc_inbox_list" }), &[])
            .await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err("pc_inbox_list failed".to_owned());
        }
        let mut out = Vec::new();
        if let Some(arr) = val.get("items").and_then(Value::as_array) {
            for entry in arr {
                let Some(id) = entry.get("id").and_then(Value::as_u64) else {
                    continue;
                };
                out.push(RemotePcInboxEntry {
                    id,
                    kind: entry
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("file")
                        .to_owned(),
                    file_name: entry
                        .get("file_name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    mime_type: entry
                        .get("mime_type")
                        .and_then(Value::as_str)
                        .unwrap_or("application/octet-stream")
                        .to_owned(),
                    byte_size: entry.get("byte_size").and_then(Value::as_u64).unwrap_or(0),
                    url: entry
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    text: entry
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                });
            }
        }
        Ok(out)
    }

    /// Read a binary chunk from a staged `"Send to Windows PC"` file item (`v6.1.0`).
    pub async fn pc_inbox_read_chunk(
        &self,
        id: u64,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, String> {
        let (val, bytes) = self
            .rpc_call_with_timeout(
                &json!({
                    "op": "pc_inbox_read_chunk",
                    "id": id,
                    "offset": offset,
                    "length": length,
                }),
                &[],
                Duration::from_secs(20),
            )
            .await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("pc_inbox_read_chunk_failed");
            return Err(err.to_owned());
        }
        Ok(bytes)
    }

    /// Acknowledge receipt of a `"Send to Windows PC"` item so the phone deletes its staged temp file.
    pub async fn pc_inbox_ack(&self, id: u64) -> Result<bool, String> {
        let (val, _) = self
            .rpc_call(&json!({ "op": "pc_inbox_ack", "id": id }), &[])
            .await?;
        Ok(val.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    /// Upload a file chunk from Windows/Linux directly into Android's `Downloads` collection (`v6.1.0`).
    pub async fn phone_downloads_write_chunk(
        &self,
        transfer_id: &str,
        file_name: &str,
        mime_type: &str,
        offset: u64,
        is_final: bool,
        chunk: &[u8],
    ) -> Result<String, String> {
        let (val, _) = self
            .rpc_call_with_timeout(
                &json!({
                    "op": "phone_downloads_write_chunk",
                    "transfer_id": transfer_id,
                    "file_name": file_name,
                    "mime_type": mime_type,
                    "offset": offset,
                    "is_final": is_final,
                }),
                chunk,
                Duration::from_secs(25),
            )
            .await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("phone_downloads_write_failed");
            return Err(err.to_owned());
        }
        Ok(val
            .get("saved_name")
            .and_then(Value::as_str)
            .unwrap_or(file_name)
            .to_owned())
    }

    fn parse_stream_poll(val: &Value, batch_bytes: Vec<u8>) -> Result<LanRemoteStreamPoll, String> {
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("stream_rpc_failed");
            return Err(err.to_owned());
        }
        Ok(LanRemoteStreamPoll {
            state: val
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("idle")
                .to_owned(),
            latest_seq: val.get("latest_seq").and_then(Value::as_u64).unwrap_or(0),
            width: val
                .get("width")
                .and_then(Value::as_u64)
                .and_then(|w| u32::try_from(w).ok())
                .unwrap_or(1080),
            height: val
                .get("height")
                .and_then(Value::as_u64)
                .and_then(|h| u32::try_from(h).ok())
                .unwrap_or(2400),
            target_package: val
                .get("target_package")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            input_ready: val
                .get("input_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            batch_bytes,
        })
    }

    pub async fn stream_start(
        &self,
        package_name: &str,
        max_size: u32,
        bitrate: u32,
    ) -> Result<LanRemoteStreamPoll, String> {
        let (val, bytes) = self
            .stream_rpc_call(
                &json!({
                    "op": "stream_start",
                    "package_name": package_name,
                    "max_size": max_size,
                    "bitrate": bitrate,
                }),
                &[],
            )
            .await?;
        Self::parse_stream_poll(&val, bytes)
    }

    pub async fn stream_poll(
        &self,
        after_seq: u64,
        wait_ms: u64,
    ) -> Result<LanRemoteStreamPoll, String> {
        let (val, bytes) = self
            .stream_rpc_call(
                &json!({
                    "op": "stream_poll",
                    "after_seq": after_seq,
                    "wait_ms": wait_ms,
                }),
                &[],
            )
            .await?;
        Self::parse_stream_poll(&val, bytes)
    }

    pub async fn stream_pause(&self, return_home: bool) -> Result<(), String> {
        let _ = self
            .stream_rpc_call(
                &json!({
                    "op": "stream_pause",
                    "return_home": return_home,
                }),
                &[],
            )
            .await?;
        Ok(())
    }

    pub async fn stream_stop(&self) -> Result<(), String> {
        self.stream_stop_with_mode(false).await
    }

    pub async fn stream_stop_with_mode(&self, keep_unlocked: bool) -> Result<(), String> {
        let _ = self
            .stream_rpc_call(
                &json!({
                    "op": "stream_stop",
                    "keep_unlocked": keep_unlocked,
                }),
                &[],
            )
            .await?;
        Ok(())
    }

    pub async fn session_heartbeat(&self) -> Result<(bool, u64), String> {
        let (val, _) = self
            .rpc_call(&json!({ "op": "session_heartbeat" }), &[])
            .await?;
        let active = val
            .get("unlocked_session")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let rem = val
            .get("remaining_lock_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok((active, rem))
    }

    pub async fn lock_phone(&self) -> Result<bool, String> {
        let (val, _) = self.rpc_call(&json!({ "op": "lock_phone" }), &[]).await?;
        Ok(val.get("locked").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn stream_input_ack(
        &self,
        mut payload: Value,
        binary_in: &[u8],
    ) -> Result<LanStreamInputAck, String> {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("op".to_owned(), Value::String("stream_input".to_owned()));
        }
        let (val, _) = self.input_rpc_call(&payload, binary_in).await?;
        let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let input_ready = val
            .get("input_ready")
            .and_then(Value::as_bool)
            .unwrap_or(ok);
        Ok(LanStreamInputAck { ok, input_ready })
    }

    pub async fn stream_input(&self, payload: Value, binary_in: &[u8]) -> Result<bool, String> {
        self.stream_input_ack(payload, binary_in)
            .await
            .map(|ack| ack.ok)
    }

    pub async fn stream_copy_at(
        &self,
        nx: f64,
        ny: f64,
        cut: bool,
    ) -> Result<Option<String>, String> {
        let (val, bytes) = self
            .input_rpc_call(
                &json!({
                    "op": "stream_input",
                    "kind": "copy_at",
                    "nx": nx,
                    "ny": ny,
                    "cut": cut,
                }),
                &[],
            )
            .await?;
        let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if !ok || bytes.is_empty() {
            return Ok(None);
        }
        let text =
            String::from_utf8(bytes).map_err(|_| "Invalid UTF-8 text during copy.".to_owned())?;
        Ok(Some(text))
    }

    /// Fetch word-level normalized bounding boxes (`[nx0, ny0, nx1, ny1]`) of all visible text on
    /// the active Android app window (`v6.2.0` Google Lens / Circle-to-Search visual selection).
    pub async fn stream_text_map(&self) -> Result<Value, String> {
        let (val, bytes) = self
            .input_rpc_call(
                &json!({
                    "op": "stream_input",
                    "kind": "text_map",
                }),
                &[],
            )
            .await?;
        let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if !ok || bytes.is_empty() {
            return Ok(json!({ "blocks": [] }));
        }
        serde_json::from_slice::<Value>(&bytes)
            .map_err(|e| format!("Invalid screen text map payload: {e}"))
    }

    /// Poll low-latency 16-bit LE stereo PCM audio packets for the active streamed Android app.
    pub async fn audio_poll(
        &self,
        after_seq: u64,
        wait_ms: u64,
    ) -> Result<LanRemoteAudioPoll, String> {
        let (val, pcm_bytes) = self
            .audio_rpc_call(
                &json!({
                    "op": "audio_poll",
                    "after_seq": after_seq,
                    "wait_ms": wait_ms,
                }),
                &[],
            )
            .await?;
        let state = val
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("idle")
            .to_owned();
        let sample_rate = val
            .get("sample_rate")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(48_000);
        let channels = val
            .get("channels")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(2);
        let latest_seq = val
            .get("latest_seq")
            .and_then(Value::as_u64)
            .unwrap_or(after_seq);
        Ok(LanRemoteAudioPoll {
            state,
            sample_rate,
            channels,
            latest_seq,
            pcm_bytes,
        })
    }

    /// Enable or mute per-app PC audio routing (automatically unmuting the phone speaker when false).
    pub async fn audio_set_enabled(&self, enabled: bool) -> Result<String, String> {
        let (val, _) = self
            .rpc_call(
                &json!({
                    "op": "audio_set_enabled",
                    "enabled": enabled,
                }),
                &[],
            )
            .await?;
        Ok(val
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("idle")
            .to_owned())
    }

    /// Dispatch background media transport controls (`play_pause`, `next`, `previous`) to the
    /// paired phone (e.g. controlling `YouTube` Music on Windows while browsing Amazon on the phone).
    pub async fn media_control(&self, action: &str) -> Result<bool, String> {
        let (val, _) = self
            .rpc_call(
                &json!({
                    "op": "media_control",
                    "action": action,
                }),
                &[],
            )
            .await?;
        Ok(val.get("ok").and_then(Value::as_bool).unwrap_or(false))
    }

    /// Inspect public `.apk` splits for `package_name` on the paired Google Pixel over `LanBridgeV2`.
    pub async fn app_apk_manifest(
        &self,
        package_name: &str,
    ) -> Result<RemoteAppApkManifest, String> {
        let (val, _) = self
            .rpc_call(
                &json!({
                    "op": "app_apk_manifest",
                    "package_name": package_name,
                }),
                &[],
            )
            .await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("app_apk_manifest_failed");
            return Err(err.to_owned());
        }
        let mut splits = Vec::new();
        if let Some(arr) = val.get("splits").and_then(Value::as_array) {
            for item in arr {
                let index = item
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(splits.len());
                let split_name = item
                    .get("split_name")
                    .and_then(Value::as_str)
                    .unwrap_or("base")
                    .to_owned();
                let file_name = item
                    .get("file_name")
                    .and_then(Value::as_str)
                    .unwrap_or("base.apk")
                    .to_owned();
                let byte_size = item.get("byte_size").and_then(Value::as_u64).unwrap_or(0);
                splits.push(RemoteApkSplitEntry {
                    index,
                    split_name,
                    file_name,
                    byte_size,
                });
            }
        }
        Ok(RemoteAppApkManifest {
            package_name: val
                .get("package_name")
                .and_then(Value::as_str)
                .unwrap_or(package_name)
                .to_owned(),
            version_code: val.get("version_code").and_then(Value::as_u64).unwrap_or(1),
            exportable: val
                .get("exportable")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            is_system_app: val
                .get("is_system_app")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            splits,
        })
    }

    /// Read a single bounded binary chunk of an exported `.apk` split over `LanBridgeV2`.
    pub async fn app_apk_read_chunk(
        &self,
        package_name: &str,
        split_index: usize,
        offset: u64,
        length: u32,
    ) -> Result<(Vec<u8>, bool), String> {
        let (val, bytes) = self
            .stream_rpc_call(
                &json!({
                    "op": "app_apk_read_chunk",
                    "package_name": package_name,
                    "split_index": split_index,
                    "offset": offset,
                    "length": length,
                }),
                &[],
            )
            .await?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("app_apk_read_chunk_failed");
            return Err(err.to_owned());
        }
        let eof = val.get("eof").and_then(Value::as_bool).unwrap_or(true);
        Ok((bytes, eof))
    }

    /// Download all `.apk` splits described by `manifest` into `dest_dir` with atomic rename and
    /// live byte progress callback `(downloaded_bytes, total_bytes)`.
    pub async fn download_app_apk_splits_to_dir<F>(
        &self,
        manifest: &RemoteAppApkManifest,
        dest_dir: &std::path::Path,
        mut on_progress: F,
    ) -> Result<Vec<std::path::PathBuf>, String>
    where
        F: FnMut(u64, u64) + Send,
    {
        if !manifest.exportable || manifest.splits.is_empty() {
            return Err("APK_NOT_EXPORTABLE".to_owned());
        }
        std::fs::create_dir_all(dest_dir)
            .map_err(|e| format!("APK-Cache-Ordner konnte nicht erstellt werden: {e}"))?;

        let total_bytes: u64 = manifest.splits.iter().map(|s| s.byte_size).sum();
        let mut downloaded_total = 0u64;
        let mut out_paths = Vec::with_capacity(manifest.splits.len());
        on_progress(0, total_bytes);

        for (pos, split) in manifest.splits.iter().enumerate() {
            let safe_name: String = split
                .file_name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .take(80)
                .collect();
            let has_apk_ext = std::path::Path::new(&safe_name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("apk"));
            let final_name = if has_apk_ext && safe_name.len() > 4 {
                format!("{pos:02}_{safe_name}")
            } else {
                format!("{pos:02}_split.apk")
            };
            let final_path = dest_dir.join(&final_name);
            let part_path = dest_dir.join(format!("{final_name}.part"));

            if final_path.is_file()
                && std::fs::metadata(&final_path)
                    .is_ok_and(|m| m.len() == split.byte_size && split.byte_size > 0)
            {
                downloaded_total = downloaded_total.saturating_add(split.byte_size);
                on_progress(downloaded_total, total_bytes);
                out_paths.push(final_path);
                continue;
            }

            let mut file = std::io::BufWriter::new(
                std::fs::File::create(&part_path)
                    .map_err(|e| format!("Temporäre APK-Datei fehlgeschlagen: {e}"))?,
            );
            let mut offset = 0u64;
            while offset < split.byte_size {
                let (chunk, eof) = self
                    .app_apk_read_chunk(&manifest.package_name, split.index, offset, 262_144)
                    .await?;
                if chunk.is_empty() {
                    break;
                }
                std::io::Write::write_all(&mut file, &chunk)
                    .map_err(|e| format!("Schreiben von APK-Split fehlgeschlagen: {e}"))?;
                let n = u64::try_from(chunk.len()).unwrap_or(0);
                offset = offset.saturating_add(n);
                downloaded_total = downloaded_total.saturating_add(n);
                on_progress(downloaded_total, total_bytes);
                if eof {
                    break;
                }
            }
            std::io::Write::flush(&mut file)
                .map_err(|e| format!("Flush von APK-Split fehlgeschlagen: {e}"))?;
            drop(file);

            if offset == 0 || (split.byte_size > 0 && offset != split.byte_size) {
                let _ = std::fs::remove_file(&part_path);
                return Err(format!(
                    "Unvollständiger APK-Transfer für {} ({offset} / {} Bytes).",
                    split.file_name, split.byte_size
                ));
            }
            std::fs::rename(&part_path, &final_path)
                .map_err(|e| format!("Finalisieren von APK-Split fehlgeschlagen: {e}"))?;
            out_paths.push(final_path);
        }

        Ok(out_paths)
    }
}

/// [`VfsBackend`] backed directly by the paired Google Pixel's `/storage/emulated/0` over `LanBridgeV2`.
pub struct LanVfsBackend {
    client: Arc<LanPhoneClient>,
    disconnected: std::sync::atomic::AtomicBool,
}

impl LanVfsBackend {
    #[must_use]
    pub const fn new(client: Arc<LanPhoneClient>) -> Self {
        Self {
            client,
            disconnected: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn map_vfs_err(val: &Value) -> VfsError {
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("remote VFS error")
            .to_owned();
        match val.get("vfs_code").and_then(Value::as_str).unwrap_or("") {
            "NOT_FOUND" => VfsError::NotFound,
            "PERMISSION_DENIED" | "DISABLED" => VfsError::PermissionDenied,
            "ALREADY_EXISTS" => VfsError::AlreadyExists,
            "NOT_A_DIRECTORY" => VfsError::NotADirectory,
            "IS_A_DIRECTORY" => VfsError::IsADirectory,
            "DIRECTORY_NOT_EMPTY" => VfsError::DirectoryNotEmpty,
            "INVALID_PATH" => VfsError::InvalidPath(msg),
            "READ_ONLY" => VfsError::ReadOnly,
            "OUT_OF_RANGE" => VfsError::OutOfRange,
            _ => VfsError::Io(msg),
        }
    }

    fn parse_entry(v: &Value) -> v1::FileEntry {
        let is_dir = v.get("is_dir").and_then(Value::as_bool).unwrap_or(false);
        v1::FileEntry {
            name: v
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            path: v
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            kind: if is_dir {
                v1::FileKind::Directory as i32
            } else {
                v1::FileKind::Regular as i32
            },
            size: v.get("size").and_then(Value::as_u64).unwrap_or(0),
            modified_unix_ns: v
                .get("modified_unix_ns")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            created_unix_ns: v
                .get("created_unix_ns")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            mode: v
                .get("mode")
                .and_then(Value::as_u64)
                .and_then(|m| u32::try_from(m).ok())
                .unwrap_or(if is_dir { 0o755 } else { 0o644 }),
            read_only: v.get("read_only").and_then(Value::as_bool).unwrap_or(false),
            mime_type: v
                .get("mime_type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        }
    }

    async fn call(&self, req: Value, bin: &[u8]) -> Result<(Value, Vec<u8>), VfsError> {
        if self.is_disconnected() {
            return Err(VfsError::Disconnected);
        }
        let (val, out_bin) = self
            .client
            .rpc_call(&req, bin)
            .await
            .map_err(|_| VfsError::Disconnected)?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(Self::map_vfs_err(&val));
        }
        Ok((val, out_bin))
    }
}

impl VfsBackend for LanVfsBackend {
    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>> {
        Box::pin(async move {
            let (val, _) = self
                .call(json!({ "op": "vfs_stat", "path": path }), &[])
                .await?;
            let entry = val.get("entry").ok_or(VfsError::NotFound)?;
            Ok(Self::parse_entry(entry))
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a str,
        max_entries: u32,
    ) -> BoxFuture<'a, Result<Vec<v1::FileEntry>, VfsError>> {
        Box::pin(async move {
            let (val, _) = self
                .call(
                    json!({ "op": "vfs_readdir", "path": path, "max_entries": max_entries }),
                    &[],
                )
                .await?;
            let arr = val
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| VfsError::Io("missing entries array".to_owned()))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(Self::parse_entry(item));
            }
            Ok(out)
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        length: u32,
    ) -> BoxFuture<'a, Result<(Vec<u8>, bool), VfsError>> {
        Box::pin(async move {
            let (val, data) = self
                .call(
                    json!({ "op": "vfs_read", "path": path, "offset": offset, "length": length }),
                    &[],
                )
                .await?;
            let eof = val.get("eof").and_then(Value::as_bool).unwrap_or(true);
            Ok((data, eof))
        })
    }

    fn write_range<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
        truncate_after: bool,
    ) -> BoxFuture<'a, Result<(u32, u64), VfsError>> {
        Box::pin(async move {
            let (val, _) = self
                .call(
                    json!({
                        "op": "vfs_write",
                        "path": path,
                        "offset": offset,
                        "truncate_after": truncate_after,
                    }),
                    data,
                )
                .await?;
            let bytes_written = val
                .get("bytes_written")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let new_size = val.get("new_size").and_then(Value::as_u64).unwrap_or(0);
            Ok((bytes_written, new_size))
        })
    }

    fn create_file<'a>(
        &'a self,
        path: &'a str,
        exclusive: bool,
        _mode: u32,
    ) -> BoxFuture<'a, Result<v1::FileEntry, VfsError>> {
        Box::pin(async move {
            let (val, _) = self
                .call(
                    json!({ "op": "vfs_create", "path": path, "exclusive": exclusive }),
                    &[],
                )
                .await?;
            let entry = val
                .get("entry")
                .ok_or_else(|| VfsError::Io("missing created entry".to_owned()))?;
            Ok(Self::parse_entry(entry))
        })
    }

    fn truncate<'a>(&'a self, path: &'a str, size: u64) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    json!({ "op": "vfs_truncate", "path": path, "size": size }),
                    &[],
                )
                .await?;
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from_path: &'a str,
        to_path: &'a str,
        replace_existing: bool,
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(
                    json!({
                        "op": "vfs_rename",
                        "from_path": from_path,
                        "to_path": to_path,
                        "replace_existing": replace_existing,
                    }),
                    &[],
                )
                .await?;
            Ok(())
        })
    }

    fn unlink<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(json!({ "op": "vfs_unlink", "path": path }), &[])
                .await?;
            Ok(())
        })
    }

    fn mkdir<'a>(&'a self, path: &'a str, _mode: u32) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(json!({ "op": "vfs_mkdir", "path": path }), &[])
                .await?;
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self
                .call(json!({ "op": "vfs_rmdir", "path": path }), &[])
                .await?;
            Ok(())
        })
    }

    fn list_recent_media(&self, limit: u32) -> BoxFuture<'_, Result<Vec<v1::FileEntry>, VfsError>> {
        Box::pin(async move {
            let (val, _) = self
                .call(json!({ "op": "vfs_recent_media", "limit": limit }), &[])
                .await?;
            let arr = val
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| VfsError::Io("missing entries".to_owned()))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(Self::parse_entry(item));
            }
            Ok(out)
        })
    }

    fn thumbnail_get<'a>(
        &'a self,
        path: &'a str,
        _max_edge_px: u32,
    ) -> BoxFuture<'a, Result<v1::ThumbnailGetResponse, VfsError>> {
        Box::pin(async move {
            let (data, _) = self.read_range(path, 0, 65_536).await?;
            Ok(v1::ThumbnailGetResponse {
                data,
                mime_type: "image/jpeg".to_owned(),
                width: 0,
                height: 0,
            })
        })
    }

    fn stat_fs(&self) -> BoxFuture<'_, Result<v1::StatFsResponse, VfsError>> {
        Box::pin(async move {
            let (val, _) = self.call(json!({ "op": "vfs_statfs" }), &[]).await?;
            Ok(v1::StatFsResponse {
                total_bytes: val.get("total_bytes").and_then(Value::as_u64).unwrap_or(0),
                free_bytes: val.get("free_bytes").and_then(Value::as_u64).unwrap_or(0),
                available_bytes: val
                    .get("available_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                volume_label: val
                    .get("volume_label")
                    .and_then(Value::as_str)
                    .unwrap_or("Google Pixel")
                    .to_owned(),
            })
        })
    }

    fn is_disconnected(&self) -> bool {
        self.disconnected.load(std::sync::atomic::Ordering::Acquire)
    }

    fn mark_disconnected(&self) {
        self.disconnected
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn deterministic_hkdf_and_counter_gcm_and_shield_code_vectors() {
        let dh = [0x11u8; 32];
        let c_rand = [0x22u8; 16];
        let s_rand = [0x33u8; 16];
        let c_ed = [0x44u8; 32];
        let s_ed = [0x55u8; 32];

        let keys = derive_v2_session_keys(&dh, &c_rand, &s_rand, &c_ed, &s_ed);
        assert_eq!(
            to_hex(&keys.c2s_key),
            "928098f531a1b3e6b8d8459590be75dc27c5508df218be7fcae14b7e327209a5"
        );
        assert_eq!(
            to_hex(&keys.s2c_key),
            "d528420bf586a1a38403b9503e0291d17323c63548e8f7a598b1455df226f40d"
        );
        assert_eq!(to_hex(&keys.c2s_salt), "fac4876a");
        assert_eq!(to_hex(&keys.s2c_salt), "f0534913");
        assert_eq!(
            compute_shield_code(&c_ed, &s_ed),
            compute_shield_code(&s_ed, &c_ed)
        );

        let sealed0 = seal_counter_gcm(
            &keys.c2s_key,
            &keys.c2s_salt,
            0,
            DIR_CLIENT_TO_SERVER,
            &c_ed,
            b"hello pixel",
        )
        .expect("seal");
        let opened0 = open_counter_gcm(
            &keys.c2s_key,
            &keys.c2s_salt,
            0,
            DIR_CLIENT_TO_SERVER,
            &c_ed,
            &sealed0,
        )
        .expect("open seq 0");
        assert_eq!(opened0, b"hello pixel");

        // Replay of seq=0 when expecting seq=1 MUST fail:
        assert!(
            open_counter_gcm(
                &keys.c2s_key,
                &keys.c2s_salt,
                1,
                DIR_CLIENT_TO_SERVER,
                &c_ed,
                &sealed0,
            )
            .is_err()
        );
        // Reflection (direction mismatch) MUST fail:
        assert!(
            open_counter_gcm(
                &keys.c2s_key,
                &keys.c2s_salt,
                0,
                DIR_SERVER_TO_CLIENT,
                &c_ed,
                &sealed0,
            )
            .is_err()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn full_v2_enrollment_forward_secret_handshake_directroot_vfs_and_clipboard() {
        let phone_id = Arc::new(DeviceIdentity::generate().expect("phone id"));
        let pc_id = Arc::new(DeviceIdentity::generate().expect("pc id"));
        let pinned_client_pub: Arc<StdMutex<Option<[u8; 32]>>> = Arc::new(StdMutex::new(None));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let phone_for_srv = Arc::clone(&phone_id);
        let pinned_for_srv = Arc::clone(&pinned_client_pub);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((raw_sock, _)) = listener.accept().await else {
                    break;
                };
                let mut sock = BridgeStream::Tcp(raw_sock);
                let phone = Arc::clone(&phone_for_srv);
                let pinned = Arc::clone(&pinned_for_srv);
                tokio::spawn(async move {
                    let mut session_keys: Option<V2SessionKeys> = None;
                    let mut session_client: Option<[u8; 32]> = None;
                    let mut expected_seq = 0u64;

                    while let Ok((kind, body)) = read_wire_frame(&mut sock).await {
                        match kind {
                            FRAME_V2_ENROLL_REQ => {
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                let c_pub =
                                    from_hex_32(v["client_ed25519_pub_hex"].as_str().unwrap())
                                        .unwrap();
                                let nonce: [u8; 16] = from_hex(v["nonce_hex"].as_str().unwrap())
                                    .unwrap()
                                    .try_into()
                                    .unwrap();
                                *pinned.lock().unwrap() = Some(c_pub);
                                let mut ok_msg = Vec::new();
                                ok_msg.extend_from_slice(DOMAIN_ENROLL_OK);
                                ok_msg.extend_from_slice(&c_pub);
                                ok_msg.extend_from_slice(phone.public_key());
                                ok_msg.extend_from_slice(&nonce);
                                let s_sig = phone.sign(&ok_msg).unwrap();
                                let resp = json!({
                                    "ok": true,
                                    "status": "approved",
                                    "phone_id": phone.device_id(),
                                    "phone_ed25519_pub_hex": to_hex(phone.public_key()),
                                    "model_name": "Google Pixel 10 Pro",
                                    "server_sig_hex": to_hex(&s_sig),
                                });
                                let _ = write_wire_frame(
                                    &mut sock,
                                    FRAME_V2_ENROLL_RESP,
                                    resp.to_string().as_bytes(),
                                )
                                .await;
                            }
                            FRAME_V2_HELLO => {
                                let c_pub: [u8; 32] = body[0..32].try_into().unwrap();
                                let c_eph: [u8; 32] = body[32..64].try_into().unwrap();
                                let c_rand: [u8; 16] = body[64..80].try_into().unwrap();
                                let c_sig: [u8; 64] = body[80..144].try_into().unwrap();
                                if *pinned.lock().unwrap() != Some(c_pub) {
                                    let _ = write_wire_frame(&mut sock, FRAME_AUTH_ERR, &[]).await;
                                    break;
                                }
                                let mut tr = Vec::new();
                                tr.extend_from_slice(DOMAIN_CLIENT_HELLO);
                                tr.extend_from_slice(&c_pub);
                                tr.extend_from_slice(&c_eph);
                                tr.extend_from_slice(&c_rand);
                                assert!(verify_ed25519(&c_pub, &tr, &c_sig));

                                let rng = SystemRandom::new();
                                let s_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
                                let s_eph: [u8; 32] = s_priv
                                    .compute_public_key()
                                    .unwrap()
                                    .as_ref()
                                    .try_into()
                                    .unwrap();
                                let s_rand = [0x77u8; 16];
                                let keys = ring::agreement::agree_ephemeral(
                                    s_priv,
                                    &UnparsedDhKey::new(&X25519, c_eph),
                                    |dh| {
                                        let mut arr = [0u8; 32];
                                        arr.copy_from_slice(dh);
                                        derive_v2_session_keys(
                                            &arr,
                                            &c_rand,
                                            &s_rand,
                                            &c_pub,
                                            phone.public_key(),
                                        )
                                    },
                                )
                                .unwrap();

                                let mut s_tr = Vec::new();
                                s_tr.extend_from_slice(DOMAIN_SERVER_HELLO);
                                s_tr.extend_from_slice(&c_pub);
                                s_tr.extend_from_slice(phone.public_key());
                                s_tr.extend_from_slice(&c_eph);
                                s_tr.extend_from_slice(&s_eph);
                                s_tr.extend_from_slice(&c_rand);
                                s_tr.extend_from_slice(&s_rand);
                                let s_sig = phone.sign(&s_tr).unwrap();

                                let mut out = Vec::with_capacity(144);
                                out.extend_from_slice(phone.public_key());
                                out.extend_from_slice(&s_eph);
                                out.extend_from_slice(&s_rand);
                                out.extend_from_slice(&s_sig);
                                session_keys = Some(keys);
                                session_client = Some(c_pub);
                                expected_seq = 0;
                                let _ =
                                    write_wire_frame(&mut sock, FRAME_V2_SERVER_HELLO, &out).await;
                            }
                            FRAME_V2_DATA => {
                                let keys = session_keys.as_ref().unwrap();
                                let c_pub = session_client.unwrap();
                                let plain = open_counter_gcm(
                                    &keys.c2s_key,
                                    &keys.c2s_salt,
                                    expected_seq,
                                    DIR_CLIENT_TO_SERVER,
                                    &c_pub,
                                    &body,
                                )
                                .unwrap();
                                let (hdr, _bin) = unpack_envelope(&plain).unwrap();
                                let req: Value = serde_json::from_str(&hdr).unwrap();
                                let (resp_json, resp_bin) = match req["op"].as_str().unwrap() {
                                    "get_info" => (
                                        json!({
                                            "ok": true,
                                            "model_name": "Google Pixel 10 Pro",
                                            "battery_percent": 94,
                                            "charging": true,
                                            "network_label": "Wi-Fi 7",
                                            "dnd_enabled": false,
                                            "storage_granted": true,
                                        }),
                                        Vec::new(),
                                    ),
                                    "vfs_readdir" => (
                                        json!({
                                            "ok": true,
                                            "entries": [
                                                {
                                                    "name": "DCIM",
                                                    "path": "DCIM",
                                                    "is_dir": true,
                                                    "size": 0,
                                                    "modified_unix_ns": 100,
                                                    "created_unix_ns": 100,
                                                    "mode": 493,
                                                    "read_only": false,
                                                    "mime_type": ""
                                                }
                                            ]
                                        }),
                                        Vec::new(),
                                    ),
                                    "clipboard_get" => (
                                        json!({
                                            "ok": true,
                                            "has_item": true,
                                            "kind": "text",
                                            "mime_type": "text/plain;charset=utf-8",
                                            "sha256_hex": "aa"
                                        }),
                                        b"from-pixel".to_vec(),
                                    ),
                                    "app_apk_manifest" => (
                                        json!({
                                            "ok": true,
                                            "package_name": "com.cabify.rider",
                                            "version_code": 77,
                                            "exportable": true,
                                            "is_system_app": false,
                                            "splits": [
                                                {
                                                    "index": 0,
                                                    "split_name": "base",
                                                    "file_name": "base.apk",
                                                    "byte_size": 12
                                                },
                                                {
                                                    "index": 1,
                                                    "split_name": "config.arm64_v8a",
                                                    "file_name": "split_config.arm64_v8a.apk",
                                                    "byte_size": 9
                                                }
                                            ]
                                        }),
                                        Vec::new(),
                                    ),
                                    "app_apk_read_chunk" => {
                                        let idx = req["split_index"].as_u64().unwrap_or(0);
                                        let payload = if idx == 0 {
                                            b"APK_BASE_V77".to_vec()
                                        } else {
                                            b"APK_ARM64".to_vec()
                                        };
                                        (json!({ "ok": true, "eof": true }), payload)
                                    }
                                    _ => (json!({ "ok": true }), Vec::new()),
                                };
                                let out_plain = pack_envelope(&resp_json.to_string(), &resp_bin);
                                let out_wire = seal_counter_gcm(
                                    &keys.s2c_key,
                                    &keys.s2c_salt,
                                    expected_seq,
                                    DIR_SERVER_TO_CLIENT,
                                    &c_pub,
                                    &out_plain,
                                )
                                .unwrap();
                                expected_seq += 1;
                                let _ = write_wire_frame(&mut sock, FRAME_V2_DATA, &out_wire).await;
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        let phone_pub_hex = to_hex(phone_id.public_key());
        let ticket = request_one_tap_enrollment(
            "127.0.0.1",
            port,
            UDP_DISCOVERY_PORT,
            Some(&phone_pub_hex),
            &pc_id,
            "Windows PC",
            None,
        )
        .await
        .expect("enroll");
        let saved = ticket.immediately_approved.expect("approved");
        assert_eq!(saved.model_name, "Google Pixel 10 Pro");

        let client = Arc::new(LanPhoneClient::from_saved(&saved, Arc::clone(&pc_id)).unwrap());
        let info = client.get_info().await.expect("get_info seq 0");
        assert_eq!(info.battery_percent, 94);
        assert!(info.storage_granted);

        // Second & third RPCs reuse the SAME pooled forward-secret connection (seq 1, seq 2)!
        let clip = client
            .clipboard_get()
            .await
            .expect("clip seq 1")
            .expect("has item");
        assert_eq!(clip.bytes, b"from-pixel");

        let vfs = Arc::new(LanVfsBackend::new(Arc::clone(&client)));
        let engine = gbridge_vfs::VfsEngine::new(
            vfs,
            &tokio::runtime::Handle::current(),
            gbridge_vfs::VfsEngineConfig {
                layout_mode: gbridge_vfs::LayoutMode::DirectRoot,
                ..gbridge_vfs::VfsEngineConfig::default()
            },
        );
        let root_entries = engine.read_dir("/").await.expect("DirectRoot read_dir");
        assert_eq!(root_entries.len(), 1);
        assert_eq!(root_entries[0].name, "DCIM");

        let apk_manifest = client
            .app_apk_manifest("com.cabify.rider")
            .await
            .expect("apk manifest");
        assert_eq!(apk_manifest.version_code, 77);
        assert!(apk_manifest.exportable);
        assert_eq!(apk_manifest.splits.len(), 2);

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut last_prog = (0u64, 0u64);
        let split_paths = client
            .download_app_apk_splits_to_dir(&apk_manifest, tmp.path(), |done, total| {
                last_prog = (done, total);
            })
            .await
            .expect("download splits");
        assert_eq!(split_paths.len(), 2);
        assert_eq!(last_prog, (21, 21));
        assert_eq!(std::fs::read(&split_paths[0]).unwrap(), b"APK_BASE_V77");
        assert_eq!(std::fs::read(&split_paths[1]).unwrap(), b"APK_ARM64");

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn zero_knowledge_websocket_relay_e2ee_roundtrip_exposes_zero_plaintext() {
        use base64::Engine as _;
        use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn read_ws_bin(s: &mut TcpStream) -> Vec<u8> {
            let mut h = [0u8; 2];
            s.read_exact(&mut h).await.unwrap();
            let masked = (h[1] & 0x80) != 0;
            let len = match h[1] & 0x7F {
                126 => {
                    let mut b = [0u8; 2];
                    s.read_exact(&mut b).await.unwrap();
                    usize::from(u16::from_be_bytes(b))
                }
                127 => {
                    let mut b = [0u8; 8];
                    s.read_exact(&mut b).await.unwrap();
                    usize::try_from(u64::from_be_bytes(b)).unwrap()
                }
                n => usize::from(n),
            };
            let mut mask = [0u8; 4];
            if masked {
                s.read_exact(&mut mask).await.unwrap();
            }
            let mut data = vec![0u8; len];
            s.read_exact(&mut data).await.unwrap();
            if masked {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }
            data
        }

        async fn write_ws_bin(s: &mut TcpStream, data: &[u8]) {
            let mut out = vec![0x82u8];
            if data.len() < 126 {
                out.push(u8::try_from(data.len()).unwrap());
            } else {
                out.push(126);
                out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            }
            out.extend_from_slice(data);
            s.write_all(&out).await.unwrap();
            s.flush().await.unwrap();
        }

        let phone_id_obj = Arc::new(DeviceIdentity::generate().unwrap());
        let pc_id = Arc::new(DeviceIdentity::generate().unwrap());
        let observed_relay_frames = Arc::new(StdMutex::new(Vec::<Vec<u8>>::new()));
        let observed_clone = Arc::clone(&observed_relay_frames);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv_phone_id = Arc::clone(&phone_id_obj);
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut byte = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut byte).await.unwrap();
                req_buf.push(byte[0]);
            }
            let req_str = String::from_utf8(req_buf).unwrap();
            assert!(req_str.contains("Authorization: Bearer test-remote-token-12345678"));
            let ws_key = req_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap();
            let accept = B64.encode(digest(
                &SHA1_FOR_LEGACY_USE_ONLY,
                format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 1. Receive FRAME_V2_HELLO over WebSocket relay
            let hello_raw = read_ws_bin(&mut sock).await;
            observed_clone.lock().unwrap().push(hello_raw.clone());
            assert_eq!(hello_raw[0], FRAME_V2_HELLO);
            let body = &hello_raw[1..];
            let c_ed: [u8; 32] = body[0..32].try_into().unwrap();
            let c_eph: [u8; 32] = body[32..64].try_into().unwrap();
            let c_rnd: [u8; 16] = body[64..80].try_into().unwrap();

            let rng = SystemRandom::new();
            let s_eph_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            let s_eph_pub: [u8; 32] = s_eph_priv
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let mut s_rnd = [0u8; 16];
            rng.fill(&mut s_rnd).unwrap();
            let s_ed = *srv_phone_id.public_key();
            let mut tr = Vec::new();
            tr.extend_from_slice(DOMAIN_SERVER_HELLO);
            tr.extend_from_slice(&c_ed);
            tr.extend_from_slice(&s_ed);
            tr.extend_from_slice(&c_eph);
            tr.extend_from_slice(&s_eph_pub);
            tr.extend_from_slice(&c_rnd);
            tr.extend_from_slice(&s_rnd);
            let s_sig = srv_phone_id.sign(&tr).unwrap();
            let mut sh_frame = vec![FRAME_V2_SERVER_HELLO];
            sh_frame.extend_from_slice(&s_ed);
            sh_frame.extend_from_slice(&s_eph_pub);
            sh_frame.extend_from_slice(&s_rnd);
            sh_frame.extend_from_slice(&s_sig);
            write_ws_bin(&mut sock, &sh_frame).await;

            let keys = ring::agreement::agree_ephemeral(
                s_eph_priv,
                &UnparsedDhKey::new(&X25519, c_eph),
                |shared| {
                    let dh: [u8; 32] = shared.try_into().unwrap();
                    Ok::<_, ()>(derive_v2_session_keys(&dh, &c_rnd, &s_rnd, &c_ed, &s_ed))
                },
            )
            .unwrap()
            .unwrap();

            // 2. Receive encrypted FRAME_V2_DATA (`get_info`) over WebSocket relay
            let data_raw = read_ws_bin(&mut sock).await;
            observed_clone.lock().unwrap().push(data_raw.clone());
            assert_eq!(data_raw[0], FRAME_V2_DATA);
            let plain = open_counter_gcm(
                &keys.c2s_key,
                &keys.c2s_salt,
                0,
                DIR_CLIENT_TO_SERVER,
                &c_ed,
                &data_raw[1..],
            )
            .unwrap();
            let (hdr, _) = unpack_envelope(&plain).unwrap();
            assert!(hdr.contains("get_info"));

            let resp_plain = pack_envelope(
                &json!({
                    "ok": true,
                    "model_name": "Google Pixel 10 Pro",
                    "battery_percent": 88,
                    "charging": false,
                    "network_label": "5G",
                    "dnd_enabled": false,
                    "storage_granted": true,
                    "stream_ready": true,
                    "input_ready": true
                })
                .to_string(),
                &[],
            );
            let sealed_resp = seal_counter_gcm(
                &keys.s2c_key,
                &keys.s2c_salt,
                0,
                DIR_SERVER_TO_CLIENT,
                &c_ed,
                &resp_plain,
            )
            .unwrap();
            let mut resp_frame = vec![FRAME_V2_DATA];
            resp_frame.extend_from_slice(&sealed_resp);
            observed_clone.lock().unwrap().push(resp_frame.clone());
            write_ws_bin(&mut sock, &resp_frame).await;
        });

        let saved = SavedLanPhoneSession {
            host: "relay://a1b2c3d4e5f60708".to_owned(),
            tcp_port: TCP_RPC_PORT,
            phone_id: "a1b2c3d4e5f60708".to_owned(),
            model_name: "Google Pixel 10 Pro".to_owned(),
            phone_ed25519_pub_hex: to_hex(phone_id_obj.public_key()),
        };
        let client = LanPhoneClient::from_saved(&saved, pc_id).unwrap();
        client.set_remote_relay_config(Some(RemoteRelayConfig {
            control_plane_url: format!("http://127.0.0.1:{port}"),
            bearer_token: "test-remote-token-12345678".to_owned(),
            target_device_id: "a1b2c3d4e5f60708".to_owned(),
            phone_stun_endpoint: None,
        }));

        let info = client.get_info().await.expect("remote relay get_info");
        assert_eq!(info.battery_percent, 88);
        assert_eq!(info.network_label, "5G");
        assert_eq!(client.transport_mode(), TransportMode::EncryptedRelay);

        // Zero-Knowledge guarantee: relay server observed ZERO plaintext RPC strings!
        {
            let frames = observed_relay_frames.lock().unwrap();
            assert!(frames.len() >= 3);
            for raw in frames.iter() {
                let lossy = String::from_utf8_lossy(raw);
                assert!(!lossy.contains("get_info"), "relay saw plaintext op name!");
                assert!(
                    !lossy.contains("Google Pixel 10 Pro"),
                    "relay saw plaintext model!"
                );
            }
        }

        srv.await.unwrap();
    }
}
