//! Remote connectivity transport layer for `gbridge v7.0.0`:
//! - RFC 5389 STUN public reflexive endpoint discovery (`stun.l.google.com:19302`)
//! - RFC 6455 Zero-Knowledge Binary WebSocket Relay client over `tokio-rustls` (`wss://`) and
//!   loopback `ws://` (for local integration tests)
//! - Unified [`BridgeStream`] adapter so `LanBridgeV2` (`Ed25519 + X25519 + HKDF-SHA256 +
//!   AES-256-GCM`) runs identically across Local Wi-Fi, Direct P2P, and Encrypted Relay without
//!   exposing a single plaintext byte to the relay server.

#![allow(clippy::missing_errors_doc)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::{
    digest::{SHA1_FOR_LEGACY_USE_ONLY, digest},
    rand::{SecureRandom, SystemRandom},
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_WS_FRAME_BYTES: usize = 20 * 1024 * 1024;
const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun1.l.google.com:19302"];

/// Active transport tier used to reach the paired Google Pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    LocalWifi,
    DirectP2p,
    EncryptedRelay,
}

impl TransportMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalWifi => "local_wifi",
            Self::DirectP2p => "direct_p2p",
            Self::EncryptedRelay => "encrypted_relay",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LocalWifi => "Local Wi-Fi",
            Self::DirectP2p => "Direct P2P",
            Self::EncryptedRelay => "Encrypted Relay",
        }
    }
}

/// Configuration for connecting to the authenticated Zero-Knowledge E2EE Remote Relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRelayConfig {
    /// Control plane base URL (`https://gbridge.tailc7b22c.ts.net` or `http://127.0.0.1:<port>`).
    pub control_plane_url: String,
    /// Verified Google OIDC `id_token` or `gbridge-rdt-v1` token for `Authorization: Bearer ...`.
    pub bearer_token: String,
    /// Target phone's 16-hex `device_id`.
    pub target_device_id: String,
    /// Optional public STUN endpoint (`ip:port`) advertised by the phone for Tier 2 P2P probing.
    pub phone_stun_endpoint: Option<String>,
}

/// Parsed `ws://` / `wss://` (or `http://` / `https://`) target for the relay WebSocket upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedWsTarget {
    use_tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_relay_ws_url(base_url: &str, target_device_id: &str) -> Result<ParsedWsTarget, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err("Relay URL must start with https:// or wss://".to_owned());
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("Missing relay hostname".to_owned());
    }

    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed_port = p
            .parse::<u16>()
            .map_err(|_| format!("Invalid relay port: {p}"))?;
        (h.to_owned(), parsed_port)
    } else {
        (authority.to_owned(), if use_tls { 443 } else { 80 })
    };

    if !use_tls && host != "127.0.0.1" && host != "localhost" {
        return Err("Plaintext ws:// relay is only allowed on localhost/127.0.0.1".to_owned());
    }

    let clean_id = target_device_id.trim().to_ascii_lowercase();
    if clean_id.len() != 16 || !clean_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid target_device_id for remote relay".to_owned());
    }

    Ok(ParsedWsTarget {
        use_tls,
        host,
        port,
        path_and_query: format!("/api/v1/remote/relay?role=desktop&target_device_id={clean_id}"),
    })
}

fn shared_tls_connector() -> Result<&'static TlsConnector, String> {
    static CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            gbridge_crypto::install_default_crypto_provider();
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            let cfg = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(TlsConnector::from(Arc::new(cfg)))
        })
        .as_ref()
        .map_err(Clone::clone)
}

enum WsIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl WsIo {
    async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read_exact(buf).await,
            Self::Tls(s) => s.read_exact(buf).await,
        }
    }

    async fn read_u8_byte(&mut self) -> std::io::Result<u8> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }

    async fn write_all_and_flush(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => {
                s.write_all(data).await?;
                s.flush().await
            }
            Self::Tls(s) => {
                s.write_all(data).await?;
                s.flush().await
            }
        }
    }
}

async fn read_http_response_headers<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String, String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| format!("Relay handshake read failed: {e}"))?;
        buf.push(byte[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            return String::from_utf8(buf)
                .map_err(|_| "Invalid UTF-8 in relay handshake response".to_owned());
        }
    }
    Err("Relay handshake headers exceeded 8 KB limit".to_owned())
}

async fn write_all_stream<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) -> Result<(), String> {
    stream
        .write_all(data)
        .await
        .map_err(|e| format!("Relay write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Relay flush failed: {e}"))
}

/// Authenticated RFC 6455 Binary WebSocket connection to `gbridge-platform`'s Zero-Knowledge Relay.
pub struct RelayWsStream {
    io: WsIo,
    rng: SystemRandom,
}

impl RelayWsStream {
    /// Open an authenticated WebSocket relay tunnel to `cfg.target_device_id`.
    pub async fn connect(cfg: &RemoteRelayConfig, timeout: Duration) -> Result<Self, String> {
        let target = parse_relay_ws_url(&cfg.control_plane_url, &cfg.target_device_id)?;
        let token = cfg.bearer_token.trim();
        if token.is_empty() {
            return Err("Missing bearer token for remote relay".to_owned());
        }

        let connect_addr = format!("{}:{}", target.host, target.port);
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&connect_addr))
            .await
            .map_err(|_| format!("Relay TCP timeout connecting to {connect_addr}"))?
            .map_err(|e| format!("Relay TCP connect failed: {e}"))?;
        let _ = tcp.set_nodelay(true);

        let mut io = if target.use_tls {
            let connector = shared_tls_connector()?;
            let server_name = ServerName::try_from(target.host.clone())
                .map_err(|_| format!("Invalid TLS server name: {}", target.host))?;
            let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| "Relay TLS handshake timeout".to_owned())?
                .map_err(|e| format!("Relay TLS handshake failed: {e}"))?;
            WsIo::Tls(Box::new(tls))
        } else {
            WsIo::Plain(tcp)
        };

        let rng = SystemRandom::new();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce)
            .map_err(|_| "CSPRNG failure generating WebSocket key".to_owned())?;
        let ws_key = B64.encode(nonce);

        let host_header = if (target.use_tls && target.port == 443)
            || (!target.use_tls && target.port == 80)
        {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };

        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: Bearer {}\r\n\
             \r\n",
            target.path_and_query, host_header, ws_key, token
        );

        match &mut io {
            WsIo::Plain(s) => write_all_stream(s, req.as_bytes()).await?,
            WsIo::Tls(s) => write_all_stream(s, req.as_bytes()).await?,
        }

        let headers = tokio::time::timeout(timeout, async {
            match &mut io {
                WsIo::Plain(s) => read_http_response_headers(s).await,
                WsIo::Tls(s) => read_http_response_headers(s).await,
            }
        })
        .await
        .map_err(|_| "Relay WebSocket upgrade timeout".to_owned())??;

        let status_line = headers.lines().next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            if status_line.contains(" 404 ") {
                return Err("PHONE_OFFLINE_ON_RELAY".to_owned());
            }
            if status_line.contains(" 401 ") || status_line.contains(" 403 ") {
                return Err("REMOTE_RELAY_AUTH_REJECTED".to_owned());
            }
            return Err(format!("Relay upgrade rejected: {status_line}"));
        }

        // Verify RFC 6455 Sec-WebSocket-Accept
        let mut accept_in = String::with_capacity(ws_key.len() + WS_MAGIC_GUID.len());
        accept_in.push_str(&ws_key);
        accept_in.push_str(WS_MAGIC_GUID);
        let expected_accept = B64.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, accept_in.as_bytes()));
        let accept_ok = headers.lines().any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                    && v.trim() == expected_accept
            })
        });
        if !accept_ok {
            return Err("Invalid Sec-WebSocket-Accept from relay".to_owned());
        }

        Ok(Self { io, rng })
    }

    async fn send_ws_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let len = payload.len();
        let mut header = Vec::with_capacity(14 + len);
        header.push(0x80 | (opcode & 0x0F)); // FIN = 1
        if len < 126 {
            #[allow(clippy::cast_possible_truncation)]
            header.push(0x80 | (len as u8));
        } else if len <= 65_535 {
            header.push(0x80 | 0x7E);
            #[allow(clippy::cast_possible_truncation)]
            header.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            header.push(0x80 | 0x7F);
            header.extend_from_slice(&(len as u64).to_be_bytes());
        }

        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| "CSPRNG mask failure".to_owned())?;
        header.extend_from_slice(&mask);
        let start = header.len();
        header.extend_from_slice(payload);
        for (i, b) in header[start..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }

        self.io
            .write_all_and_flush(&header)
            .await
            .map_err(|e| format!("Relay WebSocket write failed: {e}"))
    }

    pub async fn write_lan_frame(&mut self, kind: u8, body: &[u8]) -> Result<(), String> {
        let mut payload = Vec::with_capacity(1 + body.len());
        payload.push(kind);
        payload.extend_from_slice(body);
        self.send_ws_frame(0x02, &payload).await
    }

    #[allow(clippy::too_many_lines)]
    pub async fn read_lan_frame(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut assembled: Vec<u8> = Vec::new();
        let mut reading_binary = false;

        loop {
            let b0 = self
                .io
                .read_u8_byte()
                .await
                .map_err(|e| format!("Relay WebSocket read failed: {e}"))?;
            let b1 = self
                .io
                .read_u8_byte()
                .await
                .map_err(|e| format!("Relay WebSocket read header failed: {e}"))?;

            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            let len_indicator = b1 & 0x7F;

            let payload_len: usize = match len_indicator {
                0..=125 => usize::from(len_indicator),
                126 => {
                    let mut ext = [0u8; 2];
                    self.io
                        .read_exact(&mut ext)
                        .await
                        .map_err(|e| format!("Relay WS len16 read failed: {e}"))?;
                    usize::from(u16::from_be_bytes(ext))
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.io
                        .read_exact(&mut ext)
                        .await
                        .map_err(|e| format!("Relay WS len64 read failed: {e}"))?;
                    usize::try_from(u64::from_be_bytes(ext))
                        .map_err(|_| "Relay WS frame length overflow".to_owned())?
                }
                _ => return Err("Invalid WS payload length".to_owned()),
            };

            if payload_len > MAX_WS_FRAME_BYTES
                || assembled.len().saturating_add(payload_len) > MAX_WS_FRAME_BYTES
            {
                return Err(format!("Relay WS frame too large: {payload_len}"));
            }

            let mask_key = if masked {
                let mut m = [0u8; 4];
                self.io
                    .read_exact(&mut m)
                    .await
                    .map_err(|e| format!("Relay WS mask read failed: {e}"))?;
                Some(m)
            } else {
                None
            };

            let mut chunk = vec![0u8; payload_len];
            if payload_len > 0 {
                self.io
                    .read_exact(&mut chunk)
                    .await
                    .map_err(|e| format!("Relay WS payload read failed: {e}"))?;
            }
            if let Some(m) = mask_key {
                for (i, b) in chunk.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }

            match opcode {
                0x09 => {
                    // Ping -> immediately reply with Pong
                    let _ = self.send_ws_frame(0x0A, &chunk).await;
                }
                0x08 => {
                    return Err("Relay WebSocket closed by peer".to_owned());
                }
                0x02 => {
                    assembled.clear();
                    assembled.extend_from_slice(&chunk);
                    reading_binary = true;
                    if fin {
                        if assembled.is_empty() {
                            return Err("Empty binary LanBridgeV2 frame on relay".to_owned());
                        }
                        let kind = assembled[0];
                        let body = assembled[1..].to_vec();
                        return Ok((kind, body));
                    }
                }
                0x00 if reading_binary => {
                    assembled.extend_from_slice(&chunk);
                    if fin {
                        if assembled.is_empty() {
                            return Err("Empty fragmented LanBridgeV2 frame on relay".to_owned());
                        }
                        let kind = assembled[0];
                        let body = assembled[1..].to_vec();
                        return Ok((kind, body));
                    }
                }
                _ => {
                    // Ignore unexpected text/control frames
                }
            }
        }
    }
}

/// Unified transport stream for `LanBridgeV2`: works identically over LAN/P2P TCP or WSS Relay.
pub enum BridgeStream {
    Tcp(TcpStream),
    RelayWs(RelayWsStream),
}

impl BridgeStream {
    pub fn set_nodelay(&self, nodelay: bool) {
        if let Self::Tcp(s) = self {
            let _ = s.set_nodelay(nodelay);
        }
    }

    pub async fn write_wire_frame(&mut self, kind: u8, body: &[u8]) -> Result<(), String> {
        match self {
            Self::Tcp(stream) => {
                let total_len = 1usize
                    .checked_add(body.len())
                    .ok_or_else(|| "frame too large".to_owned())?;
                let len_u32 = u32::try_from(total_len)
                    .map_err(|_| "frame exceeds u32 length".to_owned())?;
                stream
                    .write_all(&len_u32.to_be_bytes())
                    .await
                    .map_err(|e| format!("socket write failed: {e}"))?;
                stream
                    .write_all(&[kind])
                    .await
                    .map_err(|e| format!("socket write failed: {e}"))?;
                stream
                    .write_all(body)
                    .await
                    .map_err(|e| format!("socket write failed: {e}"))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("socket flush failed: {e}"))
            }
            Self::RelayWs(ws) => ws.write_lan_frame(kind, body).await,
        }
    }

    pub async fn read_wire_frame(&mut self) -> Result<(u8, Vec<u8>), String> {
        match self {
            Self::Tcp(stream) => {
                let mut len_buf = [0u8; 4];
                stream
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(|e| format!("socket read failed: {e}"))?;
                let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(0);
                if len == 0 || len > MAX_WS_FRAME_BYTES {
                    return Err(format!("invalid frame length: {len}"));
                }
                let mut payload = vec![0u8; len];
                stream
                    .read_exact(&mut payload)
                    .await
                    .map_err(|e| format!("socket read body failed: {e}"))?;
                let kind = payload[0];
                let body = payload[1..].to_vec();
                Ok((kind, body))
            }
            Self::RelayWs(ws) => ws.read_lan_frame().await,
        }
    }
}

/// Returns `true` when `ip` is a public routable address (non-RFC1918, non-loopback, non-link-local).
#[must_use]
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

/// Perform a lightweight RFC 5389 STUN Binding Request (`stun.l.google.com:19302`) to learn the
/// desktop's public reflexive `ip:port` for direct P2P signaling.
#[must_use]
pub fn probe_stun_public_endpoint(timeout: Duration) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let rng = SystemRandom::new();
    let mut tx_id = [0u8; 12];
    rng.fill(&mut tx_id).ok()?;

    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req[2..4].copy_from_slice(&0u16.to_be_bytes()); // Length = 0
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    req[8..20].copy_from_slice(&tx_id);

    for server in STUN_SERVERS {
        let Ok(mut addrs) = server.to_socket_addrs() else {
            continue;
        };
        let Some(target) = addrs.find(SocketAddr::is_ipv4) else {
            continue;
        };
        if sock.send_to(&req, target).is_err() {
            continue;
        }
        let mut resp = [0u8; 512];
        let Ok((n, _)) = sock.recv_from(&mut resp) else {
            continue;
        };
        if let Some(ep) = parse_stun_binding_response(&resp[..n], &tx_id) {
            return Some(ep);
        }
    }
    None
}

/// Parse an RFC 5389 STUN Binding Response (`XOR-MAPPED-ADDRESS` or `MAPPED-ADDRESS`).
#[must_use]
pub fn parse_stun_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Option<String> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != 0x0101 || cookie != STUN_MAGIC_COOKIE || &pkt[8..20] != expected_tx_id {
        return None;
    }
    let end = (20 + msg_len).min(pkt.len());
    let mut off = 20usize;
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    while off + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
        off += 4;
        if off + attr_len > end {
            break;
        }
        let val = &pkt[off..off + attr_len];
        if attr_type == 0x0020 && attr_len >= 8 && val[1] == 0x01 {
            // XOR-MAPPED-ADDRESS (IPv4)
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let ip = Ipv4Addr::new(
                val[4] ^ cookie_bytes[0],
                val[5] ^ cookie_bytes[1],
                val[6] ^ cookie_bytes[2],
                val[7] ^ cookie_bytes[3],
            );
            return Some(format!("{ip}:{xport}"));
        }
        if attr_type == 0x0001 && attr_len >= 8 && val[1] == 0x01 {
            // MAPPED-ADDRESS (IPv4)
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            return Some(format!("{ip}:{port}"));
        }
        let padded = (attr_len + 3) & !3;
        off = off.saturating_add(padded);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_relay_url_enforces_tls_outside_localhost() {
        assert!(parse_relay_ws_url("http://evil.example.com", "a1b2c3d4e5f60708").is_err());
        let ok_https =
            parse_relay_ws_url("https://gbridge.tailc7b22c.ts.net/", "A1B2C3D4E5F60708").unwrap();
        assert!(ok_https.use_tls);
        assert_eq!(ok_https.host, "gbridge.tailc7b22c.ts.net");
        assert_eq!(ok_https.port, 443);
        assert_eq!(
            ok_https.path_and_query,
            "/api/v1/remote/relay?role=desktop&target_device_id=a1b2c3d4e5f60708"
        );
        let ok_local = parse_relay_ws_url("http://127.0.0.1:8787", "a1b2c3d4e5f60708").unwrap();
        assert!(!ok_local.use_tls);
        assert_eq!(ok_local.port, 8787);
    }

    #[test]
    fn stun_xor_mapped_address_parses_correctly() {
        let tx_id = [1u8; 12];
        let mut pkt = vec![0u8; 32];
        pkt[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        pkt[2..4].copy_from_slice(&12u16.to_be_bytes());
        pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        pkt[8..20].copy_from_slice(&tx_id);
        // XOR-MAPPED-ADDRESS (0x0020), len 8
        pkt[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&8u16.to_be_bytes());
        pkt[25] = 0x01; // IPv4
        let xport = 0xCA6Cu16 ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        pkt[26..28].copy_from_slice(&xport.to_be_bytes());
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip = [203u8, 0, 113, 42];
        for i in 0..4 {
            pkt[28 + i] = ip[i] ^ cookie[i];
        }
        assert_eq!(
            parse_stun_binding_response(&pkt, &tx_id).as_deref(),
            Some("203.0.113.42:51820")
        );
    }
}
