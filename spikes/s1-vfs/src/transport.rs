//! Ephemeral Ed25519 mutual-TLS 1.3 QUIC transport (`quinn`) and UDP fault-injection proxy.
//!
//! The UDP proxy sits transparently between the QUIC client and server so Spike S1 can
//! inject realistic Wi-Fi 6 round-trip latency and true Airplane-Mode packet blackholing
//! (silent UDP drop with zero `CONNECTION_CLOSE` frames).

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, IdleTimeout, ServerConfig, TransportConfig};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ED25519};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const ALPN_GBRIDGES1: &[u8] = b"gbridge-vfs-s1/1";

/// Ephemeral Ed25519 PKI material generated strictly in memory for the spike.
pub struct EphemeralMtlsBundle {
    pub ca_cert: CertificateDer<'static>,
    pub server_cert: CertificateDer<'static>,
    pub server_key: PrivateKeyDer<'static>,
    pub client_cert: CertificateDer<'static>,
    pub client_key: PrivateKeyDer<'static>,
    pub rogue_client_cert: CertificateDer<'static>,
    pub rogue_client_key: PrivateKeyDer<'static>,
}

/// Ensure the `ring` crypto provider is installed for `rustls`.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Generate an ephemeral Ed25519 CA plus paired server/client certs and one unpaired rogue cert.
///
/// # Errors
/// Returns an error if certificate generation fails.
pub fn generate_mtls_bundle() -> io::Result<EphemeralMtlsBundle> {
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).map_err(io::Error::other)?;
    let mut ca_params = CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "gbridge-s1-ephemeral-ca");
    let ca_cert = ca_params.self_signed(&ca_key).map_err(io::Error::other)?;
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let (server_cert, server_key) = sign_leaf(&ca_issuer, "gbridge-s1-phone", &["localhost"])?;
    let (client_cert, client_key) = sign_leaf(&ca_issuer, "gbridge-s1-desktop", &["localhost"])?;

    let rogue_ca_key = KeyPair::generate_for(&PKCS_ED25519).map_err(io::Error::other)?;
    let mut rogue_ca_params = CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rogue_ca_params
        .distinguished_name
        .push(DnType::CommonName, "gbridge-s1-untrusted-ca");
    let _rogue_ca_cert = rogue_ca_params
        .self_signed(&rogue_ca_key)
        .map_err(io::Error::other)?;
    let rogue_issuer = Issuer::from_params(&rogue_ca_params, &rogue_ca_key);
    let (rogue_client_cert, rogue_client_key) =
        sign_leaf(&rogue_issuer, "rogue-peer", &["localhost"])?;

    Ok(EphemeralMtlsBundle {
        ca_cert: ca_cert.der().clone(),
        server_cert,
        server_key,
        client_cert,
        client_key,
        rogue_client_cert,
        rogue_client_key,
    })
}

fn sign_leaf(
    issuer: &Issuer<'_, &KeyPair>,
    common_name: &str,
    sans: &[&str],
) -> io::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let key = KeyPair::generate_for(&PKCS_ED25519).map_err(io::Error::other)?;
    let san_vec: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
    let mut params = CertificateParams::new(san_vec).map_err(io::Error::other)?;
    params.is_ca = IsCa::NoCa;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    let cert = params.signed_by(&key, issuer).map_err(io::Error::other)?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((cert.der().clone(), key_der))
}

fn build_transport_config(
    idle_timeout: Duration,
    keepalive: Duration,
) -> io::Result<Arc<TransportConfig>> {
    let mut transport = TransportConfig::default();
    let idle = IdleTimeout::try_from(idle_timeout).map_err(io::Error::other)?;
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(keepalive));
    transport.stream_receive_window((8 * 1024 * 1024u32).into());
    transport.receive_window((32 * 1024 * 1024u32).into());
    transport.send_window(32 * 1024 * 1024);
    transport.max_concurrent_bidi_streams(256u32.into());
    Ok(Arc::new(transport))
}

/// Build a mutual-TLS QUIC server configuration rejecting any client not signed by `ca_cert`.
///
/// # Errors
/// Returns an error if TLS or QUIC configuration fails.
pub fn build_server_config(
    bundle: &EphemeralMtlsBundle,
    idle_timeout: Duration,
    keepalive: Duration,
) -> io::Result<ServerConfig> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(bundle.ca_cert.clone())
        .map_err(io::Error::other)?;

    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(io::Error::other)?;

    let mut tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![bundle.server_cert.clone()],
            bundle.server_key.clone_key(),
        )
        .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![ALPN_GBRIDGES1.to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(build_transport_config(idle_timeout, keepalive)?);
    Ok(cfg)
}

/// Build a mutual-TLS QUIC client configuration authenticating with `(client_cert, client_key)`.
///
/// # Errors
/// Returns an error if TLS or QUIC configuration fails.
pub fn build_client_config(
    ca_cert: &CertificateDer<'static>,
    client_cert: &CertificateDer<'static>,
    client_key: &PrivateKeyDer<'static>,
    idle_timeout: Duration,
    keepalive: Duration,
) -> io::Result<ClientConfig> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.clone()).map_err(io::Error::other)?;

    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_cert.clone()], client_key.clone_key())
        .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![ALPN_GBRIDGES1.to_vec()];

    let quic_crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut cfg = ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(build_transport_config(idle_timeout, keepalive)?);
    Ok(cfg)
}

/// Create a loopback QUIC client endpoint.
///
/// # Errors
/// Returns an error if binding the UDP socket fails.
pub fn make_client_endpoint(config: ClientConfig) -> io::Result<Endpoint> {
    let mut endpoint = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

/// Transparent loopback UDP proxy supporting FIFO RTT injection and instant Airplane-Mode blackhole.
pub struct UdpFaultProxy {
    listen_addr: SocketAddr,
    blackhole: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
}

impl UdpFaultProxy {
    /// Spawn a UDP proxy forwarding datagrams between a single client and `upstream_addr`.
    ///
    /// When `rtt` is non-zero, each direction delays packets by `rtt / 2` in FIFO order so
    /// pipelined QUIC throughput is preserved while faithfully modeling LAN latency.
    ///
    /// # Errors
    /// Returns an error if binding proxy UDP sockets fails.
    pub async fn spawn(upstream_addr: SocketAddr, rtt: Duration) -> io::Result<Self> {
        let client_facing = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let server_facing = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let listen_addr = client_facing.local_addr()?;
        server_facing.connect(upstream_addr).await?;

        let blackhole = Arc::new(AtomicBool::new(false));
        let last_client_addr = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));
        let one_way = rtt / 2;

        let (c2s_tx, c2s_rx) = mpsc::channel::<(Instant, Vec<u8>)>(8192);
        let (s2c_tx, s2c_rx) = mpsc::channel::<(Instant, Vec<u8>)>(8192);

        let t_c2s_recv = {
            let sock = Arc::clone(&client_facing);
            let bh = Arc::clone(&blackhole);
            let peer_slot = Arc::clone(&last_client_addr);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    if bh.load(Ordering::Acquire) {
                        continue;
                    }
                    {
                        let mut guard = peer_slot.write().await;
                        *guard = Some(src);
                    }
                    let deliver_at = Instant::now() + one_way;
                    if c2s_tx.send((deliver_at, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            })
        };

        let t_c2s_send = {
            let sock = Arc::clone(&server_facing);
            let bh = Arc::clone(&blackhole);
            tokio::spawn(forward_queue(c2s_rx, bh, move |pkt| {
                let sock = Arc::clone(&sock);
                async move {
                    let _ = sock.send(&pkt).await;
                }
            }))
        };

        let t_s2c_recv = {
            let sock = Arc::clone(&server_facing);
            let bh = Arc::clone(&blackhole);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok(n) = sock.recv(&mut buf).await {
                    if bh.load(Ordering::Acquire) {
                        continue;
                    }
                    let deliver_at = Instant::now() + one_way;
                    if s2c_tx.send((deliver_at, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            })
        };

        let t_s2c_send = {
            let sock = Arc::clone(&client_facing);
            let bh = Arc::clone(&blackhole);
            let peer_slot = Arc::clone(&last_client_addr);
            tokio::spawn(forward_queue(s2c_rx, bh, move |pkt| {
                let sock = Arc::clone(&sock);
                let peer_slot = Arc::clone(&peer_slot);
                async move {
                    if let Some(dst) = *peer_slot.read().await {
                        let _ = sock.send_to(&pkt, dst).await;
                    }
                }
            }))
        };

        Ok(Self {
            listen_addr,
            blackhole,
            tasks: vec![t_c2s_recv, t_c2s_send, t_s2c_recv, t_s2c_send],
        })
    }

    /// Address that the QUIC client connects to.
    #[must_use]
    pub const fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Immediately blackhole all UDP packets in both directions (simulates Airplane Mode).
    pub fn trigger_airplane_mode(&self) {
        self.blackhole.store(true, Ordering::Release);
    }
}

impl Drop for UdpFaultProxy {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn forward_queue<F, Fut>(
    mut rx: mpsc::Receiver<(Instant, Vec<u8>)>,
    blackhole: Arc<AtomicBool>,
    send_fn: F,
) where
    F: Fn(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut queue: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
    loop {
        if queue.is_empty() {
            let Some(item) = rx.recv().await else {
                break;
            };
            queue.push_back(item);
        }

        let next_due = queue.front().map_or_else(Instant::now, |(at, _)| *at);
        let now = Instant::now();
        if next_due > now {
            tokio::select! {
                () = tokio::time::sleep_until(next_due) => {}
                maybe = rx.recv() => {
                    match maybe {
                        Some(item) => queue.push_back(item),
                        None => break,
                    }
                }
            }
        }

        while let Some((due, _)) = queue.front() {
            if *due > Instant::now() {
                break;
            }
            if let Some((_, pkt)) = queue.pop_front()
                && !blackhole.load(Ordering::Acquire)
            {
                send_fn(pkt).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mtls_accepts_paired_client_and_rejects_unpaired_rogue() {
        let bundle = generate_mtls_bundle().expect("generate certs");
        let server_cfg =
            build_server_config(&bundle, Duration::from_secs(5), Duration::from_millis(500))
                .expect("server cfg");
        let server_ep = Endpoint::server(
            server_cfg,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("bind server");
        let addr = server_ep.local_addr().expect("local addr");

        let accept_task = tokio::spawn(async move {
            let mut accepted = 0usize;
            for _ in 0..2 {
                if let Some(incoming) = server_ep.accept().await
                    && incoming.await.is_ok()
                {
                    accepted += 1;
                }
            }
            accepted
        });

        let valid_cfg = build_client_config(
            &bundle.ca_cert,
            &bundle.client_cert,
            &bundle.client_key,
            Duration::from_secs(5),
            Duration::from_millis(500),
        )
        .expect("valid client cfg");
        let valid_ep = make_client_endpoint(valid_cfg).expect("valid ep");
        let conn = valid_ep
            .connect(addr, "localhost")
            .expect("connect valid")
            .await
            .expect("paired client must succeed");
        conn.close(0u32.into(), b"done");

        let rogue_cfg = build_client_config(
            &bundle.ca_cert,
            &bundle.rogue_client_cert,
            &bundle.rogue_client_key,
            Duration::from_secs(5),
            Duration::from_millis(500),
        )
        .expect("rogue client cfg");
        let rogue_ep = make_client_endpoint(rogue_cfg).expect("rogue ep");
        // In QUIC/TLS 1.3, client connect() may complete before the server's post-client-cert
        // alert arrives; attempting to exchange application data must fail and server accept must reject.
        let rogue_rejected = match rogue_ep
            .connect(addr, "localhost")
            .expect("connect rogue")
            .await
        {
            Err(_) => true,
            Ok(rogue_conn) => match rogue_conn.open_bi().await {
                Err(_) => true,
                Ok((mut send, mut recv)) => {
                    let _ = send.finish();
                    recv.read_to_end(16).await.is_err()
                }
            },
        };
        assert!(rogue_rejected, "unpaired rogue client must be rejected");

        let accepted = accept_task.await.expect("join accept task");
        assert_eq!(accepted, 1);
    }
}
