//! Universal Clipboard engine (`gbridge-clip`) per `ADR-0005`, `FR-CLIP-001`..`006`,
//! and `NFR-PRIV-002`.
//!
//! Provides:
//! - Cross-platform sensitive clipboard guards (`EXTRA_IS_SENSITIVE`, Windows monitor/history
//!   exclusion formats, Linux `x-kde-passwordManagerHint`) with 0 outbound packets on passwords.
//! - Content-addressed SHA-256 + origin + monotonic sequence loop suppression.
//! - Hybrid eager UTF-8 text push (`<= 64 KiB`) + lazy chunked image streaming (`<= 16 MiB`).
//! - Pause/resume toggle, Base-Mode manual push, optional auto-clear timer, and redacted logging.

pub mod engine;
pub mod error;
pub mod quic;
pub mod sensitivity;

pub use engine::{
    ClipboardBackend, ClipboardConfig, ClipboardEngine, ClipboardKind, ClipboardPayload,
    ClipboardStatus, DEFAULT_ECHO_WINDOW, LocalChangeOutcome, MIME_IMAGE_JPEG, MIME_IMAGE_PNG,
    MIME_IMAGE_WEBP, MIME_TEXT_UTF8, MemoryClipboardBackend, RemoteOfferOutcome, SyncDirection,
    normalize_mime, sha256_bytes, short_hash_prefix,
};
pub use error::ClipError;
pub use quic::{
    fetch_lazy_offer_over_quic, recv_clipboard_envelope, send_clipboard_envelope,
    send_offer_over_quic, serve_clipboard_connection,
};
pub use sensitivity::{
    LINUX_PASSWORD_MANAGER_HINT_MIME, SensitiveMetadata, WINDOWS_CAN_INCLUDE_IN_HISTORY_FORMAT,
    WINDOWS_CAN_UPLOAD_TO_CLOUD_FORMAT, WINDOWS_EXCLUDE_FROM_MONITOR_FORMAT,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Instant;

    use gbridge_crypto::{DeviceIdentity, PairedPeer, PinnedPeerStore};
    use gbridge_proto::DevicePlatform;
    use gbridge_transport::{LocalNodeConfig, TransportClient, TransportServer};

    use super::*;

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn bidirectional_text_lazy_image_and_zero_packet_sensitive_guard_over_quic_mtls() {
        let desktop = DeviceIdentity::generate().expect("desktop id");
        let pixel = DeviceIdentity::generate().expect("pixel id");

        let server_trust = Arc::new(PinnedPeerStore::new());
        server_trust.add_peer(PairedPeer::new(*desktop.public_key(), "Desktop"));
        let client_trust = Arc::new(PinnedPeerStore::new());
        client_trust.add_peer(PairedPeer::new(*pixel.public_key(), "Google Pixel"));

        let server = TransportServer::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &pixel,
            server_trust,
            LocalNodeConfig::new("Google Pixel", DevicePlatform::Android),
        )
        .expect("bind server");
        let addr = server.local_addr().expect("addr");

        let pc_clip = Arc::new(ClipboardEngine::new(
            ClipboardConfig::new("dev-desktop"),
            MemoryClipboardBackend::new(),
        ));
        let pixel_clip = Arc::new(ClipboardEngine::new(
            ClipboardConfig::new("dev-pixel"),
            MemoryClipboardBackend::new(),
        ));

        let pixel_for_srv = Arc::clone(&pixel_clip);
        let accept_task = tokio::spawn(async move {
            let sess = server
                .accept_session()
                .await
                .expect("accept")
                .expect("session");
            let conn = sess.connection().clone();
            let srv_task = tokio::spawn(serve_clipboard_connection(conn, pixel_for_srv));
            (sess, srv_task, server)
        });

        let client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Windows),
        )
        .expect("client");
        let client_sess = client.connect(addr).await.expect("connect");
        let (server_sess, pixel_srv_task, _server) = accept_task.await.expect("join");

        // Also serve inbound streams on PC side so Pixel can pull lazy image chunks from PC!
        let pc_srv_task = tokio::spawn(serve_clipboard_connection(
            client_sess.connection().clone(),
            Arc::clone(&pc_clip),
        ));

        let now = Instant::now();

        // 1. Eager text PC -> Pixel over mTLS 1.3 QUIC
        let LocalChangeOutcome::EmitOffer(text_offer) = pc_clip.on_local_change(
            ClipboardPayload::text("Hello Pixel via QUIC!", SensitiveMetadata::non_sensitive()),
            now,
        ) else {
            panic!("expected eager text offer");
        };
        let ack = send_offer_over_quic(client_sess.connection(), 1, text_offer)
            .await
            .expect("send text offer");
        assert!(ack.accepted);
        assert_eq!(ack.reason, "applied");
        assert_eq!(
            pixel_clip
                .backend()
                .read_current()
                .expect("read")
                .and_then(|p| p.as_utf8().map(str::to_owned)),
            Some("Hello Pixel via QUIC!".to_owned())
        );

        // 2. Lazy 600 KiB PNG image PC -> Pixel (Pixel fetches chunks back over same mTLS conn!)
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend((0..600 * 1024usize).map(|i| u8::try_from((i * 13) & 0xFF).expect("u8")));
        let LocalChangeOutcome::EmitOffer(img_offer) = pc_clip.on_local_change(
            ClipboardPayload::image(
                MIME_IMAGE_PNG,
                png.clone(),
                SensitiveMetadata::non_sensitive(),
            ),
            now,
        ) else {
            panic!("expected lazy image offer");
        };
        assert_eq!(img_offer.inline_payload, Vec::<u8>::new());
        let img_ack = send_offer_over_quic(client_sess.connection(), 2, img_offer)
            .await
            .expect("send image offer");
        assert!(
            img_ack.accepted,
            "lazy image ack failed: {}",
            img_ack.reason
        );
        assert_eq!(img_ack.reason, "applied_lazy");
        assert_eq!(
            pixel_clip
                .backend()
                .read_current()
                .expect("read")
                .expect("image")
                .bytes,
            png
        );

        // 3. Sensitive password copy on Pixel -> 0 outbound packets, PC clipboard untouched
        let secret_outcome = pixel_clip.on_local_change(
            ClipboardPayload::text("MyBankPassword123!", SensitiveMetadata::from_android(true)),
            now,
        );
        assert_eq!(secret_outcome, LocalChangeOutcome::DroppedSensitive);
        assert_eq!(pc_clip.status().received_count, 0);
        assert!(pc_clip.backend().read_current().expect("read").is_none());

        client_sess.close(b"test done");
        server_sess.close(b"test done");
        let _ = pixel_srv_task.await;
        let _ = pc_srv_task.await;
    }
}
