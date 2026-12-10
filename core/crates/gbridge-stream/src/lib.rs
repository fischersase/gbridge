//! Cast My Apps multi-window virtual display engine (`gbridge-stream`) per `ADR-0004` and
//! `FR-STREAM-001`..`008`.

pub mod catalog;
pub mod error;
pub mod input;
pub mod quic;
pub mod server_artifact;
pub mod session;

pub use catalog::{AppCatalog, AppEntry, validate_package_name};
pub use error::StreamError;
pub use input::{
    ANDROID_META_CTRL_ON, DesktopShortcut, MouseButton, map_mouse_click, map_scroll, map_shortcut,
    map_text_input,
};
pub use quic::{recv_stream_envelope, send_stream_envelope};
pub use server_artifact::{
    EPHEMERAL_REMOTE_SERVER_PATH, EphemeralLaunchSpec, FORBIDDEN_INSECURE_ADB_PORT,
    PinnedServerArtifact, build_ephemeral_launch_argv, verify_server_artifact_bytes,
};
pub use session::{
    DEFAULT_BITRATE_KBPS, DEFAULT_DPI, DEFAULT_HEIGHT_PX, DEFAULT_MAX_FPS, DEFAULT_WIDTH_PX,
    MAX_BITRATE_KBPS, MAX_CONCURRENT_STREAMS, MAX_DIM_PX, MAX_DPI, MIN_BITRATE_KBPS, MIN_DIM_PX,
    MIN_DPI, StreamManager, StreamMode, StreamSessionInfo, StreamStateDto, VideoCodecDto,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use gbridge_crypto::{DeviceIdentity, PairedPeer, PinnedPeerStore};
    use gbridge_proto::{DevicePlatform, v1};
    use gbridge_transport::{LocalNodeConfig, TransportClient, TransportServer};

    use super::*;

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn streams_app_catalog_launch_and_flag_secure_event_over_quic_mtls() {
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
        .expect("bind");
        let addr = server.local_addr().expect("addr");

        let catalog = AppCatalog::new();
        let manager = StreamManager::new();

        let accept_task = tokio::spawn(async move {
            let sess = server
                .accept_session()
                .await
                .expect("accept")
                .expect("session");
            let (mut send, mut recv) = sess.connection().open_bi().await.expect("open stream 4");

            // Phone pushes AppCatalogSync
            send_stream_envelope(
                &mut send,
                &v1::StreamEnvelope {
                    seq: 1,
                    payload: Some(v1::stream_envelope::Payload::CatalogSync(
                        v1::AppCatalogSync {
                            apps: vec![v1::AppCatalogItem {
                                package_name: "com.example.bank".to_owned(),
                                label: "Pixel Bank".to_owned(),
                                icon_png: vec![0x89, 0x50, 0x4E, 0x47],
                                pinned: true,
                                last_launched_unix_ms: 1000,
                                supports_resizable_display: true,
                            }],
                            generated_unix_ms: 1000,
                        },
                    )),
                },
            )
            .await
            .expect("send catalog");

            // Phone receives LaunchAppRequest and replies with FLAG_SECURE state event
            let launch_env = recv_stream_envelope(&mut recv)
                .await
                .expect("recv launch")
                .expect("launch env");
            assert!(matches!(
                launch_env.payload,
                Some(v1::stream_envelope::Payload::LaunchApp(v1::LaunchAppRequest {
                    ref package_name,
                    ..
                })) if package_name == "com.example.bank"
            ));

            send_stream_envelope(
                &mut send,
                &v1::StreamEnvelope {
                    seq: 2,
                    payload: Some(v1::stream_envelope::Payload::StateEvent(
                        v1::StreamStateEvent {
                            session_id: "stream-1".to_owned(),
                            package_name: "com.example.bank".to_owned(),
                            state: v1::StreamSessionState::FlagSecureProtected as i32,
                            detail: "Protected content — view on your phone".to_owned(),
                            observed_unix_ms: 2000,
                        },
                    )),
                },
            )
            .await
            .expect("send flag_secure");
            let _ = send.finish();

            (sess, server)
        });

        let client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Windows),
        )
        .expect("client");
        let client_sess = client.connect(addr).await.expect("connect");

        let (mut send, mut recv) = client_sess
            .connection()
            .accept_bi()
            .await
            .expect("accept stream 4");
        let cat_env = recv_stream_envelope(&mut recv)
            .await
            .expect("recv catalog")
            .expect("cat env");
        if let Some(v1::stream_envelope::Payload::CatalogSync(sync)) = cat_env.payload {
            catalog.apply_sync(&sync);
        }
        assert_eq!(catalog.len(), 1);

        let (launched, launch_env) = manager
            .launch_or_focus_app("com.example.bank", Some("Pixel Bank"), None, None, None)
            .expect("launch");
        send_stream_envelope(&mut send, &launch_env.expect("launch env"))
            .await
            .expect("send launch");

        let state_env = recv_stream_envelope(&mut recv)
            .await
            .expect("recv state")
            .expect("state env");
        if let Some(v1::stream_envelope::Payload::StateEvent(ev)) = state_env.payload {
            manager.apply_state_event(&ev);
        }

        let updated = manager
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == launched.session_id)
            .expect("session present");
        assert_eq!(updated.state, StreamStateDto::FlagSecureProtected);

        let _ = send.finish();
        let (server_sess, _server) = accept_task.await.expect("join");
        client_sess.close(b"done");
        server_sess.close(b"done");
    }
}
