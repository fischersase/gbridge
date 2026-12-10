//! Phone Hub telemetry, quick controls, 2-way notifications, local 2FA/OTP extractor, and
//! Enhanced Mode Wireless Debugging helper (`gbridge-hub`).

pub mod error;
pub mod hub;
pub mod notifications;
pub mod otp;
pub mod quic;
pub mod wireless_adb;

pub use error::HubError;
pub use hub::{
    BatteryTelemetry, ContinueOnSnapshot, DEFAULT_RING_DURATION_SECS, HubController, HubSnapshot,
    MAX_RING_DURATION_SECS, MIN_RING_DURATION_SECS, NetworkKindDto, NetworkTelemetry,
};
pub use notifications::{
    DEFAULT_MAX_ACTIVE_NOTIFICATIONS, InlineReplyResult, MAX_INLINE_REPLY_BYTES,
    MirroredNotification, NotificationActionDto, NotificationFilterConfig, NotificationStore,
};
pub use otp::extract_otp;
pub use quic::{
    recv_hub_envelope, recv_notification_envelope, send_hub_envelope, send_notification_envelope,
};
pub use wireless_adb::{
    ADB_TLS_CONNECT_SERVICE, ADB_TLS_PAIRING_SERVICE, EnhancedModeManager, EnhancedModeState,
    EnhancedModeStatus, FORBIDDEN_INSECURE_ADB_PORT, TlsPairingCommandSpec, WirelessAdbEndpoint,
    validate_pairing_code,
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
    async fn streams_hub_telemetry_ring_dnd_and_2way_notifications_over_quic_mtls() {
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

        let pc_hub = HubController::new("dev-desktop");
        let pc_notifs = NotificationStore::new("dev-desktop", NotificationFilterConfig::default());

        let accept_task = tokio::spawn(async move {
            let sess = server
                .accept_session()
                .await
                .expect("accept")
                .expect("session");
            let conn = sess.connection().clone();

            // Stream 1: Android Companion opens Stream 1 to push Hub telemetry and receive controls.
            let (mut hub_send, mut hub_recv) = conn.open_bi().await.expect("open hub stream");
            send_hub_envelope(
                &mut hub_send,
                &v1::HubEnvelope {
                    seq: 1,
                    payload: Some(v1::hub_envelope::Payload::BatteryStatus(
                        v1::BatteryStatus {
                            percent: 82,
                            charging: true,
                            power_save_mode: false,
                            observed_unix_ms: 1_760_000_000_000,
                        },
                    )),
                },
            )
            .await
            .expect("send battery");

            let ring_req = recv_hub_envelope(&mut hub_recv)
                .await
                .expect("recv ring")
                .expect("ring envelope");
            assert!(matches!(
                ring_req.payload,
                Some(v1::hub_envelope::Payload::RingPhone(v1::RingPhoneRequest {
                    active: true,
                    ..
                }))
            ));
            send_hub_envelope(
                &mut hub_send,
                &v1::HubEnvelope {
                    seq: 2,
                    payload: Some(v1::hub_envelope::Payload::RingPhoneAck(v1::RingPhoneAck {
                        active: true,
                        accepted: true,
                        message: "ringing_override_silent".to_owned(),
                    })),
                },
            )
            .await
            .expect("send ring ack");
            let _ = hub_send.finish();

            // Stream 2: Android Companion opens Stream 2 to push notifications and receive inline replies.
            let (mut notif_send, mut notif_recv) = conn.open_bi().await.expect("open notif stream");
            send_notification_envelope(
                &mut notif_send,
                &v1::NotificationEnvelope {
                    seq: 1,
                    payload: Some(v1::notification_envelope::Payload::Posted(
                        v1::NotificationPosted {
                            item: Some(v1::NotificationItem {
                                key: "0|com.whatsapp|9|null|10001".to_owned(),
                                package_name: "com.whatsapp".to_owned(),
                                app_label: "WhatsApp".to_owned(),
                                title: "Maria".to_owned(),
                                body: "Dein Sicherheitscode: 641 820".to_owned(),
                                posted_unix_ms: 1_760_000_010_000,
                                ongoing: false,
                                silent: false,
                                category: "msg".to_owned(),
                                actions: vec![v1::NotificationAction {
                                    action_id: "reply-0".to_owned(),
                                    label: "Antworten".to_owned(),
                                    supports_inline_reply: true,
                                    reply_placeholder: "Nachricht...".to_owned(),
                                }],
                                detected_otp: String::new(),
                            }),
                        },
                    )),
                },
            )
            .await
            .expect("send notif");

            let reply = recv_notification_envelope(&mut notif_recv)
                .await
                .expect("recv reply")
                .expect("reply envelope");
            let Some(v1::notification_envelope::Payload::InlineReply(r)) = reply.payload else {
                panic!("expected inline reply");
            };
            assert_eq!(r.reply_text, "Danke!");
            send_notification_envelope(
                &mut notif_send,
                &v1::NotificationEnvelope {
                    seq: 2,
                    payload: Some(v1::notification_envelope::Payload::InlineReplyAck(
                        v1::InlineReplyAck {
                            request_id: r.request_id,
                            notification_key: r.notification_key,
                            accepted: true,
                            error_message: String::new(),
                        },
                    )),
                },
            )
            .await
            .expect("send reply ack");
            let _ = notif_send.finish();

            (sess, server)
        });

        let client = TransportClient::new(
            &desktop,
            client_trust,
            LocalNodeConfig::new("Desktop", DevicePlatform::Linux),
        )
        .expect("client");
        let client_sess = client.connect(addr).await.expect("connect");

        // Client accepts Stream 1 (Hub) opened by Android Companion
        let (mut hub_send, mut hub_recv) =
            client_sess.connection().accept_bi().await.expect("hub bi");
        let bat = recv_hub_envelope(&mut hub_recv)
            .await
            .expect("recv bat")
            .expect("bat env");
        pc_hub.apply_wire_envelope(&bat);
        assert_eq!(
            pc_hub.snapshot().battery.as_ref().map(|b| b.percent),
            Some(82)
        );

        let ring_cmd = pc_hub.build_ring_request(true, 45);
        send_hub_envelope(&mut hub_send, &ring_cmd)
            .await
            .expect("send ring");
        let ring_ack = recv_hub_envelope(&mut hub_recv)
            .await
            .expect("recv ack")
            .expect("ack env");
        pc_hub.apply_wire_envelope(&ring_ack);
        assert!(pc_hub.snapshot().ring_active);
        let _ = hub_send.finish();

        // Client accepts Stream 2 (Notifications) opened by Android Companion
        let (mut notif_send, mut notif_recv) = client_sess
            .connection()
            .accept_bi()
            .await
            .expect("notif bi");
        let posted = recv_notification_envelope(&mut notif_recv)
            .await
            .expect("recv posted")
            .expect("posted env");
        pc_notifs.apply_wire_envelope(&posted);
        let items = pc_notifs.list_for_display();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].detected_otp.as_deref(), Some("641820"));

        let reply_env = pc_notifs
            .build_inline_reply_envelope(&items[0].key, None, "Danke!")
            .expect("build reply");
        send_notification_envelope(&mut notif_send, &reply_env)
            .await
            .expect("send reply");
        let reply_ack = recv_notification_envelope(&mut notif_recv)
            .await
            .expect("recv reply ack")
            .expect("reply ack env");
        pc_notifs.apply_wire_envelope(&reply_ack);
        assert!(pc_notifs.last_reply_result().is_some_and(|r| r.accepted));
        let _ = notif_send.finish();

        let (server_sess, _server) = accept_task.await.expect("join");
        client_sess.close(b"done");
        server_sess.close(b"done");
    }
}
