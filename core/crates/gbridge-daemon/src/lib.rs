//! `gbridge` desktop core daemon library (Milestones 1–4).
//!
//! Coordinates device identity, paired-peer trust state, Virtual Phone Drive, Universal
//! Clipboard, 2-way Notifications, Phone Hub controls, Cast My Apps multi-window streaming,
//! live diagnostics (`gbridge doctor`), and OS-authenticated local IPC.

pub mod doctor;
pub mod ipc;
pub mod lan_bridge;
pub mod oidc;
pub mod remote_transport;
pub mod state;

pub use doctor::{
    CheckStatus, DiagnosticCheck, DoctorReport, RedactedDiagnosticsBundle,
    export_redacted_diagnostics_bundle, run_doctor, run_selftest,
};
pub use gbridge_clip::ClipboardStatus;
pub use gbridge_hub::{EnhancedModeStatus, HubSnapshot, MirroredNotification};
pub use gbridge_qshare::{
    ContinueOnItem, QuickShareStatus, QuickShareTransfer, UsbBoostStatus, VisibilityMode,
};
pub use gbridge_stream::{AppEntry, StreamSessionInfo};
pub use ipc::{
    IpcRequest, IpcResponse, IpcServer, MAX_IPC_FRAME_BYTES, default_ipc_endpoint, send_ipc_request,
};
pub use lan_bridge::{
    DiscoveredPhone, EnrollmentTicket, LanPhoneClient, LanVfsBackend, LivePhoneApp, LivePhoneInfo,
    OidcEnrollCredentials, RemoteApkSplitEntry, RemoteAppApkManifest, RemoteClipboardItem,
    RemotePcInboxEntry, RemoteScreenshotItem, RemoteScreenshotWaitResult, SavedLanPhoneSession,
    TCP_RPC_PORT, UDP_DISCOVERY_PORT, compute_shield_code, discover_phones_on_lan,
    enroll_with_optical_token, poll_one_tap_enrollment, poll_one_tap_enrollment_with_relay,
    request_one_tap_enrollment, request_one_tap_enrollment_with_relay, seal_oidc_enrollment_proof,
};
pub use remote_transport::{
    BridgeStream, RelayWsStream, RemoteRelayConfig, TransportMode, is_public_routable_ip,
    parse_stun_binding_response, probe_stun_public_endpoint,
};
pub use oidc::{
    GOOGLE_AUTH_ENDPOINT, GOOGLE_JWKS_URL, GOOGLE_TOKEN_ENDPOINT, JwkKey, JwksDocument,
    PkceLoginRequest, VerifiedGoogleIdentity, compute_discovery_oidc_tag_hex,
    compute_key_bound_oidc_nonce, configured_google_client_id, configured_google_client_secret,
    is_google_identity_token_fresh, pkce_s256_challenge, start_loopback_pkce_login,
    start_loopback_pkce_login_with_hint, verify_google_id_token, verify_refreshed_google_id_token,
};
pub use state::{
    DaemonState, DaemonStatus, DriveLayoutMode, DriveStatus, PairedPeerSummary,
    PairingCompleteInfo, PairingStartInfo, RecentMediaItem,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_report_has_expected_protocol_metadata() {
        let report = run_doctor();
        assert_eq!(report.protocol_version, gbridge_proto::PROTOCOL_VERSION);
        assert_eq!(report.mdns_service_type, "_gbridge._udp.local.");
        assert!(report.checks.len() >= 8);
        assert!(report.is_healthy());
    }

    #[test]
    fn selftest_succeeds_and_serializes() {
        let report = run_selftest().expect("selftest should succeed");
        assert_eq!(report.milestone, "M6");
    }

    #[test]
    fn export_redacted_bundle_writes_zero_pii_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("gbridge-diagnostics.json");
        let bundle = export_redacted_diagnostics_bundle(&out_path).expect("export bundle");
        assert_eq!(bundle.schema_version, 1);
        assert_eq!(bundle.doctor.milestone, "M6");
        let raw = std::fs::read_to_string(&out_path).expect("read bundle");
        assert!(raw.contains("strict-zero-pii-zero-secrets"));
        assert!(raw.contains("path redacted"));
        assert!(!raw.contains("PRIVATE KEY"));
    }
}
