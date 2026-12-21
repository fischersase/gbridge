//! Shared daemon state coordinating local identity, paired peers, pairing sessions, and
//! the Milestone 2 Virtual Drive mount/unmount lifecycle (`FR-VFS-001`, `FR-PAIR-006`).
//!
//! Private key material remains strictly inside [`DaemonState`] and is never serialized across IPC.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use gbridge_clip::{
    ClipboardConfig, ClipboardEngine, ClipboardStatus, LocalChangeOutcome, MemoryClipboardBackend,
    SensitiveMetadata,
};
use gbridge_crypto::{
    CryptoError, DeviceFingerprint, DeviceIdentity, PairedPeer, PairingSession, PinnedPeerStore,
    SecretStore, identity::IDENTITY_SECRET_ACCOUNT, pairing::PeerPairingContribution,
};
use gbridge_hub::{
    DEFAULT_RING_DURATION_SECS, EnhancedModeManager, EnhancedModeState, EnhancedModeStatus,
    HubController, HubSnapshot, MirroredNotification, NotificationFilterConfig, NotificationStore,
};
use gbridge_qshare::{
    ContinueOnItem, ContinueOnTracker, QuickShareManager, QuickShareStatus, QuickShareTransfer,
    TransportUpgradeController, UsbBoostStatus, VisibilityMode, detect_official_google_quick_share,
};
use gbridge_stream::{AppCatalog, AppEntry, StreamManager, StreamSessionInfo};
#[cfg(not(windows))]
use gbridge_vfs::default_linux_mountpoint;
use gbridge_vfs::{LayoutMode, VfsEngine, sanitize_mount_label};
use serde::{Deserialize, Serialize};

/// Public summary of a paired peer safe to return over local IPC to CLI/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPeerSummary {
    pub device_id: String,
    pub fingerprint_hex: String,
    pub display_name: String,
}

impl From<&PairedPeer> for PairedPeerSummary {
    fn from(peer: &PairedPeer) -> Self {
        Self {
            device_id: peer.fingerprint.short_device_id(),
            fingerprint_hex: peer.fingerprint.to_hex(),
            display_name: peer.display_name.clone(),
        }
    }
}

/// High-level runtime status snapshot returned by `gbridge status`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub app_version: String,
    pub platform: String,
    pub protocol_version: u32,
    pub device_id: String,
    pub pairing_in_progress: bool,
    pub paired_peers: Vec<PairedPeerSummary>,
    pub drive_mounted: bool,
    pub clipboard_paused: bool,
    pub active_notification_count: usize,
    pub dnd_enabled: bool,
    pub enhanced_mode_active: bool,
    pub active_stream_count: usize,
}

/// Outcome of initiating a desktop QR pairing session (`FR-PAIR-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingStartInfo {
    pub device_id: String,
    pub qr_uri: String,
}

/// Outcome of completing a pairing exchange and deriving the 6-digit SAS code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCompleteInfo {
    pub sas_code: String,
    pub peer: PairedPeerSummary,
}

/// Serializable Virtual Drive layout presentation mode (`FR-VFS-003`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveLayoutMode {
    #[default]
    Curated,
    DirectRoot,
}

impl From<LayoutMode> for DriveLayoutMode {
    fn from(value: LayoutMode) -> Self {
        match value {
            LayoutMode::Curated => Self::Curated,
            LayoutMode::DirectRoot => Self::DirectRoot,
        }
    }
}

/// Public snapshot of the Virtual Phone Drive state returned over IPC (`FR-VFS-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveStatus {
    pub mounted: bool,
    pub mount_point: String,
    pub volume_label: String,
    pub read_only: bool,
    pub layout_mode: DriveLayoutMode,
    pub driver_ready: bool,
    pub driver_name: String,
}

/// Recent photo or screenshot entry surfaced in Phone Hub Quick Access (`FR-HUB-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentMediaItem {
    pub name: String,
    pub path: String,
    pub mime_type: String,
    pub size: u64,
    pub modified_unix_ms: i64,
    pub category: String,
}

struct DriveRuntime {
    mounted: bool,
    mount_point: String,
    volume_label: String,
    read_only: bool,
    layout_mode: DriveLayoutMode,
    icon_resource: Option<String>,
    engine: Option<Arc<VfsEngine>>,
    #[cfg(target_os = "linux")]
    fuse_mount: Option<gbridge_vfs::MountedFuse>,
    #[cfg(windows)]
    winfsp_mount: Option<gbridge_vfs_win::MountedWinFsp>,
    #[cfg(windows)]
    cfapi_mount: Option<gbridge_vfs_cfapi::MountedCfApi>,
}

impl DriveRuntime {
    fn new() -> Self {
        let volume_label = "Google Pixel".to_owned();
        Self {
            mounted: false,
            mount_point: default_os_mount_point(&volume_label),
            volume_label,
            read_only: false,
            layout_mode: DriveLayoutMode::Curated,
            icon_resource: None,
            engine: None,
            #[cfg(target_os = "linux")]
            fuse_mount: None,
            #[cfg(windows)]
            winfsp_mount: None,
            #[cfg(windows)]
            cfapi_mount: None,
        }
    }

    fn snapshot(&self) -> DriveStatus {
        let (driver_ready, driver_name) = probe_os_vfs_driver();
        DriveStatus {
            mounted: self.mounted,
            mount_point: self.mount_point.clone(),
            volume_label: self.volume_label.clone(),
            read_only: self.read_only,
            layout_mode: self.layout_mode,
            driver_ready,
            driver_name: driver_name.to_owned(),
        }
    }

    fn unmount_handles(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(handle) = self.fuse_mount.take() {
            handle.unmount();
        }
        #[cfg(windows)]
        if let Some(handle) = self.winfsp_mount.take() {
            handle.unmount();
        }
        #[cfg(windows)]
        if let Some(handle) = self.cfapi_mount.take() {
            handle.unmount();
        }
        self.mounted = false;
    }
}

/// Thread-safe daemon state owning the local Ed25519 identity, trust store, Virtual Drive,
/// Universal Clipboard, 2-way Notifications, Phone Hub controls, and Enhanced Mode state.
pub struct DaemonState {
    identity: Arc<DeviceIdentity>,
    trust_store: Arc<PinnedPeerStore>,
    active_pairing: Mutex<Option<PairingSession>>,
    drive: Mutex<DriveRuntime>,
    clipboard: Arc<ClipboardEngine<MemoryClipboardBackend>>,
    notifications: Arc<NotificationStore>,
    hub: Arc<HubController>,
    enhanced_mode: Arc<EnhancedModeManager>,
    app_catalog: Arc<AppCatalog>,
    streams: Arc<StreamManager>,
    qshare: Arc<QuickShareManager>,
    continue_on: Arc<ContinueOnTracker>,
    usb_boost: Arc<TransportUpgradeController>,
}

impl DaemonState {
    fn from_identity(identity: DeviceIdentity) -> Self {
        let device_id = identity.device_id();
        Self {
            identity: Arc::new(identity),
            trust_store: Arc::new(PinnedPeerStore::new()),
            active_pairing: Mutex::new(None),
            drive: Mutex::new(DriveRuntime::new()),
            clipboard: Arc::new(ClipboardEngine::new(
                ClipboardConfig::new(device_id.clone()),
                MemoryClipboardBackend::new(),
            )),
            notifications: Arc::new(NotificationStore::new(
                device_id.clone(),
                NotificationFilterConfig::default(),
            )),
            hub: Arc::new(HubController::new(device_id)),
            enhanced_mode: Arc::new(EnhancedModeManager::new()),
            app_catalog: Arc::new(AppCatalog::new()),
            streams: Arc::new(StreamManager::new()),
            qshare: Arc::new(QuickShareManager::new(detect_official_google_quick_share())),
            continue_on: Arc::new(ContinueOnTracker::default()),
            usb_boost: Arc::new(TransportUpgradeController::default()),
        }
    }

    /// Load or create the local device identity from `secret_store` and initialize state.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if loading or generating the identity fails.
    pub fn initialize(secret_store: &dyn SecretStore) -> Result<Self, CryptoError> {
        let identity = DeviceIdentity::load_or_create(secret_store, IDENTITY_SECRET_ACCOUNT)?;
        Ok(Self::from_identity(identity))
    }

    /// Initialize with an ephemeral in-memory identity (used in tests or headless sessions).
    ///
    /// # Errors
    /// Returns [`CryptoError`] if key generation fails.
    pub fn initialize_ephemeral() -> Result<Self, CryptoError> {
        let identity = DeviceIdentity::generate()?;
        Ok(Self::from_identity(identity))
    }

    /// Local opaque zero-PII device ID.
    #[must_use]
    pub fn device_id(&self) -> String {
        self.identity.device_id()
    }

    /// Shared reference to the local Ed25519 [`DeviceIdentity`] for `LanBridgeV2` handshakes.
    #[must_use]
    pub fn identity_arc(&self) -> Arc<DeviceIdentity> {
        Arc::clone(&self.identity)
    }

    /// Shared reference to the pinned peer trust store for `gbridge-transport`.
    #[must_use]
    pub fn trust_store(&self) -> Arc<PinnedPeerStore> {
        Arc::clone(&self.trust_store)
    }

    /// Attach a live [`VfsEngine`] (e.g. after QUIC/mTLS session connect) to back drive & media RPCs.
    pub fn attach_vfs_engine(&self, engine: Arc<VfsEngine>) {
        if let Ok(mut guard) = self.drive.lock() {
            engine.set_read_only(guard.read_only);
            guard.layout_mode = DriveLayoutMode::from(engine.layout().mode());
            guard.engine = Some(engine);
        }
    }

    /// Detach any active [`VfsEngine`] and unmount the Virtual Drive cleanly.
    pub fn detach_vfs_engine(&self) {
        if let Ok(mut guard) = self.drive.lock() {
            guard.unmount_handles();
            if let Some(eng) = guard.engine.take() {
                eng.mark_disconnected();
            }
        }
    }

    /// Build a safe, secret-free [`DaemonStatus`] snapshot for IPC callers.
    #[must_use]
    pub fn status(&self) -> DaemonStatus {
        let pairing_in_progress = self
            .active_pairing
            .lock()
            .is_ok_and(|guard| guard.is_some());
        let paired_peers = self.list_paired_peers();
        let drive_mounted = self.drive.lock().is_ok_and(|guard| guard.mounted);
        let clipboard_paused = self.clipboard.is_paused();
        let active_notification_count = self.notifications.list_for_display().len();
        let dnd_enabled = self.hub.snapshot().dnd_enabled;
        let enhanced_mode_active = self.enhanced_mode.status().state == EnhancedModeState::Active;
        let active_stream_count = self.streams.list_sessions().len();

        DaemonStatus {
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            platform: std::env::consts::OS.to_owned(),
            protocol_version: gbridge_proto::PROTOCOL_VERSION,
            device_id: self.identity.device_id(),
            pairing_in_progress,
            paired_peers,
            drive_mounted,
            clipboard_paused,
            active_notification_count,
            dnd_enabled,
            enhanced_mode_active,
            active_stream_count,
        }
    }

    /// Borrow the shared [`ClipboardEngine`] for QUIC Stream-3 tasks or tests.
    #[must_use]
    pub fn clipboard_engine(&self) -> Arc<ClipboardEngine<MemoryClipboardBackend>> {
        Arc::clone(&self.clipboard)
    }

    /// Borrow the shared [`NotificationStore`] for QUIC Stream-2 tasks or tests.
    #[must_use]
    pub fn notification_store(&self) -> Arc<NotificationStore> {
        Arc::clone(&self.notifications)
    }

    /// Borrow the shared [`HubController`] for QUIC Stream-1 tasks or tests.
    #[must_use]
    pub fn hub_controller(&self) -> Arc<HubController> {
        Arc::clone(&self.hub)
    }

    /// Borrow the shared [`EnhancedModeManager`].
    #[must_use]
    pub fn enhanced_mode_manager(&self) -> Arc<EnhancedModeManager> {
        Arc::clone(&self.enhanced_mode)
    }

    /// Privacy-safe metadata snapshot of Universal Clipboard state (never exposes clipboard content).
    #[must_use]
    pub fn clipboard_status(&self) -> ClipboardStatus {
        self.clipboard.status()
    }

    /// Pause or resume Universal Clipboard synchronization (`FR-CLIP-006`).
    #[must_use]
    pub fn set_clipboard_paused(&self, paused: bool) -> ClipboardStatus {
        let _ = self.clipboard.set_paused(paused);
        self.clipboard.status()
    }

    /// Manual Base-Mode text push helper enforcing sensitivity guards (`FR-CLIP-004`, `ADR-0005`).
    #[must_use]
    pub fn push_clipboard_text(
        &self,
        text: &str,
        sensitive: bool,
    ) -> (&'static str, ClipboardStatus) {
        let meta = if sensitive {
            SensitiveMetadata::from_android(true)
        } else {
            SensitiveMetadata::non_sensitive()
        };
        let outcome = match self.clipboard.push_manual_text(text, meta, Instant::now()) {
            LocalChangeOutcome::EmitOffer(_) => "queued_offer",
            LocalChangeOutcome::DroppedSensitive => "dropped_sensitive",
            LocalChangeOutcome::DroppedPaused => "dropped_paused",
            LocalChangeOutcome::SuppressedEcho => "suppressed_echo",
            LocalChangeOutcome::IgnoredEmpty => "ignored_empty",
            LocalChangeOutcome::RejectedTooLarge { .. } => "rejected_too_large",
            LocalChangeOutcome::RejectedUnsupportedMime(_) => "rejected_unsupported_mime",
        };
        (outcome, self.clipboard.status())
    }

    /// List active mirrored phone notifications (with presentation-mode redaction applied if active).
    #[must_use]
    pub fn list_notifications(&self) -> Vec<MirroredNotification> {
        self.notifications.list_for_display()
    }

    /// Dismiss a notification locally and prepare the outbound bidirectional dismiss frame.
    #[must_use]
    pub fn dismiss_notification(&self, key: &str) -> bool {
        self.notifications.build_dismiss_envelope(key).is_ok()
    }

    /// Validate and queue an inline reply for a mirrored notification (`FR-NOTIF-002`).
    ///
    /// # Errors
    /// Returns an error description if the notification or inline-reply action is missing or reply
    /// text is invalid.
    pub fn reply_to_notification(
        &self,
        key: &str,
        action_id: Option<&str>,
        reply_text: &str,
    ) -> Result<u64, String> {
        let env = self
            .notifications
            .build_inline_reply_envelope(key, action_id, reply_text)
            .map_err(|err| err.to_string())?;
        let req_id = match env.payload {
            Some(gbridge_proto::v1::notification_envelope::Payload::InlineReply(r)) => r.request_id,
            _ => 0,
        };
        Ok(req_id)
    }

    /// Mute or unmute a specific Android package (`FR-NOTIF-001`).
    pub fn set_notification_package_muted(&self, package_name: &str, muted: bool) {
        self.notifications.set_package_muted(package_name, muted);
    }

    /// Toggle presentation / screen-sharing notification body redaction (`threat-model.md` B6).
    #[must_use]
    pub fn set_presentation_mode(&self, redacted: bool) -> Vec<MirroredNotification> {
        self.notifications.set_presentation_mode(redacted);
        self.notifications.list_for_display()
    }

    /// Snapshot current Phone Hub telemetry, DND, and Ring Phone state (`FR-HUB-001`, `FR-HUB-002`).
    #[must_use]
    pub fn hub_snapshot(&self) -> HubSnapshot {
        self.hub.snapshot()
    }

    /// Trigger or stop Locate / Ring Phone (`FR-HUB-002`).
    #[must_use]
    pub fn set_ring_phone(&self, active: bool, max_duration_secs: Option<u32>) -> HubSnapshot {
        let _ = self.hub.build_ring_request(
            active,
            max_duration_secs.unwrap_or(DEFAULT_RING_DURATION_SECS),
        );
        self.hub.snapshot()
    }

    /// Toggle 2-way Do Not Disturb synchronization (`FR-HUB-002`).
    #[must_use]
    pub fn set_dnd_enabled(&self, enabled: bool) -> HubSnapshot {
        let _ = self.hub.build_dnd_set_request(enabled);
        self.hub.snapshot()
    }

    /// Snapshot current Enhanced Mode Wireless Debugging status (`FR-PAIR-003`, `FR-PAIR-004`).
    #[must_use]
    pub fn enhanced_mode_status(&self) -> EnhancedModeStatus {
        self.enhanced_mode.status()
    }

    /// Validate and activate Enhanced Mode Wireless Debugging TLS pairing (`FR-PAIR-003`, `NFR-SEC-007`).
    ///
    /// Strictly rejects unencrypted legacy ADB port `5555`.
    ///
    /// # Errors
    /// Returns an error description if the endpoint format, IP/port, or 6-digit code is invalid.
    pub fn pair_enhanced_mode(
        &self,
        endpoint: &str,
        pairing_code: &str,
    ) -> Result<EnhancedModeStatus, String> {
        let (host, port) = parse_host_port(endpoint)?;
        self.enhanced_mode
            .prepare_tls_pairing(host, port, pairing_code)
            .map_err(|err| err.to_string())?;
        Ok(self.enhanced_mode.status())
    }

    /// Borrow the shared [`AppCatalog`].
    #[must_use]
    pub fn app_catalog(&self) -> Arc<AppCatalog> {
        Arc::clone(&self.app_catalog)
    }

    /// Borrow the shared [`StreamManager`].
    #[must_use]
    pub fn stream_manager(&self) -> Arc<StreamManager> {
        Arc::clone(&self.streams)
    }

    /// Search or list installed Android apps (`FR-STREAM-001`).
    #[must_use]
    pub fn list_apps(&self, query: &str) -> Vec<AppEntry> {
        self.app_catalog.search(query)
    }

    /// Pin or unpin an Android app in the Phone Hub favorites list.
    #[must_use]
    pub fn set_app_pinned(&self, package_name: &str, pinned: bool) -> Vec<AppEntry> {
        let _ = self.app_catalog.set_pinned(package_name, pinned);
        self.app_catalog.search("")
    }

    /// Launch an Android app in a resizable virtual display window or focus an already-open window
    /// (`FR-STREAM-002`, `FR-STREAM-003`, `FR-NOTIF-003`).
    ///
    /// # Errors
    /// Returns an error description if the package name, geometry, or concurrency limit fails.
    pub fn launch_app(
        &self,
        package_name: &str,
        app_label: Option<&str>,
        width_px: Option<u32>,
        height_px: Option<u32>,
        dpi: Option<u32>,
    ) -> Result<StreamSessionInfo, String> {
        let resolved_label = app_label
            .map(str::to_owned)
            .or_else(|| self.app_catalog.label_for(package_name));
        let (info, _) = self
            .streams
            .launch_or_focus_app(
                package_name,
                resolved_label.as_deref(),
                width_px,
                height_px,
                dpi,
            )
            .map_err(|err| err.to_string())?;
        Ok(info)
    }

    /// Start on-demand full-screen Mirror Phone mode (`FR-STREAM-008`).
    ///
    /// # Errors
    /// Returns an error description if the concurrency limit is reached.
    pub fn mirror_phone(&self, turn_phone_screen_off: bool) -> Result<StreamSessionInfo, String> {
        let (info, _) = self
            .streams
            .start_mirror_phone(turn_phone_screen_off)
            .map_err(|err| err.to_string())?;
        Ok(info)
    }

    /// List all active Cast My Apps stream windows.
    #[must_use]
    pub fn list_stream_sessions(&self) -> Vec<StreamSessionInfo> {
        self.streams.list_sessions()
    }

    /// Dynamically resize an active virtual display window (`FR-STREAM-002`).
    ///
    /// # Errors
    /// Returns an error if the session does not exist or dimensions are out of bounds.
    pub fn resize_stream(
        &self,
        session_id: &str,
        width_px: u32,
        height_px: u32,
        dpi: Option<u32>,
    ) -> Result<StreamSessionInfo, String> {
        let (info, _) = self
            .streams
            .resize_session(session_id, width_px, height_px, dpi)
            .map_err(|err| err.to_string())?;
        Ok(info)
    }

    /// Rotate an active virtual display window between portrait and landscape.
    ///
    /// # Errors
    /// Returns an error if the session does not exist.
    pub fn rotate_stream(&self, session_id: &str) -> Result<StreamSessionInfo, String> {
        let (info, _) = self
            .streams
            .rotate_session(session_id)
            .map_err(|err| err.to_string())?;
        Ok(info)
    }

    /// Pause or resume video encoding when minimized (`FR-STREAM-006`).
    ///
    /// # Errors
    /// Returns an error if the session does not exist.
    pub fn set_stream_paused(
        &self,
        session_id: &str,
        paused: bool,
    ) -> Result<StreamSessionInfo, String> {
        let (info, _) = self
            .streams
            .set_minimized_paused(session_id, paused)
            .map_err(|err| err.to_string())?;
        Ok(info)
    }

    /// Update per-window Opus audio mute, volume, and microphone forwarding (`FR-STREAM-005`).
    ///
    /// # Errors
    /// Returns an error if the session does not exist.
    pub fn set_stream_audio(
        &self,
        session_id: &str,
        muted: bool,
        volume_percent: Option<u32>,
        mic_forwarding: Option<bool>,
    ) -> Result<StreamSessionInfo, String> {
        let (info, _) = self
            .streams
            .set_audio(session_id, muted, volume_percent, mic_forwarding)
            .map_err(|err| err.to_string())?;
        Ok(info)
    }

    /// Close an active Cast My Apps stream session.
    #[must_use]
    pub fn close_stream(&self, session_id: &str, reason: &str) -> bool {
        self.streams.close_session(session_id, reason).is_ok()
    }

    /// Current Quick Share status snapshot (`FR-QSHARE-001..004`).
    #[must_use]
    pub fn quick_share_status(&self) -> QuickShareStatus {
        self.qshare.status(Instant::now())
    }

    /// Update Quick Share visibility (`Off`, `PairedDevicesOnly`, or `Everyone10Min`).
    #[must_use]
    pub fn set_quick_share_visibility(&self, mode: VisibilityMode) -> QuickShareStatus {
        self.qshare.set_visibility(mode, Instant::now())
    }

    /// Override Windows official Quick Share coexistence deferral (`FR-QSHARE-004`).
    #[must_use]
    pub fn set_quick_share_override(&self, enabled: bool) -> QuickShareStatus {
        self.qshare.set_builtin_override(enabled, Instant::now())
    }

    /// Queue an outbound Quick Share file send (`FR-QSHARE-002`).
    ///
    /// # Errors
    /// Returns an error if any filename fails sanitization.
    pub fn send_quick_share_files(
        &self,
        target_peer: &str,
        filenames: &[String],
        total_bytes: u64,
    ) -> Result<QuickShareTransfer, String> {
        let paired = !self.trust_store.list_peers().is_empty();
        self.qshare
            .queue_outbound_send(target_peer, paired, filenames, total_bytes, "4829")
            .map_err(|err| err.to_string())
    }

    /// Accept or decline a pending incoming Quick Share transfer.
    ///
    /// # Errors
    /// Returns an error if the transfer ID is unknown.
    pub fn respond_quick_share_transfer(
        &self,
        transfer_id: &str,
        accept: bool,
    ) -> Result<QuickShareTransfer, String> {
        self.qshare
            .respond_transfer(transfer_id, accept)
            .map_err(|err| err.to_string())
    }

    /// Current Continue On task published by the paired phone (`FR-CONT-001`).
    #[must_use]
    pub fn current_continue_on(&self) -> Option<ContinueOnItem> {
        self.continue_on.current()
    }

    /// Dismiss the current Continue On handoff item.
    pub fn dismiss_continue_on(&self) {
        self.continue_on.clear();
    }

    /// Current USB 3 Auto-Boost transport upgrade status (`FR-PAIR-005`).
    #[must_use]
    pub fn transport_boost_status(&self) -> UsbBoostStatus {
        self.usb_boost.status()
    }

    /// Update USB cable attachment state for seamless Wi-Fi ↔ USB 3 Auto-Boost migration.
    #[must_use]
    pub fn set_usb_cable_attached(
        &self,
        connected: bool,
        usb_serial: Option<&str>,
    ) -> UsbBoostStatus {
        if connected {
            self.usb_boost
                .on_usb_attached(usb_serial.unwrap_or("pixel-usb3"))
        } else {
            self.usb_boost.on_usb_detached()
        }
    }

    /// Immediately purge all active M2/M3/M4/M5 session state (drive, clipboard, notifications,
    /// hub, enhanced mode, app catalog, active stream windows, Quick Share, Continue On, USB)
    /// on revocation or shutdown (`FR-PAIR-006`).
    pub fn clear_session_state(&self) {
        let _ = self.unmount_drive();
        self.clipboard.clear_state_on_revoke();
        self.notifications.clear_on_revoke();
        self.hub.clear_on_revoke();
        self.enhanced_mode.clear_on_revoke();
        self.streams.close_all_on_revoke();
        self.app_catalog.clear_on_revoke();
        self.qshare.clear_on_revoke();
        self.continue_on.clear();
        self.usb_boost.clear_on_revoke();
    }

    /// Snapshot current Virtual Drive mount/driver status.
    #[must_use]
    pub fn drive_status(&self) -> DriveStatus {
        self.drive
            .lock()
            .map_or_else(|_| DriveRuntime::new().snapshot(), |g| g.snapshot())
    }

    /// Mount (or remount) the Virtual Drive at `mount_point` using the active OS adapter when ready.
    ///
    /// # Errors
    /// Returns an error description if the mount point is invalid or mounting fails.
    pub fn mount_drive(
        &self,
        mount_point: Option<String>,
        volume_label: Option<String>,
    ) -> Result<DriveStatus, String> {
        let mut guard = self
            .drive
            .lock()
            .map_err(|_| "drive state lock poisoned".to_owned())?;

        if let Some(label) = volume_label {
            guard.volume_label = sanitize_mount_label(&label);
        }
        if let Some(raw_mp) = mount_point {
            let trimmed = raw_mp.trim();
            if trimmed.is_empty() {
                return Err("mount point must not be empty".to_owned());
            }
            #[cfg(windows)]
            {
                guard.mount_point = gbridge_vfs_win::abi::normalize_drive_letter(trimmed)?;
            }
            #[cfg(not(windows))]
            {
                trimmed.clone_into(&mut guard.mount_point);
            }
        }

        guard.unmount_handles();

        if let Some(engine) = guard.engine.clone() {
            engine.set_read_only(guard.read_only);
            #[cfg(target_os = "linux")]
            if std::path::Path::new("/dev/fuse").exists()
                && let Ok(mounted) = gbridge_vfs::MountedFuse::mount(
                    engine,
                    std::path::Path::new(&guard.mount_point),
                    &guard.volume_label,
                )
            {
                guard.fuse_mount = Some(mounted);
            }
            #[cfg(windows)]
            if gbridge_vfs_win::is_winfsp_installed() {
                let cfg = gbridge_vfs_win::WinFspMountConfig {
                    drive_letter: guard.mount_point.clone(),
                    volume_label: guard.volume_label.clone(),
                    dispatcher_threads: 0,
                    icon_resource: guard.icon_resource.clone(),
                };
                let mounted = gbridge_vfs_win::MountedWinFsp::mount(engine, &cfg)
                    .map_err(|err| err.to_string())?;
                guard.winfsp_mount = Some(mounted);
            }
        }

        guard.mounted = true;
        Ok(guard.snapshot())
    }

    /// Mount the live paired phone drive with honest OS driver verification (`VFS-E2E-002`).
    ///
    /// Never marks `mounted = true` unless a real `VfsEngine` is attached and the OS filesystem
    /// driver (`WinFsp` on Windows / `FUSE3` on Linux) actually mounted the volume.
    ///
    /// # Errors
    /// Returns `"NO_PHONE_CONNECTED"`, `"WINFSP_MISSING"`, or the underlying OS driver error.
    pub fn mount_live_phone_drive(
        &self,
        preferred_mount: Option<&str>,
        phone_model_label: &str,
    ) -> Result<DriveStatus, String> {
        let mut guard = self
            .drive
            .lock()
            .map_err(|_| "drive state lock poisoned".to_owned())?;

        // Prevent concurrent background mount tasks from unmounting and tearing down an already
        // active `P:` / FUSE drive right after another background task finished mounting it.
        if guard.mounted && preferred_mount.is_none() {
            let next_label = sanitize_mount_label(phone_model_label);
            #[cfg(target_os = "linux")]
            let mount_healthy = gbridge_vfs::MountedFuse::is_mount_healthy(std::path::Path::new(
                &guard.mount_point,
            ));
            #[cfg(not(target_os = "linux"))]
            let mount_healthy = true;
            if guard.volume_label == next_label && mount_healthy {
                return Ok(guard.snapshot());
            }
        }

        let Some(engine) = guard.engine.clone() else {
            guard.mounted = false;
            return Err("NO_PHONE_CONNECTED".to_owned());
        };

        guard.volume_label = sanitize_mount_label(phone_model_label);
        guard.layout_mode = DriveLayoutMode::from(engine.layout().mode());
        guard.unmount_handles();
        engine.set_read_only(guard.read_only);

        #[cfg(windows)]
        {
            // 1. If WinFsp is installed (e.g. standalone Setup edition), mount drive letter P:
            //    first for instant full random-access drive compatibility, plus Explorer sidebar pin.
            if gbridge_vfs_win::is_winfsp_installed() {
                let letter = pick_available_windows_drive_letter(preferred_mount)?;
                let cfg = gbridge_vfs_win::WinFspMountConfig {
                    drive_letter: letter.clone(),
                    volume_label: guard.volume_label.clone(),
                    dispatcher_threads: 0,
                    icon_resource: guard.icon_resource.clone(),
                };
                if let Ok(win_mounted) =
                    gbridge_vfs_win::MountedWinFsp::mount(Arc::clone(&engine), &cfg)
                {
                    // Do NOT mount CfApi simultaneously when WinFsp drive P: is active (that caused
                    // two duplicate "Google Pixel 10 Pro" drives in Windows Explorer!), and actively
                    // purge any leftover CfApi sidebar pin from previous sessions.
                    gbridge_vfs_cfapi::cleanup_stale_cfapi_registration(&guard.volume_label);
                    guard.mount_point = letter;
                    guard.winfsp_mount = Some(win_mounted);
                    guard.cfapi_mount = None;
                    guard.mounted = true;
                    return Ok(guard.snapshot());
                }
            }

            // 2. Driverless Windows 11 Cloud Files (`cfapi.dll`) + Explorer Navigation Sidebar
            //    entry (`Google Pixel 10 Pro`) — requires zero UAC & zero WinFsp (Microsoft Store MSIX)!
            let cf_cfg = gbridge_vfs_cfapi::CfApiMountConfig::for_volume_label(&guard.volume_label)
                .with_icon_resource(guard.icon_resource.clone());
            if let Ok(cf) = gbridge_vfs_cfapi::MountedCfApi::mount(&engine, &cf_cfg) {
                guard.mount_point = cf.sync_root_path().to_string_lossy().into_owned();
                guard.cfapi_mount = Some(cf);
                guard.mounted = true;
                return Ok(guard.snapshot());
            }

            guard.mounted = false;
            Err("WINFSP_MISSING".to_owned())
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(mp) = preferred_mount.map(str::trim).filter(|s| !s.is_empty()) {
                mp.clone_into(&mut guard.mount_point);
            }
            if !std::path::Path::new("/dev/fuse").exists() {
                guard.mounted = false;
                return Err("FUSE3 (/dev/fuse) is not available on this Linux host".to_owned());
            }
            let _ = std::fs::create_dir_all(&guard.mount_point);
            let mounted = gbridge_vfs::MountedFuse::mount(
                engine,
                std::path::Path::new(&guard.mount_point),
                &guard.volume_label,
            )
            .map_err(|err| err.to_string())?;
            guard.fuse_mount = Some(mounted);
            guard.mounted = true;
            Ok(guard.snapshot())
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (preferred_mount, engine);
            Err("Virtual drive not supported on this OS".to_owned())
        }
    }

    /// Unmount any active Virtual Drive cleanly within <= 1 s (`FR-VFS-001`, `FR-PAIR-006`).
    #[must_use]
    pub fn unmount_drive(&self) -> DriveStatus {
        self.drive.lock().map_or_else(
            |_| DriveRuntime::new().snapshot(),
            |mut guard| {
                guard.unmount_handles();
                guard.snapshot()
            },
        )
    }

    /// Toggle read-only protection on the Virtual Drive without unmounting (`threat-model.md` B3).
    #[must_use]
    pub fn set_drive_read_only(&self, read_only: bool) -> DriveStatus {
        self.drive.lock().map_or_else(
            |_| DriveRuntime::new().snapshot(),
            |mut guard| {
                guard.read_only = read_only;
                if let Some(engine) = &guard.engine {
                    engine.set_read_only(read_only);
                }
                guard.snapshot()
            },
        )
    }

    /// Set or live-update the Windows Explorer `DefaultIcon` resource for the Pixel Drive (`P:` and Explorer Sidebar)
    /// so the drive icon matches the `gbridge` app icon (including live Windows 11 accent color changes).
    pub fn set_drive_icon_resource(&self, icon_resource: Option<String>) {
        if let Ok(mut guard) = self.drive.lock() {
            guard.icon_resource = icon_resource;
            #[cfg(windows)]
            if guard.mounted
                && let Some(ref res) = guard.icon_resource
            {
                if guard.winfsp_mount.is_some() {
                    gbridge_vfs_win::refresh_mounted_drive_icon(&guard.mount_point, res);
                }
                if let Some(ref cf) = guard.cfapi_mount {
                    gbridge_vfs_cfapi::refresh_sidebar_icon(
                        cf.sync_root_path(),
                        &guard.volume_label,
                        res,
                    );
                }
            }
        }
    }

    /// List recent photos and screenshots from the attached [`VfsEngine`] (`FR-HUB-001`).
    ///
    /// # Errors
    /// Returns an error description if the drive lock is poisoned or the VFS RPC fails.
    pub async fn list_recent_media(&self, limit: u32) -> Result<Vec<RecentMediaItem>, String> {
        let engine = self
            .drive
            .lock()
            .map_err(|_| "drive state lock poisoned".to_owned())?
            .engine
            .clone();
        let Some(engine) = engine else {
            return Ok(Vec::new());
        };
        let entries = engine
            .list_recent_media(limit)
            .await
            .map_err(|err| err.to_string())?;
        Ok(entries
            .into_iter()
            .map(|e| {
                let category = if e.path.to_ascii_lowercase().contains("screenshot") {
                    "screenshot"
                } else {
                    "photo"
                };
                RecentMediaItem {
                    name: e.name,
                    path: e.path,
                    mime_type: e.mime_type,
                    size: e.size,
                    modified_unix_ms: e.modified_unix_ns / 1_000_000,
                    category: category.to_owned(),
                }
            })
            .collect())
    }

    /// List all paired peers (public summaries only, zero secret material).
    #[must_use]
    pub fn list_paired_peers(&self) -> Vec<PairedPeerSummary> {
        let mut peers: Vec<PairedPeerSummary> = self
            .trust_store
            .list_peers()
            .iter()
            .map(PairedPeerSummary::from)
            .collect();
        peers.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        peers
    }

    /// Start a new ephemeral QR pairing session and return the `gbridge://pair/v1?...` URI.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if ephemeral X25519 keygen fails.
    pub fn start_pairing(
        &self,
        endpoint_hint: Option<String>,
    ) -> Result<PairingStartInfo, CryptoError> {
        let session = PairingSession::start(&self.identity)?;
        let qr_uri = session.qr_payload(endpoint_hint).to_uri();
        let device_id = self.identity.device_id();

        if let Ok(mut guard) = self.active_pairing.lock() {
            *guard = Some(session);
        }

        Ok(PairingStartInfo { device_id, qr_uri })
    }

    /// Complete the active pairing session with peer parameters and pin the peer if `sas_confirmed`.
    ///
    /// If `sas_confirmed` is `false`, pairing is aborted cleanly and no key is persisted (`FR-PAIR-002`).
    ///
    /// # Errors
    /// Returns an error description if no pairing session is active or key bytes are malformed.
    pub fn complete_pairing(
        &self,
        peer_display_name: &str,
        peer_ed25519_pub: [u8; 32],
        peer_x25519_pub: [u8; 32],
        peer_nonce: [u8; 16],
        sas_confirmed: bool,
    ) -> Result<Option<PairingCompleteInfo>, String> {
        let session = self
            .active_pairing
            .lock()
            .map_err(|_| "pairing state lock poisoned".to_owned())?
            .take()
            .ok_or_else(|| "no active pairing session".to_owned())?;

        if !sas_confirmed {
            return Ok(None);
        }

        let transcript = session
            .complete(PeerPairingContribution {
                ed25519_public_key: peer_ed25519_pub,
                x25519_ephemeral_public_key: peer_x25519_pub,
                nonce: peer_nonce,
            })
            .map_err(|err| err.to_string())?;

        let paired = PairedPeer::new(peer_ed25519_pub, peer_display_name);
        let summary = PairedPeerSummary::from(&paired);
        self.trust_store.add_peer(paired);

        if let Ok(mut drive) = self.drive.lock() {
            drive.volume_label = sanitize_mount_label(peer_display_name);
        }

        Ok(Some(PairingCompleteInfo {
            sas_code: transcript.sas_code().to_owned(),
            peer: summary,
        }))
    }

    /// Immediately revoke a paired peer by 64-char hex fingerprint and purge active M2/M3 state
    /// (`FR-PAIR-006`).
    ///
    /// # Errors
    /// Returns an error if `fingerprint_hex` is not a valid 64-char hex fingerprint.
    pub fn revoke_peer(&self, fingerprint_hex: &str) -> Result<bool, String> {
        let fp = DeviceFingerprint::from_hex(fingerprint_hex).map_err(|err| err.to_string())?;
        let revoked = self.trust_store.revoke_peer(&fp);
        if revoked {
            self.clear_session_state();
        }
        Ok(revoked)
    }
}

fn parse_host_port(raw: &str) -> Result<(IpAddr, u16), String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host_str, port_str) = rest
            .split_once("]:")
            .ok_or_else(|| "expected [ipv6]:port endpoint".to_owned())?;
        let host: IpAddr = host_str
            .parse()
            .map_err(|_| format!("invalid IPv6 address: {host_str}"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port number: {port_str}"))?;
        return Ok((host, port));
    }
    let (host_str, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "expected host:port endpoint (e.g. 192.168.1.42:39481)".to_owned())?;
    let host: IpAddr = host_str
        .parse()
        .map_err(|_| format!("invalid IP address: {host_str}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port number: {port_str}"))?;
    Ok((host, port))
}

fn default_os_mount_point(volume_label: &str) -> String {
    #[cfg(windows)]
    {
        let _ = volume_label;
        "P:".to_owned()
    }
    #[cfg(not(windows))]
    {
        default_linux_mountpoint(volume_label)
            .to_string_lossy()
            .into_owned()
    }
}

fn probe_os_vfs_driver() -> (bool, &'static str) {
    #[cfg(windows)]
    {
        if gbridge_vfs_win::is_winfsp_installed() {
            (true, "WinFsp + Cloud Files")
        } else if gbridge_vfs_cfapi::is_cfapi_available() {
            (true, "Windows Cloud Files")
        } else {
            (false, "WinFsp")
        }
    }
    #[cfg(target_os = "linux")]
    {
        (std::path::Path::new("/dev/fuse").exists(), "FUSE3")
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (false, "Unsupported")
    }
}

#[cfg(windows)]
fn pick_available_windows_drive_letter(preferred: Option<&str>) -> Result<String, String> {
    if let Some(raw) = preferred.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = gbridge_vfs_win::abi::normalize_drive_letter(raw)?;
        let root = format!("{norm}\\");
        if !std::path::Path::new(&root).exists() {
            return Ok(norm);
        }
    }
    for ch in [
        'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'G', 'M',
    ] {
        let norm = format!("{ch}:");
        let root = format!("{norm}\\");
        if !std::path::Path::new(&root).exists() {
            return Ok(norm);
        }
    }
    Err("Kein freier Windows-Laufwerksbuchstabe (P:–Z:) verfügbar".to_owned())
}
