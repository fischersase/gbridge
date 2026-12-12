#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod clipboard_sync;
mod frameless_window;
mod google_oauth;
mod lan_stream;
mod screenshot_sync;
mod telemetry;
mod theme_sync;
mod updater;
mod win_native_audio_mic;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use clipboard_sync::{
    SharedClipboardHistory, UiTransferNotice, apply_remote_clipboard_to_os, extract_safe_http_url,
    is_permanent_auth_rejection, open_or_reveal_downloaded_file, open_url_in_default_browser,
    spawn_background_automation, upload_local_files_to_phone_downloads, with_os_clipboard,
};
use gbridge_crypto::{OsKeyringStore, PairedPeer, SecretStore};
use gbridge_daemon::{
    AppEntry, ClipboardStatus, ContinueOnItem, DaemonState, DaemonStatus, DiscoveredPhone,
    DoctorReport, DriveStatus, EnhancedModeStatus, EnrollmentTicket, HubSnapshot, IpcServer,
    LanPhoneClient, LanVfsBackend, LivePhoneApp, MirroredNotification, OidcEnrollCredentials,
    PairedPeerSummary, QuickShareStatus, RecentMediaItem, RemoteRelayConfig, SavedLanPhoneSession,
    StreamSessionInfo, TCP_RPC_PORT, TransportMode, UDP_DISCOVERY_PORT, UsbBoostStatus,
    VerifiedGoogleIdentity, VisibilityMode, compute_discovery_oidc_tag_hex,
    configured_google_client_id, configured_google_client_secret, default_ipc_endpoint,
    discover_phones_on_lan, enroll_with_optical_token, is_google_identity_token_fresh,
    lan_bridge::from_hex_32, poll_one_tap_enrollment_with_relay,
    request_one_tap_enrollment_with_relay, run_doctor,
};
use gbridge_qshare::{TransferState, TransportLinkMode};
use gbridge_vfs::{LayoutMode, VfsEngine, VfsEngineConfig};
use lan_stream::{InlineDisplayMode, LanStreamEngine, LanStreamRuntimeHint};
use screenshot_sync::spawn_screenshot_sync_loops;
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Manager, State,
    image::Image as TauriImage,
    ipc::Response as TauriBinaryResponse,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use telemetry::{
    UiFeedbackSubmitInput, UiFeedbackSubmitResult, UiPrivacyConsentStatus, erase_diagnostic_data,
    load_privacy_consent, spawn_opt_in_telemetry_event, submit_user_feedback, to_ui_consent_status,
    update_privacy_consent,
};
use theme_sync::{
    SystemThemePalette, derive_theme_palette, read_os_theme_state, render_smartphone_icon_rgba,
    write_live_app_icon_resource,
};

const SINGLE_INSTANCE_WAKE_PORT: u16 = 42429;
const SINGLE_INSTANCE_WAKE_TOKEN: &[u8] = b"GBRIDGE_SHOW_V2\n";
static WINDOW_POSITIONED_ONCE: AtomicBool = AtomicBool::new(false);

const LAN_SESSION_V2_KEYRING_ACCOUNT: &str = "lan_phone_session_v2";
const GOOGLE_IDENTITY_KEYRING_ACCOUNT: &str = "google_oidc_identity_v2";
const GOOGLE_REFRESH_TOKEN_ACCOUNT: &str = "google_oidc_refresh_token_v1";
const GOOGLE_CLIENT_CONFIG_ACCOUNT: &str = "google_oauth_client_cfg_v2";
const APP_CACHE_KEY_ACCOUNT: &str = "app_catalog_cache_key_v1";
const APP_CACHE_AAD: &[u8] = b"gbridge-app-cache-aes256gcm-v1";

#[cfg(windows)]
const PINNED_WINFSP_MSI_SHA256: &str =
    "36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19";

#[cfg(windows)]
const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

fn configure_hidden_cmd(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
    }
    let _ = cmd;
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

fn default_app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(base).join("gbridge");
        }
        std::env::temp_dir().join("gbridge")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("gbridge");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share/gbridge");
        }
        std::env::temp_dir().join("gbridge")
    }
}

/// Automatically shut down any leftover `v4.0` local Windows Android VM process (`emulator.exe` /
/// `qemu-system-x86_64.exe`) and delete `%LOCALAPPDATA%\gbridge\android-runtime` (~5 GB) on startup
/// so upgrading users reclaim all disk space and RAM with zero manual steps.
fn cleanup_legacy_local_android_vm() {
    let app_data = default_app_data_dir();
    let legacy_runtime = app_data.join("android-runtime");
    let legacy_apk_cache = app_data.join("apk-cache");
    if !legacy_runtime.exists() && !legacy_apk_cache.exists() {
        return;
    }

    #[cfg(windows)]
    {
        for proc_name in ["emulator.exe", "qemu-system-x86_64.exe"] {
            let mut cmd = Command::new("taskkill.exe");
            cmd.args(["/F", "/IM", proc_name]);
            configure_hidden_cmd(&mut cmd);
            let _ = cmd.status();
        }
        std::thread::sleep(Duration::from_millis(350));
    }

    if legacy_runtime.exists() {
        let _ = std::fs::remove_dir_all(&legacy_runtime);
    }
    if legacy_apk_cache.exists() {
        let _ = std::fs::remove_dir_all(&legacy_apk_cache);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredGoogleOAuthConfig {
    client_id: String,
    client_secret: Option<String>,
}

struct LivePhoneRuntime {
    client: Option<Arc<LanPhoneClient>>,
    saved: Option<SavedLanPhoneSession>,
    pending_ticket: Option<EnrollmentTicket>,
    cached_apps: Vec<LivePhoneApp>,
    pinned_packages: Vec<String>,
    google_identity: Option<VerifiedGoogleIdentity>,
    google_oauth_cfg: Option<StoredGoogleOAuthConfig>,
    remote_peer_cache: Vec<DiscoveredPhone>,
}

struct AppState {
    daemon: Arc<DaemonState>,
    live: Arc<Mutex<LivePhoneRuntime>>,
    lan_stream: Arc<LanStreamEngine>,
    clip_history: Arc<SharedClipboardHistory>,
    theme: Arc<Mutex<SystemThemePalette>>,
    placement: Arc<Mutex<win_native_audio_mic::WindowPlacementMemory>>,
    native_audio_mic: Arc<win_native_audio_mic::NativeWinAudioMicController>,
    updater: Arc<updater::UpdaterState>,
    tokio_rt: Arc<tokio::runtime::Runtime>,
}

#[derive(Debug, Clone, Serialize)]
struct UiInlineStreamSessionInfo {
    session_id: String,
    package_name: String,
    app_label: String,
    mode: &'static str,
    display_mode: InlineDisplayMode,
    engine: &'static str,
    width: u32,
    height: u32,
}

#[derive(Debug, Clone, Serialize)]
struct UiAppEntry {
    package_name: String,
    label: String,
    icon_bytes_len: usize,
    icon_data_url: Option<String>,
    pinned: bool,
    last_launched_unix_ms: i64,
    supports_resizable_display: bool,
}

#[derive(Debug, Clone, Serialize)]
struct UiLanPairResult {
    model_name: String,
    host: String,
    phone_id: String,
    drive: DriveStatus,
    drive_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct UiApprovalPromptStatus {
    status: &'static str,
    model_name: String,
    shield_code: String,
    paired: Option<UiLanPairResult>,
}

#[derive(Debug, Clone, Serialize)]
struct UiGoogleAccountStatus {
    signed_in: bool,
    email: Option<String>,
    display_name: Option<String>,
    client_id_configured: bool,
    token_fresh: bool,
}

#[derive(Debug, Clone, Serialize)]
struct UiQuickShareTransferItem {
    transfer_id: String,
    direction: String,
    sender_name: String,
    file_names: Vec<String>,
    total_bytes: u64,
    pin_code: String,
    state: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct UiQuickShareStatus {
    visibility: &'static str,
    windows_official_quick_share_detected: bool,
    coexistence_override_enabled: bool,
    advertising_active: bool,
    transfers: Vec<UiQuickShareTransferItem>,
}

#[derive(Debug, Clone, Serialize)]
struct UiTransportStatus {
    active_mode: &'static str,
    transport_label: &'static str,
    usb_cable_connected: bool,
    throughput_mbps: u32,
    seamless_migrations: u64,
}

fn bundled_winfsp_msi_path() -> Option<PathBuf> {
    exe_dir()
        .map(|d| d.join(r"runtime\winfsp.msi"))
        .filter(|p| p.is_file())
}

fn save_json_secret<T: Serialize>(account: &str, val: &T) {
    let store = OsKeyringStore::default();
    if let Ok(bytes) = serde_json::to_vec(val) {
        let _ = store.set_secret(account, &bytes);
    }
}

fn load_json_secret<T: for<'de> Deserialize<'de>>(account: &str) -> Option<T> {
    let store = OsKeyringStore::default();
    let bytes = store.get_secret(account).ok()??;
    serde_json::from_slice(&bytes).ok()
}

fn delete_secret_account(account: &str) {
    let store = OsKeyringStore::default();
    let _ = store.delete_secret(account);
}

fn legacy_plaintext_cached_apps_path() -> PathBuf {
    default_app_data_dir().join("cached-apps.json")
}

fn cached_apps_disk_path() -> PathBuf {
    default_app_data_dir().join("cached-apps.enc")
}

fn ensure_private_dir(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

fn load_or_create_app_cache_key() -> Option<[u8; 32]> {
    use ring::rand::{SecureRandom, SystemRandom};
    let store = OsKeyringStore::default();
    if let Ok(Some(existing)) = store.get_secret(APP_CACHE_KEY_ACCOUNT)
        && existing.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&existing);
        return Some(out);
    }
    let rng = SystemRandom::new();
    let mut fresh = [0u8; 32];
    rng.fill(&mut fresh).ok()?;
    store.set_secret(APP_CACHE_KEY_ACCOUNT, &fresh).ok()?;
    Some(fresh)
}

/// SEC-08: App catalog cache on disk is encrypted with AES-256-GCM using a 256-bit key stored in
/// the OS Keyring, and any legacy plaintext `cached-apps.json` is immediately purged.
fn load_cached_apps_from_disk() -> Vec<LivePhoneApp> {
    let _ = std::fs::remove_file(legacy_plaintext_cached_apps_path());
    let Ok(blob) = std::fs::read(cached_apps_disk_path()) else {
        return Vec::new();
    };
    if blob.len() <= 12 + 16 {
        return Vec::new();
    }
    let Some(raw_key) = load_or_create_app_cache_key() else {
        return Vec::new();
    };
    let Ok(unbound) = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &raw_key) else {
        return Vec::new();
    };
    let key = ring::aead::LessSafeKey::new(unbound);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&blob[..12]);
    let mut ct = blob[12..].to_vec();
    let Ok(plain) = key.open_in_place(
        ring::aead::Nonce::assume_unique_for_key(iv),
        ring::aead::Aad::from(APP_CACHE_AAD),
        &mut ct,
    ) else {
        let _ = std::fs::remove_file(cached_apps_disk_path());
        return Vec::new();
    };
    serde_json::from_slice(plain).unwrap_or_default()
}

fn save_cached_apps_to_disk(apps: &[LivePhoneApp]) {
    let _ = std::fs::remove_file(legacy_plaintext_cached_apps_path());
    if apps.is_empty() {
        return;
    }
    let Some(raw_key) = load_or_create_app_cache_key() else {
        return;
    };
    let Ok(mut buf) = serde_json::to_vec(apps) else {
        return;
    };
    let rng = ring::rand::SystemRandom::new();
    let mut iv = [0u8; 12];
    if ring::rand::SecureRandom::fill(&rng, &mut iv).is_err() {
        return;
    }
    let Ok(unbound) = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &raw_key) else {
        return;
    };
    let key = ring::aead::LessSafeKey::new(unbound);
    if key
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(iv),
            ring::aead::Aad::from(APP_CACHE_AAD),
            &mut buf,
        )
        .is_err()
    {
        return;
    }
    let path = cached_apps_disk_path();
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent);
    }
    let mut out = Vec::with_capacity(12 + buf.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&buf);
    let _ = std::fs::write(path, out);
}

fn clear_cached_apps_on_disk() {
    let _ = std::fs::remove_file(legacy_plaintext_cached_apps_path());
    let _ = std::fs::remove_file(cached_apps_disk_path());
    delete_secret_account(APP_CACHE_KEY_ACCOUNT);
}

fn purge_invalidated_phone_session(
    daemon: &Arc<DaemonState>,
    live: &Arc<Mutex<LivePhoneRuntime>>,
    lan_stream: &Arc<LanStreamEngine>,
    rt: &tokio::runtime::Handle,
) {
    for peer in daemon.list_paired_peers() {
        let _ = daemon.revoke_peer(&peer.fingerprint_hex);
    }
    lan_stream.stop_session_on(rt, false);
    daemon.detach_vfs_engine();
    daemon.clear_session_state();
    delete_secret_account(LAN_SESSION_V2_KEYRING_ACCOUNT);
    clear_cached_apps_on_disk();
    if let Ok(mut guard) = live.lock() {
        guard.client = None;
        guard.saved = None;
        guard.pending_ticket = None;
        guard.cached_apps.clear();
    }
}

/// Attach a `DirectRoot` (`/storage/emulated/0` — zero synthetic pseudo-folders!) VFS engine to
/// `daemon`, register the pinned `Ed25519` peer, and mount `P:\` ONLY if live phone reachability +
/// `storage_granted == true` are verified.
async fn attach_and_verify_direct_root_session(
    daemon: &Arc<DaemonState>,
    rt_handle: &tokio::runtime::Handle,
    saved: &SavedLanPhoneSession,
    relay_cfg: Option<RemoteRelayConfig>,
) -> Result<
    (
        Arc<LanPhoneClient>,
        Result<DriveStatus, String>,
        Vec<LivePhoneApp>,
    ),
    String,
> {
    let client = Arc::new(LanPhoneClient::from_saved(saved, daemon.identity_arc())?);
    client.set_remote_relay_config(relay_cfg);
    let (info_res, apps_res) = tokio::join!(client.get_info(), client.list_apps());
    if let Err(ref err) = info_res
        && is_permanent_auth_rejection(err)
    {
        delete_secret_account(LAN_SESSION_V2_KEYRING_ACCOUNT);
        return Err(err.clone());
    }
    if let Err(ref err) = apps_res
        && is_permanent_auth_rejection(err)
    {
        delete_secret_account(LAN_SESSION_V2_KEYRING_ACCOUNT);
        return Err(err.clone());
    }

    let vfs_backend = Arc::new(LanVfsBackend::new(Arc::clone(&client)));
    let vfs_cfg = VfsEngineConfig {
        layout_mode: LayoutMode::DirectRoot,
        ..VfsEngineConfig::default()
    };
    let engine = VfsEngine::new(vfs_backend, rt_handle, vfs_cfg);
    daemon.attach_vfs_engine(engine);

    if let Some(pub_bytes) = from_hex_32(&saved.phone_ed25519_pub_hex) {
        daemon
            .trust_store()
            .add_peer(PairedPeer::new(pub_bytes, saved.model_name.clone()));
    }

    let apps = apps_res.unwrap_or_default();

    // Never block App Grid rendering on WinFsp / Explorer drive mounting (~1.5s on Windows):
    // spawn drive mount asynchronously in the background and return immediately!
    let mount_res = match info_res {
        Ok(info) if info.storage_granted => {
            let daemon_for_mount = Arc::clone(daemon);
            let label = saved.model_name.clone();
            let cur_status = daemon.drive_status();
            rt_handle.spawn_blocking(move || {
                let _ = daemon_for_mount.mount_live_phone_drive(None, &label);
            });
            Ok(cur_status)
        }
        Ok(_) => Err("STORAGE_PERMISSION_REQUIRED".to_owned()),
        Err(err) => Err(err),
    };

    Ok((client, mount_res, apps))
}

fn map_qshare_status(src: QuickShareStatus) -> UiQuickShareStatus {
    let visibility = match src.visibility {
        VisibilityMode::Off => "off",
        VisibilityMode::PairedDevicesOnly => "paired_devices_only",
        VisibilityMode::EveryoneFor10Min => "everyone_10_min",
    };
    let advertising_active =
        src.visibility != VisibilityMode::Off && !src.coexistence.deferring_to_official_app;
    let transfers = src
        .transfers
        .into_iter()
        .map(|t| UiQuickShareTransferItem {
            transfer_id: t.transfer_id,
            direction: t.direction,
            sender_name: t.peer_name,
            file_names: t.filenames,
            total_bytes: t.total_bytes,
            pin_code: t.pin_code,
            state: match t.state {
                TransferState::PendingApproval => "pending_approval",
                TransferState::Accepted | TransferState::Completed => "completed",
                TransferState::Declined => "declined",
            },
        })
        .collect();
    UiQuickShareStatus {
        visibility,
        windows_official_quick_share_detected: src.coexistence.official_google_quick_share_detected,
        coexistence_override_enabled: src.coexistence.user_override_builtin,
        advertising_active,
        transfers,
    }
}

fn map_transport_status(src: UsbBoostStatus, live_mode: Option<TransportMode>) -> UiTransportStatus {
    let is_usb = src.active_mode == TransportLinkMode::Usb3Boost;
    let mode = live_mode.unwrap_or(TransportMode::LocalWifi);
    UiTransportStatus {
        active_mode: if is_usb { "usb3_boost" } else { mode.as_str() },
        transport_label: if is_usb { "USB 3.0" } else { mode.label() },
        usb_cable_connected: is_usb,
        throughput_mbps: src.estimated_throughput_mbps,
        seamless_migrations: src.migrations_count,
    }
}

const DEFAULT_REMOTE_CONTROL_PLANE_URL: &str = "https://gbridge.tailc7b22c.ts.net";

fn configured_remote_control_plane_url() -> String {
    std::env::var("GBRIDGE_CONTROL_PLANE_URL")
        .ok()
        .or_else(|| option_env!("GBRIDGE_CONTROL_PLANE_URL").map(str::to_owned))
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| {
            s.starts_with("https://")
                || s.starts_with("http://127.0.0.1:")
                || s.starts_with("http://localhost:")
        })
        .unwrap_or_else(|| DEFAULT_REMOTE_CONTROL_PLANE_URL.to_owned())
}

#[derive(Debug, Deserialize)]
struct RemotePeersEnvelope {
    #[serde(default)]
    peers: Vec<RemotePeerDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemotePeerDto {
    device_id: String,
    #[serde(default)]
    model_name: String,
    ed25519_pub_hex: String,
    #[serde(default)]
    enroll_x25519_pub_hex: Option<String>,
    #[serde(default)]
    stun_endpoint: Option<String>,
    #[serde(default)]
    local_lan_ip: Option<String>,
    #[serde(default = "default_tcp_rpc_port")]
    tcp_port: u16,
    #[serde(default)]
    relay_available: bool,
}

const fn default_tcp_rpc_port() -> u16 {
    TCP_RPC_PORT
}

async fn fetch_remote_peers(base_url: &str, bearer_token: &str) -> Vec<DiscoveredPhone> {
    let tok = bearer_token.trim();
    if tok.is_empty() {
        return Vec::new();
    }
    let Ok(http) = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return Vec::new();
    };
    let url = format!("{}/api/v1/remote/peers", base_url.trim_end_matches('/'));
    let Ok(resp) = http.get(&url).bearer_auth(tok).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(env) = resp.json::<RemotePeersEnvelope>().await else {
        return Vec::new();
    };
    env.peers
        .into_iter()
        .filter(|p| p.device_id.len() == 16 && p.ed25519_pub_hex.len() == 64)
        .map(|p| {
            let clean_id = p.device_id.to_lowercase();
            let host = p
                .local_lan_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "127.0.0.1")
                .map_or_else(|| format!("relay://{clean_id}"), str::to_owned);
            let transport_hint = if p.relay_available {
                TransportMode::EncryptedRelay.as_str().to_owned()
            } else {
                TransportMode::DirectP2p.as_str().to_owned()
            };
            DiscoveredPhone {
                host,
                tcp_port: p.tcp_port,
                device_id: clean_id,
                ed25519_pub_hex: p.ed25519_pub_hex.to_lowercase(),
                model_name: if p.model_name.trim().is_empty() {
                    "Google Pixel".to_owned()
                } else {
                    p.model_name
                },
                enroll_x25519_pub_hex: p.enroll_x25519_pub_hex.map(|s| s.to_lowercase()),
                oidc_tag_hex: None,
                same_google_account: true,
                stun_endpoint: p.stun_endpoint,
                relay_available: p.relay_available,
                transport_hint,
            }
        })
        .collect()
}

fn build_remote_relay_config_for(
    google_id: Option<&VerifiedGoogleIdentity>,
    target_device_id: &str,
    phone_stun_endpoint: Option<String>,
) -> Option<RemoteRelayConfig> {
    let id = google_id?;
    if id.raw_id_token.trim().is_empty() || !is_google_identity_token_fresh(id, None) {
        return None;
    }
    let clean_id = target_device_id.trim().to_lowercase();
    if clean_id.len() != 16 {
        return None;
    }
    Some(RemoteRelayConfig {
        control_plane_url: configured_remote_control_plane_url(),
        bearer_token: id.raw_id_token.clone(),
        target_device_id: clean_id,
        phone_stun_endpoint,
    })
}

async fn finalize_enrolled_session(
    state: &AppState,
    saved: SavedLanPhoneSession,
    relay_cfg: Option<RemoteRelayConfig>,
) -> Result<UiLanPairResult, String> {
    save_json_secret(LAN_SESSION_V2_KEYRING_ACCOUNT, &saved);
    let (client, mount_res, apps) = attach_and_verify_direct_root_session(
        &state.daemon,
        state.tokio_rt.handle(),
        &saved,
        relay_cfg,
    )
    .await?;

    let (drive, drive_error) = match mount_res {
        Ok(d) => (d, None),
        Err(err) => (state.daemon.drive_status(), Some(err)),
    };

    if let Ok(mut guard) = state.live.lock() {
        guard.client = Some(client);
        guard.saved = Some(saved.clone());
        guard.pending_ticket = None;
        if !apps.is_empty() {
            save_cached_apps_to_disk(&apps);
            guard.cached_apps = apps;
        }
    }

    Ok(UiLanPairResult {
        model_name: saved.model_name,
        host: saved.host,
        phone_id: saved.phone_id,
        drive,
        drive_error,
    })
}

#[tauri::command]
async fn daemon_discover_lan_phones(
    state: State<'_, AppState>,
) -> Result<Vec<DiscoveredPhone>, String> {
    let google_id = ensure_fresh_google_identity(&state).await;
    let local_sub = google_id.as_ref().map(|id| id.sub.clone());
    let fresh_token = google_id
        .as_ref()
        .filter(|id| !id.raw_id_token.is_empty() && is_google_identity_token_fresh(id, None))
        .map(|id| id.raw_id_token.clone());

    let lan_fut = tokio::task::spawn_blocking(|| discover_phones_on_lan(Duration::from_millis(650)));
    let remote_fut = async {
        if let Some(tok) = fresh_token.as_deref() {
            let base = configured_remote_control_plane_url();
            fetch_remote_peers(&base, tok).await
        } else {
            Vec::new()
        }
    };
    let (lan_res, remote_peers) = tokio::join!(lan_fut, remote_fut);
    let mut phones = lan_res.unwrap_or_default();

    if let Some(sub) = local_sub {
        for phone in &mut phones {
            if let Some(got_tag) = phone.oidc_tag_hex.as_deref()
                && let Some(phone_pub) = from_hex_32(&phone.ed25519_pub_hex)
            {
                let expected = compute_discovery_oidc_tag_hex(&sub, &phone_pub);
                phone.same_google_account = got_tag.eq_ignore_ascii_case(&expected);
            }
        }
    }

    // Merge remote same-account peers (Local Wi-Fi stays Priority 1 when phone is in the same LAN!)
    for rp in &remote_peers {
        if let Some(existing) = phones
            .iter_mut()
            .find(|p| p.ed25519_pub_hex.eq_ignore_ascii_case(&rp.ed25519_pub_hex))
        {
            existing.same_google_account = true;
            existing.relay_available = rp.relay_available;
            if existing.stun_endpoint.is_none() {
                existing.stun_endpoint.clone_from(&rp.stun_endpoint);
            }
            if existing.enroll_x25519_pub_hex.is_none() {
                existing
                    .enroll_x25519_pub_hex
                    .clone_from(&rp.enroll_x25519_pub_hex);
            }
        } else {
            phones.push(rp.clone());
        }
    }

    if let Ok(mut g) = state.live.lock() {
        g.remote_peer_cache = remote_peers;
    }

    phones.sort_by_key(|a| {
        (
            std::cmp::Reverse(a.same_google_account),
            a.host.starts_with("relay://"),
        )
    });
    Ok(phones)
}

fn resolve_active_google_oauth_client(
    stored_cfg: Option<&StoredGoogleOAuthConfig>,
) -> Option<(String, Option<String>)> {
    if let Some(baked_cid) = configured_google_client_id(None) {
        return Some((baked_cid, configured_google_client_secret(None)));
    }
    let cid = configured_google_client_id(stored_cfg.map(|c| c.client_id.as_str()))?;
    let csec = configured_google_client_secret(stored_cfg.and_then(|c| c.client_secret.as_deref()));
    Some((cid, csec))
}

async fn ensure_fresh_google_identity(state: &AppState) -> Option<VerifiedGoogleIdentity> {
    let (existing, stored_cfg) = {
        let g = state.live.lock().ok()?;
        (g.google_identity.clone()?, g.google_oauth_cfg.clone())
    };
    if !existing.raw_id_token.is_empty() && is_google_identity_token_fresh(&existing, None) {
        return Some(existing);
    }

    // Attempt silent ~120ms OAuth 2.0 refresh_token renewal (0 browser windows, 0 user clicks!)
    if let Some(rtok) = load_json_secret::<String>(GOOGLE_REFRESH_TOKEN_ACCOUNT)
        && let Some((cid, csec)) = resolve_active_google_oauth_client(stored_cfg.as_ref())
        && let Ok(refreshed) =
            google_oauth::silently_refresh_google_id_token(&cid, csec.as_deref(), &rtok, &existing)
                .await
    {
        save_json_secret(GOOGLE_IDENTITY_KEYRING_ACCOUNT, &refreshed);
        if let Ok(mut g) = state.live.lock() {
            g.google_identity = Some(refreshed.clone());
        }
        return Some(refreshed);
    }

    // SEC-08: If refresh failed or no refresh_token is stored yet, scrub expired raw_id_token bytes
    if let Ok(mut g) = state.live.lock()
        && let Some(ref mut id) = g.google_identity
        && !is_google_identity_token_fresh(id, None)
        && !id.raw_id_token.is_empty()
    {
        id.raw_id_token.clear();
        save_json_secret(GOOGLE_IDENTITY_KEYRING_ACCOUNT, id);
    }
    state
        .live
        .lock()
        .ok()
        .and_then(|g| g.google_identity.clone())
}

#[tauri::command]
async fn daemon_request_phone_approval(
    state: State<'_, AppState>,
    host: String,
    ed25519_pub_hex: Option<String>,
    enroll_x25519_pub_hex: Option<String>,
) -> Result<UiApprovalPromptStatus, String> {
    let google_id_opt = ensure_fresh_google_identity(&state)
        .await
        .filter(|id| !id.raw_id_token.is_empty() && is_google_identity_token_fresh(id, None));
    let oidc_creds = google_id_opt.as_ref().map(|id| OidcEnrollCredentials {
        raw_id_token: id.raw_id_token.as_str(),
        email: id.email.as_str(),
        phone_enroll_x25519_pub_hex: enroll_x25519_pub_hex.as_deref(),
    });
    let cached_remote = state.live.lock().ok().and_then(|g| {
        if let Some(pub_h) = ed25519_pub_hex.as_deref() {
            g.remote_peer_cache
                .iter()
                .find(|p| p.ed25519_pub_hex.eq_ignore_ascii_case(pub_h))
                .cloned()
        } else if let Some(dev_id) = host.trim().strip_prefix("relay://") {
            g.remote_peer_cache
                .iter()
                .find(|p| p.device_id.eq_ignore_ascii_case(dev_id))
                .cloned()
        } else {
            None
        }
    });
    let target_dev_id = cached_remote
        .as_ref()
        .map(|p| p.device_id.clone())
        .or_else(|| host.trim().strip_prefix("relay://").map(str::to_lowercase));
    let relay_cfg = target_dev_id.as_deref().and_then(|dev_id| {
        build_remote_relay_config_for(
            google_id_opt.as_ref(),
            dev_id,
            cached_remote.as_ref().and_then(|p| p.stun_endpoint.clone()),
        )
    });
    let identity = state.daemon.identity_arc();
    let ticket = request_one_tap_enrollment_with_relay(
        &host,
        TCP_RPC_PORT,
        UDP_DISCOVERY_PORT,
        ed25519_pub_hex.as_deref(),
        &identity,
        "gbridge Desktop",
        oidc_creds,
        relay_cfg.as_ref(),
    )
    .await?;

    if let Some(approved) = ticket.immediately_approved.clone() {
        let post_relay = build_remote_relay_config_for(
            google_id_opt.as_ref(),
            &approved.phone_id,
            cached_remote.as_ref().and_then(|p| p.stun_endpoint.clone()),
        );
        let paired = finalize_enrolled_session(&state, approved, post_relay).await?;
        return Ok(UiApprovalPromptStatus {
            status: "approved",
            model_name: paired.model_name.clone(),
            shield_code: ticket.shield_code,
            paired: Some(paired),
        });
    }

    let model_name = ticket.model_name.clone();
    let shield_code = ticket.shield_code.clone();
    if let Ok(mut g) = state.live.lock() {
        g.pending_ticket = Some(ticket);
    }

    Ok(UiApprovalPromptStatus {
        status: "pending_approval",
        model_name,
        shield_code,
        paired: None,
    })
}

#[tauri::command]
async fn daemon_poll_phone_approval(
    state: State<'_, AppState>,
) -> Result<UiApprovalPromptStatus, String> {
    let ticket = state
        .live
        .lock()
        .ok()
        .and_then(|g| g.pending_ticket.clone())
        .ok_or_else(|| "Keine aktive Verbindungsanfrage.".to_owned())?;

    let google_id_opt = ensure_fresh_google_identity(&state)
        .await
        .filter(|id| !id.raw_id_token.is_empty() && is_google_identity_token_fresh(id, None));
    let relay_cfg =
        build_remote_relay_config_for(google_id_opt.as_ref(), &ticket.phone_id, None);
    let identity = state.daemon.identity_arc();
    match poll_one_tap_enrollment_with_relay(&ticket, &identity, relay_cfg.as_ref()).await? {
        Some(saved) => {
            let paired = finalize_enrolled_session(&state, saved, relay_cfg).await?;
            Ok(UiApprovalPromptStatus {
                status: "approved",
                model_name: paired.model_name.clone(),
                shield_code: ticket.shield_code,
                paired: Some(paired),
            })
        }
        None => Ok(UiApprovalPromptStatus {
            status: "pending_approval",
            model_name: ticket.model_name,
            shield_code: ticket.shield_code,
            paired: None,
        }),
    }
}

#[tauri::command]
async fn daemon_enroll_qr_token(
    state: State<'_, AppState>,
    qr_uri: String,
) -> Result<UiLanPairResult, String> {
    let trimmed = qr_uri.trim();
    let query = trimmed.split_once('?').map_or(trimmed, |(_, q)| q);
    let mut host = String::new();
    let mut port = TCP_RPC_PORT;
    let mut pub_hex = String::new();
    let mut tok_hex = String::new();
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            match k {
                "host" => host = v.to_owned(),
                "port" => port = v.parse().unwrap_or(TCP_RPC_PORT),
                "pub" => pub_hex = v.to_owned(),
                "tok" => tok_hex = v.to_owned(),
                _ => {}
            }
        }
    }
    if host.is_empty() || pub_hex.len() != 64 || tok_hex.len() != 64 {
        return Err(
            "Ungültiger Kopplungscode. Bitte direkt aus der Pixel-App kopieren.".to_owned(),
        );
    }
    let identity = state.daemon.identity_arc();
    let saved =
        enroll_with_optical_token(&host, port, &pub_hex, &tok_hex, &identity, "Windows 11 PC")
            .await?;
    let google_id_opt = ensure_fresh_google_identity(&state)
        .await
        .filter(|id| !id.raw_id_token.is_empty() && is_google_identity_token_fresh(id, None));
    let relay_cfg =
        build_remote_relay_config_for(google_id_opt.as_ref(), &saved.phone_id, None);
    finalize_enrolled_session(&state, saved, relay_cfg).await
}

#[tauri::command]
async fn daemon_get_google_account(
    state: State<'_, AppState>,
) -> Result<UiGoogleAccountStatus, String> {
    let id_opt = ensure_fresh_google_identity(&state).await;
    let cfg_opt = state
        .live
        .lock()
        .ok()
        .and_then(|g| g.google_oauth_cfg.clone());
    let has_cid = configured_google_client_id(None)
        .or_else(|| configured_google_client_id(cfg_opt.as_ref().map(|c| c.client_id.as_str())))
        .is_some();
    let fresh = id_opt
        .as_ref()
        .is_some_and(|id| !id.raw_id_token.is_empty() && is_google_identity_token_fresh(id, None));
    Ok(UiGoogleAccountStatus {
        signed_in: id_opt.is_some(),
        email: id_opt.as_ref().map(|i| i.email.clone()),
        display_name: id_opt.and_then(|i| i.display_name),
        client_id_configured: has_cid,
        token_fresh: fresh,
    })
}

#[tauri::command]
fn daemon_sign_out_google(state: State<'_, AppState>) -> UiGoogleAccountStatus {
    delete_secret_account(GOOGLE_IDENTITY_KEYRING_ACCOUNT);
    delete_secret_account(GOOGLE_REFRESH_TOKEN_ACCOUNT);
    let has_cid = if let Ok(mut guard) = state.live.lock() {
        guard.google_identity = None;
        configured_google_client_id(None)
            .or_else(|| {
                configured_google_client_id(
                    guard
                        .google_oauth_cfg
                        .as_ref()
                        .map(|c| c.client_id.as_str()),
                )
            })
            .is_some()
    } else {
        configured_google_client_id(None).is_some()
    };
    UiGoogleAccountStatus {
        signed_in: false,
        email: None,
        display_name: None,
        client_id_configured: has_cid,
        token_fresh: false,
    }
}

#[tauri::command]
async fn daemon_sign_in_with_google(
    state: State<'_, AppState>,
    custom_client_id: Option<String>,
    custom_client_secret: Option<String>,
) -> Result<UiGoogleAccountStatus, String> {
    let explicit_cid = custom_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_csec = custom_client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(cid) = explicit_cid {
        let cfg = StoredGoogleOAuthConfig {
            client_id: cid.to_owned(),
            client_secret: explicit_csec.map(str::to_owned),
        };
        save_json_secret(GOOGLE_CLIENT_CONFIG_ACCOUNT, &cfg);
        if let Ok(mut g) = state.live.lock() {
            g.google_oauth_cfg = Some(cfg);
        }
    }

    let (stored_cfg, existing_email_hint) = state
        .live
        .lock()
        .ok()
        .map(|g| {
            (
                g.google_oauth_cfg.clone(),
                g.google_identity.as_ref().map(|i| i.email.clone()),
            )
        })
        .unwrap_or((None, None));

    // Always prefer the official baked-in `gbridge` publisher Desktop OAuth client unless an
    // explicit custom override was passed in this call.
    let (cid, csec) = if explicit_cid.is_some() {
        let c = configured_google_client_id(explicit_cid)
            .ok_or_else(|| "GOOGLE_CLIENT_ID_NOT_CONFIGURED".to_owned())?;
        let s = configured_google_client_secret(explicit_csec);
        (c, s)
    } else if let Some(baked_cid) = configured_google_client_id(None) {
        (baked_cid, configured_google_client_secret(None))
    } else {
        let c = configured_google_client_id(stored_cfg.as_ref().map(|c| c.client_id.as_str()))
            .ok_or_else(|| "GOOGLE_CLIENT_ID_NOT_CONFIGURED".to_owned())?;
        let s = configured_google_client_secret(
            stored_cfg.as_ref().and_then(|c| c.client_secret.as_deref()),
        );
        (c, s)
    };

    let pub_key = *state.daemon.identity_arc().public_key();
    let login_out = google_oauth::run_google_browser_login(
        &cid,
        csec.as_deref(),
        &pub_key,
        existing_email_hint.as_deref(),
    )
    .await?;
    let verified = login_out.identity;
    if let Some(ref rtok) = login_out.refresh_token {
        save_json_secret(GOOGLE_REFRESH_TOKEN_ACCOUNT, rtok);
    }
    save_json_secret(GOOGLE_IDENTITY_KEYRING_ACCOUNT, &verified);
    if let Ok(mut g) = state.live.lock() {
        g.google_identity = Some(verified.clone());
    }

    Ok(UiGoogleAccountStatus {
        signed_in: true,
        email: Some(verified.email),
        display_name: verified.display_name,
        client_id_configured: true,
        token_fresh: true,
    })
}

#[tauri::command]
fn daemon_hide_popover(app: AppHandle, state: State<'_, AppState>) {
    state.native_audio_mic.stop_mic_dictation();
    state
        .lan_stream
        .stop_session_on(state.tokio_rt.handle(), true);
    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_to_monitor(&w, false, Some(&state.placement));
        let _ = w.minimize();
    }
}

#[tauri::command]
fn daemon_start_window_drag(app: AppHandle, state: State<'_, AppState>) {
    if state.placement.lock().is_ok_and(|g| g.is_true_fullscreen()) {
        return;
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.start_dragging();
    }
}

#[tauri::command]
fn daemon_minimize_window(app: AppHandle, state: State<'_, AppState>) {
    state.native_audio_mic.stop_mic_dictation();
    state
        .lan_stream
        .stop_session_on(state.tokio_rt.handle(), true);
    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_to_monitor(&w, false, Some(&state.placement));
        let _ = w.minimize();
    }
}

#[tauri::command]
async fn daemon_close_window(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.native_audio_mic.stop_mic_dictation();
    state.lan_stream.stop_session_async(true).await;
    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_to_monitor(&w, false, Some(&state.placement));
        let _ = w.hide();
    }
    Ok(())
}

#[tauri::command]
async fn daemon_lock_phone(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    state.native_audio_mic.stop_mic_dictation();
    state.lan_stream.stop_session_async(false).await;
    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_to_monitor(&w, false, Some(&state.placement));
    }
    let client = state.live.lock().ok().and_then(|g| g.client.clone());
    if let Some(c) = client {
        return c.lock_phone().await;
    }
    Ok(false)
}

#[tauri::command]
fn daemon_set_window_orientation(app: AppHandle, state: State<'_, AppState>, landscape: bool) {
    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_to_monitor(&w, landscape, Some(&state.placement));
    }
}

#[tauri::command]
fn daemon_get_system_theme(state: State<'_, AppState>) -> SystemThemePalette {
    state.theme.lock().map(|g| g.clone()).unwrap_or_default()
}

#[tauri::command]
fn daemon_get_status(state: State<'_, AppState>) -> DaemonStatus {
    let mut st = state.daemon.status();
    if st.paired_peers.is_empty()
        && let Ok(guard) = state.live.lock()
        && let Some(saved) = &guard.saved
    {
        st.paired_peers.push(PairedPeerSummary {
            device_id: saved.phone_id.clone(),
            fingerprint_hex: saved.phone_ed25519_pub_hex.clone(),
            display_name: saved.model_name.clone(),
        });
    }
    st
}

#[tauri::command]
fn daemon_run_doctor() -> DoctorReport {
    run_doctor()
}

#[tauri::command]
async fn daemon_revoke_peer(
    state: State<'_, AppState>,
    fingerprint_hex: String,
) -> Result<bool, String> {
    let _ = state.daemon.revoke_peer(&fingerprint_hex);
    for peer in state.daemon.list_paired_peers() {
        let _ = state.daemon.revoke_peer(&peer.fingerprint_hex);
    }
    state.lan_stream.stop_session_async(false).await;
    state.daemon.detach_vfs_engine();
    state.daemon.clear_session_state();
    delete_secret_account(LAN_SESSION_V2_KEYRING_ACCOUNT);
    clear_cached_apps_on_disk();
    if let Ok(mut guard) = state.live.lock() {
        guard.client = None;
        guard.saved = None;
        guard.pending_ticket = None;
        guard.cached_apps.clear();
    }
    Ok(true)
}

#[tauri::command]
fn daemon_get_drive_status(state: State<'_, AppState>) -> DriveStatus {
    let mut st = state.daemon.drive_status();
    if let Ok(guard) = state.live.lock()
        && let Some(saved) = &guard.saved
    {
        st.volume_label.clone_from(&saved.model_name);
    }
    st
}

#[tauri::command]
async fn daemon_open_drive_in_explorer(state: State<'_, AppState>) -> Result<DriveStatus, String> {
    let current = state.daemon.drive_status();
    let mounted = if current.mounted {
        current
    } else {
        let (client_opt, label) = {
            let Ok(g) = state.live.lock() else {
                return Err("NO_PHONE_CONNECTED".to_owned());
            };
            (
                g.client.clone(),
                g.saved
                    .as_ref()
                    .map_or_else(|| "Google Pixel".to_owned(), |s| s.model_name.clone()),
            )
        };
        let Some(client) = client_opt else {
            return Err("NO_PHONE_CONNECTED".to_owned());
        };
        let info = match client.get_info().await {
            Ok(i) => i,
            Err(err) => {
                if is_permanent_auth_rejection(&err) {
                    purge_invalidated_phone_session(
                        &state.daemon,
                        &state.live,
                        &state.lan_stream,
                        state.tokio_rt.handle(),
                    );
                }
                return Err(err);
            }
        };
        if !info.storage_granted {
            return Err("STORAGE_PERMISSION_REQUIRED".to_owned());
        }
        let daemon_for_mount = Arc::clone(&state.daemon);
        tokio::task::spawn_blocking(move || daemon_for_mount.mount_live_phone_drive(None, &label))
            .await
            .map_err(|e| e.to_string())??
    };

    #[cfg(windows)]
    {
        let target = format!("{}\\", mounted.mount_point.trim_end_matches('\\'));
        let _ = Command::new("explorer.exe").arg(target).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(&mounted.mount_point).spawn();
    }

    Ok(mounted)
}

#[tauri::command]
async fn daemon_install_winfsp(state: State<'_, AppState>) -> Result<DriveStatus, String> {
    #[cfg(windows)]
    {
        let msi = bundled_winfsp_msi_path().ok_or_else(|| {
            "WinFsp-Treiberpaket nicht gefunden. Bitte führe gbridge-Setup.exe erneut aus."
                .to_owned()
        })?;
        // SEC-09: Cryptographically verify pinned SHA-256 of winfsp.msi BEFORE UAC elevation
        // (`RunAs`) and stage verified bytes to prevent TOCTOU tampering!
        let msi_bytes = std::fs::read(&msi)
            .map_err(|e| format!("WinFsp-Paket konnte nicht gelesen werden: {e}"))?;
        let actual_sha = gbridge_daemon::lan_bridge::to_hex(
            ring::digest::digest(&ring::digest::SHA256, &msi_bytes).as_ref(),
        );
        if !actual_sha.eq_ignore_ascii_case(PINNED_WINFSP_MSI_SHA256) {
            return Err(
                "Sicherheitsprüfung fehlgeschlagen: SHA-256-Signatur von winfsp.msi stimmt nicht überein (Installation blockiert)."
                    .to_owned(),
            );
        }
        let install_res = tokio::task::spawn_blocking(move || -> std::io::Result<std::process::ExitStatus> {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            let staged_path = std::env::temp_dir().join(format!(
                "gbridge-verified-winfsp-{}.msi",
                std::process::id()
            ));
            {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .share_mode(0)
                    .open(&staged_path)?;
                f.write_all(&msi_bytes)?;
                f.sync_all()?;
            }
            // Hold a read-only handle with FILE_SHARE_READ (0 write share!) while msiexec runs so
            // no process can mutate the staged MSI between verification and installation!
            let _read_lock = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&staged_path)?;

            let escaped = staged_path.to_string_lossy().replace('\'', "''");
            let ps_script = format!(
                "$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i', '{escaped}', '/passive', '/norestart' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
            );
            let mut cmd = Command::new("powershell.exe");
            cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_script]);
            configure_hidden_cmd(&mut cmd);
            let status = cmd.status();
            drop(_read_lock);
            let _ = std::fs::remove_file(&staged_path);
            status
        })
        .await
        .map_err(|err| err.to_string())?
        .map_err(|err| format!("WinFsp-Installer konnte nicht gestartet werden: {err}"))?;

        if !install_res.success() {
            return Err(
                "Bitte bestätige den Windows-Administrator-Dialog mit 'Ja', um das Pixel-Laufwerk zu aktivieren.".to_owned(),
            );
        }
    }
    daemon_open_drive_in_explorer(state).await
}

#[tauri::command]
fn daemon_unmount_drive(state: State<'_, AppState>) -> DriveStatus {
    state.daemon.unmount_drive()
}

#[tauri::command]
async fn daemon_list_recent_media(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> Result<Vec<RecentMediaItem>, String> {
    state
        .daemon
        .list_recent_media(limit.unwrap_or(12))
        .await
        .or_else(|_| Ok(Vec::new()))
}

#[tauri::command]
async fn daemon_get_hub_snapshot(state: State<'_, AppState>) -> Result<HubSnapshot, String> {
    let client = state.live.lock().ok().and_then(|g| g.client.clone());
    let mut snap = state.daemon.hub_snapshot();
    if let Some(c) = client {
        match c.get_info().await {
            Ok(info) => {
                snap.battery = Some(gbridge_hub::BatteryTelemetry {
                    percent: info.battery_percent.min(100),
                    charging: info.charging,
                    power_save_mode: false,
                    observed_unix_ms: 0,
                });
                snap.network = Some(gbridge_hub::NetworkTelemetry {
                    kind: gbridge_hub::NetworkKindDto::Wifi,
                    signal_bars: 4,
                    transport_label: info.network_label,
                    link_speed_mbps: 866,
                    usb_connected: false,
                });
                snap.dnd_enabled = info.dnd_enabled;
            }
            Err(err) if is_permanent_auth_rejection(&err) => {
                purge_invalidated_phone_session(
                    &state.daemon,
                    &state.live,
                    &state.lan_stream,
                    state.tokio_rt.handle(),
                );
            }
            Err(_) => {}
        }
    }
    Ok(snap)
}

#[tauri::command]
async fn daemon_set_ring_phone(
    state: State<'_, AppState>,
    active: bool,
) -> Result<HubSnapshot, String> {
    let client = state.live.lock().ok().and_then(|g| g.client.clone());
    if let Some(c) = client {
        let _ = c.set_ring(active).await;
    }
    Ok(state.daemon.set_ring_phone(active, None))
}

#[tauri::command]
async fn daemon_set_dnd_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<HubSnapshot, String> {
    let client = state.live.lock().ok().and_then(|g| g.client.clone());
    if let Some(c) = client {
        let _ = c.set_dnd(enabled).await;
    }
    Ok(state.daemon.set_dnd_enabled(enabled))
}

#[tauri::command]
fn daemon_get_clipboard_status(state: State<'_, AppState>) -> ClipboardStatus {
    state.daemon.clipboard_status()
}

#[tauri::command]
fn daemon_list_notifications(state: State<'_, AppState>) -> Vec<MirroredNotification> {
    state.daemon.list_notifications()
}

#[tauri::command]
fn daemon_get_enhanced_mode_status(state: State<'_, AppState>) -> EnhancedModeStatus {
    let mut st = state.daemon.enhanced_mode_status();
    if state.lan_stream.active_session_summary().is_some() {
        st.state = gbridge_hub::EnhancedModeState::Active;
    }
    st.clipboard_auto_sync_available = true;
    st
}

#[tauri::command]
async fn daemon_list_apps(
    state: State<'_, AppState>,
    query: Option<String>,
    force_refresh: Option<bool>,
) -> Result<Vec<UiAppEntry>, String> {
    let (client, mut cached, pinned) = {
        let Ok(guard) = state.live.lock() else {
            return Ok(Vec::new());
        };
        (
            guard.client.clone(),
            guard.cached_apps.clone(),
            guard.pinned_packages.clone(),
        )
    };

    if let Some(c) = client
        && (cached.is_empty() || force_refresh == Some(true))
    {
        match c.list_apps().await {
            Ok(fresh) => {
                if !fresh.is_empty() {
                    save_cached_apps_to_disk(&fresh);
                    cached.clone_from(&fresh);
                    if let Ok(mut guard) = state.live.lock() {
                        guard.cached_apps = fresh;
                    }
                }
            }
            Err(err) if is_permanent_auth_rejection(&err) => {
                purge_invalidated_phone_session(
                    &state.daemon,
                    &state.live,
                    &state.lan_stream,
                    state.tokio_rt.handle(),
                );
                return Ok(Vec::new());
            }
            Err(_) => {}
        }
    }

    if !cached.is_empty() {
        let q = query.unwrap_or_default().trim().to_lowercase();
        let mut items: Vec<UiAppEntry> = cached
            .into_iter()
            .filter(|a| {
                q.is_empty()
                    || a.label.to_lowercase().contains(&q)
                    || a.package_name.to_lowercase().contains(&q)
            })
            .map(|a| {
                let is_pinned = pinned.iter().any(|p| p == &a.package_name);
                UiAppEntry {
                    package_name: a.package_name,
                    label: a.label,
                    icon_bytes_len: a.icon_data_url.as_ref().map_or(0, String::len),
                    icon_data_url: a.icon_data_url,
                    pinned: is_pinned,
                    last_launched_unix_ms: 0,
                    supports_resizable_display: true,
                }
            })
            .collect();
        items.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
        });
        return Ok(items);
    }

    let fallback: Vec<AppEntry> = state.daemon.list_apps(query.as_deref().unwrap_or(""));
    Ok(fallback
        .into_iter()
        .map(|a| UiAppEntry {
            package_name: a.package_name,
            label: a.label,
            icon_bytes_len: a.icon_bytes_len,
            icon_data_url: None,
            pinned: a.pinned,
            last_launched_unix_ms: a.last_launched_unix_ms,
            supports_resizable_display: a.supports_resizable_display,
        })
        .collect())
}

#[tauri::command]
async fn daemon_set_app_pinned(
    state: State<'_, AppState>,
    package_name: String,
    pinned: bool,
) -> Result<Vec<UiAppEntry>, String> {
    if let Ok(mut guard) = state.live.lock() {
        guard.pinned_packages.retain(|p| p != &package_name);
        if pinned {
            guard.pinned_packages.push(package_name.clone());
        }
    }
    let _ = state.daemon.set_app_pinned(&package_name, pinned);
    daemon_list_apps(state, None, Some(false)).await
}

#[tauri::command]
async fn daemon_launch_app(
    app: AppHandle,
    state: State<'_, AppState>,
    package_name: String,
    app_label: Option<String>,
) -> Result<UiInlineStreamSessionInfo, String> {
    let client = state
        .live
        .lock()
        .ok()
        .and_then(|g| g.client.clone())
        .ok_or_else(|| "NO_PHONE_CONNECTED".to_owned())?;
    let label = app_label.unwrap_or_else(|| package_name.clone());

    let inline = match state
        .lan_stream
        .start_app_session(client, &package_name, &label)
        .await
    {
        Ok(info) => info,
        Err(err) => {
            if is_permanent_auth_rejection(&err) {
                purge_invalidated_phone_session(
                    &state.daemon,
                    &state.live,
                    &state.lan_stream,
                    state.tokio_rt.handle(),
                );
            }
            return Err(err);
        }
    };

    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_for_stream(&w, inline.width, inline.height, Some(&state.placement));
    }
    let _ = state
        .daemon
        .launch_app(&package_name, Some(&label), None, None, None);

    Ok(UiInlineStreamSessionInfo {
        session_id: inline.session_id,
        package_name: inline.package_name,
        app_label: inline.app_label,
        mode: "app_window",
        display_mode: inline.display_mode,
        engine: "lan_single_window",
        width: inline.width,
        height: inline.height,
    })
}

#[tauri::command]
fn daemon_get_stream_runtime_hint(state: State<'_, AppState>) -> LanStreamRuntimeHint {
    state.lan_stream.runtime_hint()
}

#[tauri::command]
async fn daemon_stop_inline_stream(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    state.native_audio_mic.stop_mic_dictation();
    state.lan_stream.stop_session_async(true).await;
    if let Some(w) = app.get_webview_window("main") {
        fit_pixel_window_to_monitor(&w, false, Some(&state.placement));
    }
    Ok(())
}

#[tauri::command]
async fn daemon_pull_video_packets(
    state: State<'_, AppState>,
    session_id: String,
    after_seq: u64,
) -> Result<TauriBinaryResponse, String> {
    let bytes = state
        .lan_stream
        .pull_video_batch(&session_id, after_seq)
        .await?;
    Ok(TauriBinaryResponse::new(bytes))
}

#[tauri::command]
async fn daemon_stream_touch(
    state: State<'_, AppState>,
    action: u8,
    x: i32,
    y: i32,
    width: u16,
    height: u16,
    buttons: i32,
) -> Result<(), String> {
    let _ = buttons;
    state
        .lan_stream
        .send_touch(action, x, y, width, height)
        .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn daemon_stream_drag(
    state: State<'_, AppState>,
    start_x: i32,
    start_y: i32,
    end_x: i32,
    end_y: i32,
    width: u16,
    height: u16,
    duration_ms: u64,
) -> Result<(), String> {
    state
        .lan_stream
        .send_drag(start_x, start_y, end_x, end_y, width, height, duration_ms)
        .await
}

#[tauri::command]
async fn daemon_stream_scroll(
    state: State<'_, AppState>,
    x: i32,
    y: i32,
    width: u16,
    height: u16,
    hscroll: f32,
    vscroll: f32,
) -> Result<(), String> {
    state
        .lan_stream
        .send_scroll(x, y, width, height, hscroll, vscroll)
        .await
}

#[tauri::command]
async fn daemon_stream_key(
    state: State<'_, AppState>,
    action: u8,
    keycode: i32,
    meta_state: i32,
) -> Result<(), String> {
    let _ = meta_state;
    state.lan_stream.send_key(action, keycode).await
}

#[tauri::command]
async fn daemon_stream_text(state: State<'_, AppState>, text: String) -> Result<(), String> {
    state.lan_stream.send_text(&text).await
}

#[tauri::command]
async fn daemon_stream_clipboard_paste(
    state: State<'_, AppState>,
    fallback_text: Option<String>,
) -> Result<bool, String> {
    let os_text = tokio::task::spawn_blocking(|| with_os_clipboard(|cb| cb.get_text().ok()))
        .await
        .ok()
        .flatten();

    let text = os_text
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_text.filter(|s| !s.is_empty()));
    let Some(val) = text else {
        return Ok(false);
    };
    let sha = SharedClipboardHistory::sha256_hex(val.as_bytes());
    state.clip_history.commit(&sha);
    state.lan_stream.paste_text(&val).await
}

#[tauri::command]
async fn daemon_stream_nav(state: State<'_, AppState>, nav_action: String) -> Result<(), String> {
    state.lan_stream.send_nav(&nav_action).await
}

#[tauri::command]
async fn daemon_stream_copy_at(
    state: State<'_, AppState>,
    x: i32,
    y: i32,
    width: u16,
    height: u16,
    cut: bool,
) -> Result<Option<String>, String> {
    let copied = state
        .lan_stream
        .copy_text_at(x, y, width, height, cut)
        .await?;
    if let Some(ref text) = copied
        && !text.is_empty()
    {
        let maybe_url = extract_safe_http_url(text);
        let hist = Arc::clone(&state.clip_history);
        let to_os = text.clone();
        let _ = tokio::task::spawn_blocking(move || {
            apply_remote_clipboard_to_os(&hist, to_os);
        })
        .await;
        if let Some(url) = maybe_url {
            state
                .clip_history
                .record_notice("copied_url", url.clone(), Some(url), None);
        }
    }
    Ok(copied)
}

#[tauri::command]
fn daemon_get_latest_transfer_notice(state: State<'_, AppState>) -> Option<UiTransferNotice> {
    state.clip_history.latest_notice()
}

#[tauri::command]
fn daemon_set_stream_dimensions(
    app: AppHandle,
    state: State<'_, AppState>,
    width: u32,
    height: u32,
) {
    if width >= 120
        && height >= 120
        && let Some(w) = app.get_webview_window("main")
    {
        fit_pixel_window_for_stream(&w, width, height, Some(&state.placement));
    }
}

#[tauri::command]
fn daemon_set_true_fullscreen(
    app: AppHandle,
    state: State<'_, AppState>,
    fullscreen: bool,
    width: Option<u32>,
    height: Option<u32>,
) -> Result<bool, String> {
    use win_native_audio_mic::FullscreenTransition;

    let Some(w) = app.get_webview_window("main") else {
        return Ok(false);
    };
    let cur_pos = w.outer_position().ok().map(|p| (p.x, p.y));
    let transition = state
        .placement
        .lock()
        .map_err(|_| "PLACEMENT_LOCK_ERR".to_owned())?
        .on_set_true_fullscreen(fullscreen, cur_pos);

    match transition {
        FullscreenTransition::NoOp(active) => Ok(active),
        FullscreenTransition::EnterFullscreen => {
            let _ = w.set_fullscreen(true);
            frameless_window::enforce_frameless_window(&w, true);
            Ok(true)
        }
        FullscreenTransition::ExitToFloatingLandscape => {
            let _ = w.set_fullscreen(false);
            frameless_window::enforce_frameless_window(&w, false);
            let vw = width.unwrap_or(1280).max(240);
            let vh = height.unwrap_or(576).max(240);
            let (lw, lh) = if vw > vh { (vw, vh) } else { (vh, vw) };
            let (target_w, target_h) = compute_stream_logical_window_size(&w, lw, lh);
            let _ = w.set_size(tauri::LogicalSize::new(target_w, target_h));
            keep_window_within_monitor_bounds_for_size(&w, Some((target_w, target_h)));
            Ok(false)
        }
        FullscreenTransition::ExitToPortrait(restore_pos) => {
            let _ = w.set_fullscreen(false);
            frameless_window::enforce_frameless_window(&w, false);
            let (target_w, target_h) = if let (Some(vw), Some(vh)) = (width, height)
                && vw >= 120
                && vh >= 120
            {
                let (pw, ph) = if vw <= vh { (vw, vh) } else { (vh, vw) };
                compute_stream_logical_window_size(&w, pw, ph)
            } else {
                compute_launcher_logical_window_size(&w, false)
            };
            let _ = w.set_size(tauri::LogicalSize::new(target_w, target_h));
            if let Some((px, py)) = restore_pos {
                let _ = w.set_position(tauri::PhysicalPosition::new(px, py));
            }
            keep_window_within_monitor_bounds_exact_for_size(&w, Some((target_w, target_h)));
            Ok(false)
        }
    }
}

#[tauri::command]
async fn daemon_start_pc_mic(state: State<'_, AppState>) -> Result<String, String> {
    let ctrl = Arc::clone(&state.native_audio_mic);
    tokio::task::spawn_blocking(move || ctrl.start_mic_dictation())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn daemon_stop_pc_mic(state: State<'_, AppState>) {
    state.native_audio_mic.stop_mic_dictation();
}

#[tauri::command]
fn daemon_poll_pc_mic_text(state: State<'_, AppState>) -> Vec<String> {
    state.native_audio_mic.drain_transcripts()
}

#[tauri::command]
async fn daemon_toggle_bt_audio_sink(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<String, String> {
    let hint = state
        .live
        .lock()
        .ok()
        .and_then(|g| g.saved.as_ref().map(|s| s.model_name.clone()))
        .unwrap_or_default();
    let ctrl = Arc::clone(&state.native_audio_mic);
    tokio::task::spawn_blocking(move || ctrl.set_bluetooth_audio_sink(enabled, &hint))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn daemon_get_stream_text_map(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    state.lan_stream.fetch_text_map().await
}

#[tauri::command]
async fn daemon_commit_copied_text(
    state: State<'_, AppState>,
    text: String,
) -> Result<bool, String> {
    let clean = text.trim().to_owned();
    if clean.is_empty() {
        return Ok(false);
    }
    let maybe_url = extract_safe_http_url(&clean);
    let hist = Arc::clone(&state.clip_history);
    let os_copy = clean.clone();
    let _ = tokio::task::spawn_blocking(move || {
        apply_remote_clipboard_to_os(&hist, os_copy);
    })
    .await;
    if let Some(client) = state.live.lock().ok().and_then(|g| g.client.clone()) {
        let _ = client
            .clipboard_set("text", "text/plain;charset=utf-8", clean.as_bytes())
            .await;
    }
    if let Some(url) = maybe_url {
        state
            .clip_history
            .record_notice("copied_url", url.clone(), Some(url), None);
    }
    Ok(true)
}

#[tauri::command]
async fn daemon_pull_audio_packets(
    state: State<'_, AppState>,
    session_id: String,
    after_seq: u64,
) -> Result<TauriBinaryResponse, String> {
    let bytes = state
        .lan_stream
        .pull_audio_batch(&session_id, after_seq)
        .await?;
    Ok(TauriBinaryResponse::new(bytes))
}

#[tauri::command]
async fn daemon_set_pc_audio_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<String, String> {
    state.lan_stream.set_pc_audio_enabled(enabled).await
}

#[tauri::command]
async fn daemon_stream_media_control(
    state: State<'_, AppState>,
    action: String,
) -> Result<bool, String> {
    state.lan_stream.send_media_control(&action).await
}

#[tauri::command]
async fn daemon_open_external_url(url: String) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || open_url_in_default_browser(&url))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn daemon_open_downloaded_file(
    saved_path: String,
    reveal_in_folder: bool,
) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        open_or_reveal_downloaded_file(&saved_path, reveal_in_folder)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn daemon_list_stream_sessions(state: State<'_, AppState>) -> Vec<StreamSessionInfo> {
    state.daemon.list_stream_sessions()
}

#[tauri::command]
fn daemon_get_quick_share_status(state: State<'_, AppState>) -> UiQuickShareStatus {
    map_qshare_status(state.daemon.quick_share_status())
}

#[tauri::command]
fn daemon_get_continue_on(state: State<'_, AppState>) -> Option<ContinueOnItem> {
    state.daemon.current_continue_on()
}

#[tauri::command]
fn daemon_get_transport_status(state: State<'_, AppState>) -> UiTransportStatus {
    let live_mode = state
        .live
        .lock()
        .ok()
        .and_then(|g| g.client.as_ref().map(|c| c.transport_mode()));
    map_transport_status(state.daemon.transport_boost_status(), live_mode)
}

fn compute_launcher_logical_window_size(
    window: &tauri::WebviewWindow,
    landscape: bool,
) -> (f64, f64) {
    let scale = window.scale_factor().unwrap_or(1.0).max(1.0);
    let (avail_logical_w, avail_logical_h) = if let Ok(Some(monitor)) = window.current_monitor() {
        let wa = monitor.work_area();
        (
            f64::from(wa.size.width) / scale,
            f64::from(wa.size.height) / scale,
        )
    } else {
        (1920.0, 1032.0)
    };

    // `monitor.work_area()` already excludes the OS taskbar, so only a small top safety margin
    // is needed to keep the rounded bezel unclipped on high-DPI displays.
    let max_logical_h = (avail_logical_h - 16.0).max(460.0);

    if landscape {
        let max_logical_w = (avail_logical_w - 48.0).max(620.0);
        let w = (avail_logical_w * 0.62)
            .clamp(640.0, max_logical_w.min(1040.0))
            .round();
        let h = (w * 0.51)
            .clamp(360.0, max_logical_h.min(avail_logical_h * 0.80).max(380.0))
            .round();
        (w, h)
    } else {
        let h = (avail_logical_h * 0.80)
            .clamp(490.0, max_logical_h.min(820.0))
            .round();
        let w = (h * 0.515).clamp(392.0, 456.0).round();
        (w, h)
    }
}

fn compute_stream_logical_window_size(
    window: &tauri::WebviewWindow,
    video_w: u32,
    video_h: u32,
) -> (f64, f64) {
    // Exact CSS chrome overhead of `.pixel-window-stage` (18x16) + `.pixel-device-chassis` (14x14)
    // + `.pixel-oled-screen` border (2x2) + `.is-streaming .pixel-top-bar` (36) + `.pixel-bottom-nav` (38).
    const STREAM_CHROME_X: f64 = 34.0;
    const STREAM_CHROME_Y: f64 = 106.0;

    let scale = window.scale_factor().unwrap_or(1.0).max(1.0);
    let (avail_logical_w, avail_logical_h) = if let Ok(Some(monitor)) = window.current_monitor() {
        let wa = monitor.work_area();
        (
            f64::from(wa.size.width) / scale,
            f64::from(wa.size.height) / scale,
        )
    } else {
        (1920.0, 1032.0)
    };

    let vw = f64::from(video_w.max(240));
    let vh = f64::from(video_h.max(240));
    let aspect = (vw / vh).clamp(0.36, 2.80);

    if aspect <= 1.0 {
        let max_total_h = (avail_logical_h - 12.0).clamp(480.0, 880.0);
        let stage_h = (max_total_h - STREAM_CHROME_Y).max(360.0);
        let stage_w = (stage_h * aspect).round().max(254.0);
        let exact_stage_h = (stage_w / aspect).round();
        (stage_w + STREAM_CHROME_X, exact_stage_h + STREAM_CHROME_Y)
    } else {
        let max_stage_w = ((avail_logical_w - 64.0) * 0.68).clamp(520.0, 1040.0);
        let max_stage_h = ((avail_logical_h - 24.0) - STREAM_CHROME_Y).max(260.0);
        let mut stage_w = max_stage_w;
        let mut stage_h = stage_w / aspect;
        if stage_h > max_stage_h {
            stage_h = max_stage_h;
            stage_w = stage_h * aspect;
        }
        (
            stage_w.round() + STREAM_CHROME_X,
            stage_h.round() + STREAM_CHROME_Y,
        )
    }
}

fn fit_pixel_window_to_monitor(
    window: &tauri::WebviewWindow,
    landscape: bool,
    placement: Option<&Mutex<win_native_audio_mic::WindowPlacementMemory>>,
) {
    let cur_pos = window.outer_position().ok().map(|p| (p.x, p.y));
    if landscape {
        if let Some(pm) = placement
            && pm
                .lock()
                .ok()
                .is_some_and(|mut g| !g.on_enter_landscape(cur_pos))
        {
            return;
        }
        let (target_w, target_h) = compute_launcher_logical_window_size(window, true);
        let _ = window.set_size(tauri::LogicalSize::new(target_w, target_h));
        keep_window_within_monitor_bounds_for_size(window, Some((target_w, target_h)));
        frameless_window::enforce_frameless_window(window, false);
    } else {
        let (was_fs, restore_pos) = placement
            .and_then(|pm| pm.lock().ok().map(|mut g| g.on_return_to_launcher()))
            .unwrap_or((false, None));
        if was_fs {
            let _ = window.set_fullscreen(false);
        }
        let (target_w, target_h) = compute_launcher_logical_window_size(window, false);
        let _ = window.set_size(tauri::LogicalSize::new(target_w, target_h));
        if let Some((px, py)) = restore_pos {
            let _ = window.set_position(tauri::PhysicalPosition::new(px, py));
        }
        keep_window_within_monitor_bounds_exact_for_size(window, Some((target_w, target_h)));
        frameless_window::enforce_frameless_window(window, false);
    }
}

/// Snaps the outer `gbridge` window to the exact pixel aspect ratio (`video_w / video_h`, e.g.
/// `9:20` = `0.45` on Google Pixel 10 Pro) of the live streamed phone display so the inner OLED
/// app canvas fills 100% edge-to-edge with **0 px black sidebars or letterbox bars**, while
/// preserving and restoring the user's exact launcher & portrait `(x, y)` position across streams.
fn fit_pixel_window_for_stream(
    window: &tauri::WebviewWindow,
    video_w: u32,
    video_h: u32,
    placement: Option<&Mutex<win_native_audio_mic::WindowPlacementMemory>>,
) {
    let is_landscape = video_w > video_h;
    let cur_pos = window.outer_position().ok().map(|p| (p.x, p.y));
    if let Some(pm) = placement
        && let Ok(mut g) = pm.lock()
    {
        g.record_stream_start_if_from_launcher(cur_pos);
    }
    if is_landscape {
        if let Some(pm) = placement
            && pm
                .lock()
                .ok()
                .is_some_and(|mut g| !g.on_enter_landscape(cur_pos))
        {
            return;
        }
        let (target_w, target_h) = compute_stream_logical_window_size(window, video_w, video_h);
        let _ = window.set_size(tauri::LogicalSize::new(target_w, target_h));
        keep_window_within_monitor_bounds_for_size(window, Some((target_w, target_h)));
        frameless_window::enforce_frameless_window(window, false);
    } else {
        let (was_fs, restore_pos) = placement
            .and_then(|pm| pm.lock().ok().map(|mut g| g.on_enter_portrait()))
            .unwrap_or((false, None));
        if was_fs {
            let _ = window.set_fullscreen(false);
        }
        let (target_w, target_h) = compute_stream_logical_window_size(window, video_w, video_h);
        let _ = window.set_size(tauri::LogicalSize::new(target_w, target_h));
        if let Some((px, py)) = restore_pos {
            let _ = window.set_position(tauri::PhysicalPosition::new(px, py));
        }
        keep_window_within_monitor_bounds_exact_for_size(window, Some((target_w, target_h)));
        frameless_window::enforce_frameless_window(window, false);
    }
}

/// Clamps the window strictly inside `monitor.work_area()` (`pad = 0`, i.e. directly above the
/// Windows/Linux taskbar). User-chosen positions inside the work area are preserved pixel-for-pixel,
/// while opening a taller app stream automatically keeps the bottom edge flush with the top of
/// the taskbar instead of sliding behind it.
fn keep_window_within_monitor_bounds_exact_for_size(
    window: &tauri::WebviewWindow,
    expected_logical: Option<(f64, f64)>,
) {
    if let Ok(Some(monitor)) = window.current_monitor()
        && let Ok(pos) = window.outer_position()
    {
        let scale = window.scale_factor().unwrap_or(1.0).max(1.0);
        let size = match expected_logical {
            Some((w, h)) => tauri::LogicalSize::new(w, h).to_physical::<u32>(scale),
            None => match window.outer_size() {
                Ok(s) => s,
                Err(_) => return,
            },
        };
        let wa = monitor.work_area();
        let min_x = wa.position.x;
        let max_x = (wa.position.x + wa.size.width as i32 - size.width as i32).max(min_x);
        let min_y = wa.position.y;
        let max_y = (wa.position.y + wa.size.height as i32 - size.height as i32).max(min_y);
        let clamped_x = pos.x.clamp(min_x, max_x);
        let clamped_y = pos.y.clamp(min_y, max_y);
        if clamped_x != pos.x || clamped_y != pos.y {
            let _ = window.set_position(tauri::PhysicalPosition::new(clamped_x, clamped_y));
        }
    }
}

fn keep_window_within_monitor_bounds_for_size(
    window: &tauri::WebviewWindow,
    expected_logical: Option<(f64, f64)>,
) {
    if let Ok(Some(monitor)) = window.current_monitor()
        && let Ok(pos) = window.outer_position()
    {
        let scale = window.scale_factor().unwrap_or(1.0).max(1.0);
        let size = match expected_logical {
            Some((w, h)) => tauri::LogicalSize::new(w, h).to_physical::<u32>(scale),
            None => match window.outer_size() {
                Ok(s) => s,
                Err(_) => return,
            },
        };
        let wa = monitor.work_area();
        let pad = (12.0 * scale).round() as i32;
        let min_x = wa.position.x + pad;
        let max_x = (wa.position.x + wa.size.width as i32 - size.width as i32 - pad).max(min_x);
        let min_y = wa.position.y + pad;
        let max_y = (wa.position.y + wa.size.height as i32 - size.height as i32).max(min_y);
        let clamped_x = pos.x.clamp(min_x, max_x);
        let clamped_y = pos.y.clamp(min_y, max_y);
        if clamped_x != pos.x || clamped_y != pos.y {
            let _ = window.set_position(tauri::PhysicalPosition::new(clamped_x, clamped_y));
        }
    }
}

fn position_popover_above_taskbar(window: &tauri::WebviewWindow) {
    if let Ok(Some(monitor)) = window.current_monitor()
        && let Ok(size) = window.outer_size()
    {
        let scale = window.scale_factor().unwrap_or(1.0).max(1.0);
        let wa = monitor.work_area();
        let right_margin = (12.0 * scale).round() as i32;
        let x = wa.position.x + (wa.size.width as i32 - size.width as i32 - right_margin).max(0);
        let y = (wa.position.y + wa.size.height as i32 - size.height as i32).max(wa.position.y);
        let _ = window.set_position(tauri::PhysicalPosition::new(x, y));
    }
}

#[tauri::command]
fn daemon_get_privacy_consent() -> UiPrivacyConsentStatus {
    to_ui_consent_status(&load_privacy_consent())
}

#[tauri::command]
fn daemon_set_privacy_consent(
    state: State<'_, AppState>,
    legal_accepted: bool,
    analytics_opt_in: bool,
) -> UiPrivacyConsentStatus {
    let updated = update_privacy_consent(legal_accepted, analytics_opt_in);
    if updated.analytics_opt_in {
        let ver = state.daemon.status().app_version;
        let _ = spawn_opt_in_telemetry_event(
            state.tokio_rt.handle(),
            "consent_updated",
            None,
            Some("opt_in"),
            &ver,
        );
    }
    updated
}

#[tauri::command]
async fn daemon_delete_diagnostic_data() -> Result<UiPrivacyConsentStatus, String> {
    Ok(erase_diagnostic_data().await)
}

#[tauri::command]
fn daemon_track_ui_event(
    state: State<'_, AppState>,
    event_name: String,
    duration_ms: Option<u32>,
    mode_tag: Option<String>,
) -> bool {
    let ver = state.daemon.status().app_version;
    spawn_opt_in_telemetry_event(
        state.tokio_rt.handle(),
        &event_name,
        duration_ms,
        mode_tag.as_deref(),
        &ver,
    )
}

#[tauri::command]
async fn daemon_submit_feedback(
    state: State<'_, AppState>,
    input: UiFeedbackSubmitInput,
) -> Result<UiFeedbackSubmitResult, String> {
    let status = state.daemon.status();
    let reporter_email = state
        .live
        .lock()
        .ok()
        .and_then(|g| g.google_identity.as_ref().map(|id| id.email.clone()));
    let stream_active = state.lan_stream.runtime_hint().state == "streaming";
    let res = submit_user_feedback(
        default_app_data_dir(),
        status.device_id,
        status.app_version.clone(),
        reporter_email,
        status.paired_peers.len(),
        stream_active,
        input,
    )
    .await?;
    if res.status == "accepted" {
        let _ = spawn_opt_in_telemetry_event(
            state.tokio_rt.handle(),
            "feedback_submitted",
            None,
            None,
            &status.app_version,
        );
    }
    Ok(res)
}

#[tauri::command]
async fn daemon_check_update(state: State<'_, AppState>) -> Result<updater::UpdateInfo, String> {
    let cur = env!("CARGO_PKG_VERSION").to_owned();
    let info = state
        .tokio_rt
        .spawn(async move { updater::check_for_update(&cur).await })
        .await
        .map_err(|e| format!("Update check task failed: {e}"))??;
    if let Ok(mut g) = state.updater.pending.lock() {
        *g = Some(info.clone());
    }
    Ok(info)
}

#[tauri::command]
fn daemon_get_update_progress(state: State<'_, AppState>) -> updater::UpdateProgress {
    state
        .updater
        .progress
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

#[tauri::command]
fn daemon_skip_update_version(version: String) -> bool {
    updater::save_skipped_version(&version);
    true
}

#[tauri::command]
async fn daemon_install_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<updater::UpdateInstallResult, String> {
    let info = state
        .updater
        .pending
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| "No pending update metadata available.".to_owned())?;
    if info.download_url.is_empty() {
        return Ok(updater::UpdateInstallResult {
            ok: false,
            verified: false,
            file_path: None,
            error: Some("No matching installer asset found in this GitHub Release.".to_owned()),
        });
    }

    let progress = Arc::clone(&state.updater.progress);
    let download_res = state
        .tokio_rt
        .spawn(async move { updater::download_and_verify(&info, &progress).await })
        .await
        .map_err(|e| format!("Update download task failed: {e}"))?;

    match download_res {
        Ok((file_path, verified)) => {
            let path_str = file_path.to_string_lossy().to_string();
            #[cfg(windows)]
            {
                let mut cmd = Command::new("cmd.exe");
                cmd.args(["/C", "start", "", &path_str]);
                configure_hidden_cmd(&mut cmd);
                if let Err(err) = cmd.spawn() {
                    return Ok(updater::UpdateInstallResult {
                        ok: false,
                        verified,
                        file_path: Some(path_str),
                        error: Some(format!("Failed to launch installer: {err}")),
                    });
                }
                let exit_app = app.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(450));
                    exit_app.exit(0);
                });
                Ok(updater::UpdateInstallResult {
                    ok: true,
                    verified,
                    file_path: Some(path_str),
                    error: None,
                })
            }
            #[cfg(not(windows))]
            {
                let _ = app;
                let _ = open_or_reveal_downloaded_file(&path_str, true);
                Ok(updater::UpdateInstallResult {
                    ok: true,
                    verified,
                    file_path: Some(path_str),
                    error: None,
                })
            }
        }
        Err(err) => {
            if let Ok(mut g) = state.updater.progress.lock() {
                g.active = false;
                g.error = Some(err.clone());
            }
            Ok(updater::UpdateInstallResult {
                ok: false,
                verified: false,
                file_path: None,
                error: Some(err),
            })
        }
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if !WINDOW_POSITIONED_ONCE.swap(true, Ordering::Relaxed) {
            let st_opt = app.try_state::<AppState>();
            fit_pixel_window_to_monitor(
                &window,
                false,
                st_opt.as_ref().map(|s| s.placement.as_ref()),
            );
            position_popover_above_taskbar(&window);
        }
        let _ = window.show();
        let _ = window.unminimize();
        let is_fs = window.is_fullscreen().unwrap_or(false);
        frameless_window::enforce_frameless_window(&window, is_fs);
        let _ = window.set_focus();
    }
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let visible = window.is_visible().unwrap_or(false);
        let minimized = window.is_minimized().unwrap_or(false);
        if visible && !minimized {
            let st_opt = app.try_state::<AppState>();
            if let Some(ref st) = st_opt {
                st.native_audio_mic.stop_mic_dictation();
                st.lan_stream.stop_session_on(st.tokio_rt.handle(), true);
            }
            fit_pixel_window_to_monitor(
                &window,
                false,
                st_opt.as_ref().map(|s| s.placement.as_ref()),
            );
            let _ = window.minimize();
        } else {
            show_main_window(app);
        }
    }
}

fn try_notify_existing_instance() -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], SINGLE_INSTANCE_WAKE_PORT));
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(120)) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(120)));
        if stream.write_all(SINGLE_INSTANCE_WAKE_TOKEN).is_ok() {
            return true;
        }
    }
    false
}

fn install_redacted_crash_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let dir = default_app_data_dir();
        let _ = std::fs::create_dir_all(&dir);
        let log_path = dir.join("crash.log");
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let thread_name = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_owned();
        let location = info.location().map_or_else(
            || "unknown:0:0".to_owned(),
            |loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
        );
        // Privacy & SEC-08 invariant: record only timestamp, version, thread name, and source
        // location (`file:line:col`) — never log panic payload strings, clipboard text, or tokens.
        let entry = format!(
            "[{ts}] gbridge v{} panic on thread '{thread_name}' at {location}\n",
            env!("CARGO_PKG_VERSION"),
        );
        let truncate = std::fs::metadata(&log_path).is_ok_and(|m| m.len() > 64 * 1024);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(!truncate)
            .truncate(truncate)
            .open(&log_path)
        {
            let _ = f.write_all(entry.as_bytes());
        }
        prev(info);
    }));
}

fn spawn_single_instance_wake_listener(app_handle: AppHandle) {
    std::thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(("127.0.0.1", SINGLE_INSTANCE_WAKE_PORT)) else {
            return;
        };
        for incoming in listener.incoming().flatten() {
            let mut stream = incoming;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = [0u8; 32];
            if let Ok(n) = stream.read(&mut buf)
                && buf[..n].starts_with(b"GBRIDGE_SHOW_V2")
            {
                let h = app_handle.clone();
                let _ = app_handle.run_on_main_thread(move || {
                    show_main_window(&h);
                });
            }
        }
    });
}

fn main() {
    gbridge_crypto::install_default_crypto_provider();
    install_redacted_crash_hook();

    let start_hidden = std::env::args().any(|a| a == "--background");
    if !start_hidden && try_notify_existing_instance() {
        return;
    }

    // Automatically remove any legacy v4.0 local Windows Android VM (~5 GB) in the background.
    std::thread::spawn(cleanup_legacy_local_android_vm);

    let tokio_rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .expect("failed to build tokio runtime"),
    );
    // Unify Tauri's async command executor onto the same 8 MB-stack multi-thread Tokio runtime so
    // `#[tauri::command] async fn` handlers (`daemon_submit_feedback`, TLS handshakes, etc.) never
    // overflow Windows' default 1 MB worker stack or cross two separate Tokio runtimes.
    tauri::async_runtime::set(tokio_rt.handle().clone());

    let keyring = OsKeyringStore::default();
    let daemon = Arc::new(
        DaemonState::initialize(&keyring)
            .or_else(|_| DaemonState::initialize_ephemeral())
            .expect("failed to initialize gbridge daemon state"),
    );

    let initial_raw_theme = read_os_theme_state();
    daemon.set_drive_icon_resource(write_live_app_icon_resource(
        &default_app_data_dir(),
        initial_raw_theme.accent_rgb,
    ));

    // When the official publisher Google OAuth Client-ID is baked in, purge any stale v4.0 custom
    // Client-ID override from OS keyring so 1-click "Sign in with Google" always works cleanly.
    let saved_oauth_cfg: Option<StoredGoogleOAuthConfig> =
        if configured_google_client_id(None).is_some() {
            delete_secret_account(GOOGLE_CLIENT_CONFIG_ACCOUNT);
            None
        } else {
            load_json_secret(GOOGLE_CLIENT_CONFIG_ACCOUNT)
        };

    let saved_session: Option<SavedLanPhoneSession> =
        load_json_secret(LAN_SESSION_V2_KEYRING_ACCOUNT);
    let saved_google: Option<VerifiedGoogleIdentity> =
        load_json_secret(GOOGLE_IDENTITY_KEYRING_ACCOUNT);
    let disk_cached_apps = load_cached_apps_from_disk();

    // Instant 0ms startup: never block window creation on network I/O or WinFsp drive mounting!
    // Restore pinned peer & encrypted disk app cache immediately so the App Grid renders in <50ms,
    // then verify/refresh live phone connection + DHCP IP changes asynchronously in the background.
    let (initial_client, initial_apps) = if let Some(ref saved) = saved_session {
        let client_opt = LanPhoneClient::from_saved(saved, daemon.identity_arc())
            .ok()
            .map(Arc::new);
        if let Some(ref c) = client_opt {
            let vfs_backend = Arc::new(LanVfsBackend::new(Arc::clone(c)));
            let vfs_cfg = VfsEngineConfig {
                layout_mode: LayoutMode::DirectRoot,
                ..VfsEngineConfig::default()
            };
            daemon.attach_vfs_engine(VfsEngine::new(vfs_backend, tokio_rt.handle(), vfs_cfg));
            if let Some(pub_bytes) = from_hex_32(&saved.phone_ed25519_pub_hex) {
                daemon
                    .trust_store()
                    .add_peer(PairedPeer::new(pub_bytes, saved.model_name.clone()));
            }
        }
        (client_opt, disk_cached_apps)
    } else {
        (None, Vec::new())
    };

    let live_state = Arc::new(Mutex::new(LivePhoneRuntime {
        client: initial_client,
        saved: saved_session,
        pending_ticket: None,
        cached_apps: initial_apps,
        pinned_packages: Vec::new(),
        google_identity: saved_google,
        google_oauth_cfg: saved_oauth_cfg,
        remote_peer_cache: Vec::new(),
    }));

    let lan_stream = LanStreamEngine::new();
    let clip_history = Arc::new(SharedClipboardHistory::default());

    // Background startup, DHCP IP-change & Remote Relay token self-healer:
    // - Keeps `RemoteRelayConfig` fresh using silent OS-keyring Google OAuth token refresh so
    //   `LanPhoneClient` seamlessly fails over Local Wi-Fi -> Direct P2P -> Encrypted Relay!
    // - Refreshes app catalog, mounts Pixel Drive when ready, and updates `saved.host` on LAN return.
    {
        let bg_daemon = Arc::clone(&daemon);
        let bg_live = Arc::clone(&live_state);
        let bg_stream = Arc::clone(&lan_stream);
        let bg_rt = tokio_rt.handle().clone();
        tokio_rt.spawn(async move {
            loop {
                let snapshot = bg_live.lock().ok().and_then(|g| {
                    Some((
                        g.saved.clone()?,
                        g.client.clone(),
                        g.google_identity.clone(),
                        g.google_oauth_cfg.clone(),
                    ))
                });
                if let Some((mut saved, client_opt, mut google_id_opt, oauth_cfg)) = snapshot {
                    // Silently refresh Google id_token when expired so Encrypted Relay stays 100% live
                    if let Some(existing) = google_id_opt.as_ref()
                        && (existing.raw_id_token.is_empty()
                            || !is_google_identity_token_fresh(existing, None))
                        && let Some(rtok) = load_json_secret::<String>(GOOGLE_REFRESH_TOKEN_ACCOUNT)
                        && let Some((cid, csec)) =
                            resolve_active_google_oauth_client(oauth_cfg.as_ref())
                        && let Ok(refreshed) = google_oauth::silently_refresh_google_id_token(
                            &cid,
                            csec.as_deref(),
                            &rtok,
                            existing,
                        )
                        .await
                    {
                        save_json_secret(GOOGLE_IDENTITY_KEYRING_ACCOUNT, &refreshed);
                        if let Ok(mut g) = bg_live.lock() {
                            g.google_identity = Some(refreshed.clone());
                        }
                        google_id_opt = Some(refreshed);
                    }

                    let relay_cfg = build_remote_relay_config_for(
                        google_id_opt.as_ref(),
                        &saved.phone_id,
                        None,
                    );
                    let active_client = client_opt.or_else(|| {
                        LanPhoneClient::from_saved(&saved, bg_daemon.identity_arc())
                            .ok()
                            .map(Arc::new)
                    });
                    if let Some(c) = active_client {
                        c.set_remote_relay_config(relay_cfg.clone());
                        match c.get_info().await {
                            Ok(info) => {
                                if let Ok(fresh_apps) = c.list_apps().await
                                    && !fresh_apps.is_empty()
                                {
                                    save_cached_apps_to_disk(&fresh_apps);
                                    if let Ok(mut g) = bg_live.lock() {
                                        g.cached_apps = fresh_apps;
                                    }
                                }
                                if info.storage_granted && !bg_daemon.drive_status().mounted {
                                    let d = Arc::clone(&bg_daemon);
                                    let label = saved.model_name.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        let _ = d.mount_live_phone_drive(None, &label);
                                    })
                                    .await;
                                }
                            }
                            Err(err) if is_permanent_auth_rejection(&err) => {
                                purge_invalidated_phone_session(
                                    &bg_daemon, &bg_live, &bg_stream, &bg_rt,
                                );
                            }
                            Err(_) => {
                                // Phone unreachable at old IP — probe LAN via UDP for DHCP IP change!
                                let target_pub = saved.phone_ed25519_pub_hex.clone();
                                let discovered = tokio::task::spawn_blocking(|| {
                                    discover_phones_on_lan(Duration::from_millis(550))
                                })
                                .await
                                .unwrap_or_default();
                                if let Some(found) = discovered
                                    .into_iter()
                                    .find(|p| p.ed25519_pub_hex.eq_ignore_ascii_case(&target_pub))
                                    && (found.host != saved.host
                                        || found.tcp_port != saved.tcp_port)
                                {
                                    saved.host = found.host;
                                    saved.tcp_port = found.tcp_port;
                                    save_json_secret(LAN_SESSION_V2_KEYRING_ACCOUNT, &saved);
                                    if let Ok(new_c) =
                                        LanPhoneClient::from_saved(&saved, bg_daemon.identity_arc())
                                    {
                                        new_c.set_remote_relay_config(relay_cfg);
                                        let new_arc = Arc::new(new_c);
                                        let vfs_backend =
                                            Arc::new(LanVfsBackend::new(Arc::clone(&new_arc)));
                                        let vfs_cfg = VfsEngineConfig {
                                            layout_mode: LayoutMode::DirectRoot,
                                            ..VfsEngineConfig::default()
                                        };
                                        bg_daemon.attach_vfs_engine(VfsEngine::new(
                                            vfs_backend,
                                            &bg_rt,
                                            vfs_cfg,
                                        ));
                                        if let Ok(mut g) = bg_live.lock() {
                                            g.saved = Some(saved);
                                            g.client = Some(new_arc);
                                        }
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(6)).await;
            }
        });
    }

    let live_for_bg = Arc::clone(&live_state);
    let daemon_for_revoke = Arc::clone(&daemon);
    let live_for_revoke = Arc::clone(&live_state);
    let stream_for_revoke = Arc::clone(&lan_stream);
    let rt_for_revoke = tokio_rt.handle().clone();
    spawn_background_automation(
        tokio_rt.handle(),
        Arc::clone(&daemon),
        Arc::clone(&lan_stream),
        Arc::clone(&clip_history),
        move || {
            let g = live_for_bg.lock().ok()?;
            let c = g.client.clone()?;
            let model = g
                .saved
                .as_ref()
                .map_or_else(|| "Google Pixel".to_owned(), |s| s.model_name.clone());
            Some((c, model))
        },
        move || {
            purge_invalidated_phone_session(
                &daemon_for_revoke,
                &live_for_revoke,
                &stream_for_revoke,
                &rt_for_revoke,
            );
        },
    );

    let live_for_ss = Arc::clone(&live_state);
    let daemon_for_ss_revoke = Arc::clone(&daemon);
    let live_for_ss_revoke = Arc::clone(&live_state);
    let stream_for_ss_revoke = Arc::clone(&lan_stream);
    let rt_for_ss_revoke = tokio_rt.handle().clone();
    spawn_screenshot_sync_loops(
        tokio_rt.handle(),
        Arc::clone(&daemon),
        move || {
            let g = live_for_ss.lock().ok()?;
            let c = g.client.clone()?;
            let model = g
                .saved
                .as_ref()
                .map_or_else(|| "Google Pixel".to_owned(), |s| s.model_name.clone());
            Some((c, model))
        },
        move || {
            purge_invalidated_phone_session(
                &daemon_for_ss_revoke,
                &live_for_ss_revoke,
                &stream_for_ss_revoke,
                &rt_for_ss_revoke,
            );
        },
    );

    let theme_state = Arc::new(Mutex::new(derive_theme_palette(initial_raw_theme)));
    let theme_for_setup = Arc::clone(&theme_state);

    let _ = spawn_opt_in_telemetry_event(
        tokio_rt.handle(),
        "app_started",
        None,
        None,
        &daemon.status().app_version,
    );

    let ipc_daemon = Arc::clone(&daemon);
    let ipc_rt = Arc::clone(&tokio_rt);
    std::thread::spawn(move || {
        ipc_rt.block_on(async move {
            let endpoint = default_ipc_endpoint();
            if let Ok(_server) = IpcServer::start(endpoint, ipc_daemon) {
                std::future::pending::<()>().await;
            }
        });
    });

    let placement_state = Arc::new(Mutex::new(
        win_native_audio_mic::WindowPlacementMemory::default(),
    ));
    let placement_for_setup = Arc::clone(&placement_state);
    let native_audio_mic = Arc::new(win_native_audio_mic::NativeWinAudioMicController::new());
    let updater_state = Arc::new(updater::UpdaterState::default());

    tauri::Builder::default()
        .manage(AppState {
            daemon,
            live: live_state,
            lan_stream,
            clip_history,
            theme: theme_state,
            placement: placement_state,
            native_audio_mic,
            updater: updater_state,
            tokio_rt,
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                if let Some(st) = window.try_state::<AppState>() {
                    st.native_audio_mic.stop_mic_dictation();
                    st.lan_stream.stop_session_on(st.tokio_rt.handle(), true);
                    if let Some(w) = window.app_handle().get_webview_window("main") {
                        fit_pixel_window_to_monitor(&w, false, Some(&st.placement));
                    }
                }
                let _ = window.hide();
            }
            tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                if !paths.is_empty()
                    && let Some(st) = window.try_state::<AppState>()
                {
                    let client_opt = st.live.lock().ok().and_then(|g| g.client.clone());
                    if let Some(client) = client_opt {
                        let hist = Arc::clone(&st.clip_history);
                        let dropped_paths = paths.clone();
                        st.tokio_rt.spawn(async move {
                            let _ = upload_local_files_to_phone_downloads(
                                &client,
                                &hist,
                                &dropped_paths,
                            )
                            .await;
                        });
                    }
                }
            }
            tauri::WindowEvent::Focused(_) | tauri::WindowEvent::Resized(_) => {
                if let Some(w) = window.app_handle().get_webview_window("main") {
                    let is_fs = w.is_fullscreen().unwrap_or(false);
                    frameless_window::enforce_frameless_window(&w, is_fs);
                }
            }
            _ => {}
        })
        .setup(move |app| {
            spawn_single_instance_wake_listener(app.handle().clone());

            if let Some(window) = app.get_webview_window("main") {
                frameless_window::enforce_frameless_window(&window, false);
                fit_pixel_window_to_monitor(&window, false, Some(&placement_for_setup));
                position_popover_above_taskbar(&window);
                WINDOW_POSITIONED_ONCE.store(true, Ordering::Relaxed);
                let init_rgba_128 = render_smartphone_icon_rgba(128, initial_raw_theme.accent_rgb);
                let _ = window.set_icon(TauriImage::new_owned(init_rgba_128, 128, 128));
                if start_hidden {
                    let _ = window.hide();
                }
            }

            let open_hub =
                MenuItem::with_id(app, "open_hub", "Open Phone Apps", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit gbridge", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_hub, &quit])?;

            let init_rgba_64 = render_smartphone_icon_rgba(64, initial_raw_theme.accent_rgb);
            let _ = TrayIconBuilder::with_id("gbridge-tray")
                .tooltip("gbridge — Phone Apps")
                .menu(&menu)
                .icon(TauriImage::new_owned(init_rgba_64, 64, 64))
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open_hub" => show_main_window(app),
                    "quit" => {
                        if let Some(st) = app.try_state::<AppState>() {
                            let client_opt = st.live.lock().ok().and_then(|g| g.client.clone());
                            st.tokio_rt.block_on(async {
                                st.lan_stream.stop_session_async(false).await;
                                if let Some(c) = client_opt {
                                    let _ = c.lock_phone().await;
                                }
                            });
                            let _ = st.daemon.unmount_drive();
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            let app_handle = app.handle().clone();
            let theme_slot = Arc::clone(&theme_for_setup);
            std::thread::spawn(move || {
                let mut last_raw = initial_raw_theme;
                loop {
                    std::thread::sleep(Duration::from_millis(950));
                    let current = read_os_theme_state();
                    if current != last_raw {
                        let next_pal = derive_theme_palette(current);
                        if let Ok(mut guard) = theme_slot.lock() {
                            *guard = next_pal;
                        }
                        if current.accent_rgb != last_raw.accent_rgb {
                            let rgba_128 = render_smartphone_icon_rgba(128, current.accent_rgb);
                            let rgba_64 = render_smartphone_icon_rgba(64, current.accent_rgb);
                            let ico_opt = write_live_app_icon_resource(
                                &default_app_data_dir(),
                                current.accent_rgb,
                            );
                            let ui_handle = app_handle.clone();
                            let _ = app_handle.run_on_main_thread(move || {
                                if let Some(win) = ui_handle.get_webview_window("main") {
                                    let _ = win.set_icon(TauriImage::new_owned(rgba_128, 128, 128));
                                }
                                if let Some(tray) = ui_handle.tray_by_id("gbridge-tray") {
                                    let _ =
                                        tray.set_icon(Some(TauriImage::new_owned(rgba_64, 64, 64)));
                                }
                                if let Some(ico_res) = ico_opt
                                    && let Some(st) = ui_handle.try_state::<AppState>()
                                {
                                    st.daemon.set_drive_icon_resource(Some(ico_res));
                                }
                            });
                        }
                        last_raw = current;
                    }
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            daemon_discover_lan_phones,
            daemon_request_phone_approval,
            daemon_poll_phone_approval,
            daemon_enroll_qr_token,
            daemon_get_google_account,
            daemon_sign_in_with_google,
            daemon_sign_out_google,
            daemon_hide_popover,
            daemon_start_window_drag,
            daemon_minimize_window,
            daemon_close_window,
            daemon_lock_phone,
            daemon_set_window_orientation,
            daemon_get_system_theme,
            daemon_get_status,
            daemon_run_doctor,
            daemon_revoke_peer,
            daemon_get_drive_status,
            daemon_open_drive_in_explorer,
            daemon_install_winfsp,
            daemon_unmount_drive,
            daemon_list_recent_media,
            daemon_get_hub_snapshot,
            daemon_set_ring_phone,
            daemon_set_dnd_enabled,
            daemon_get_clipboard_status,
            daemon_list_notifications,
            daemon_get_enhanced_mode_status,
            daemon_list_apps,
            daemon_set_app_pinned,
            daemon_launch_app,
            daemon_get_stream_runtime_hint,
            daemon_stop_inline_stream,
            daemon_pull_video_packets,
            daemon_stream_touch,
            daemon_stream_drag,
            daemon_stream_scroll,
            daemon_stream_key,
            daemon_stream_text,
            daemon_stream_clipboard_paste,
            daemon_stream_nav,
            daemon_stream_copy_at,
            daemon_list_stream_sessions,
            daemon_get_quick_share_status,
            daemon_get_continue_on,
            daemon_get_transport_status,
            daemon_get_privacy_consent,
            daemon_set_privacy_consent,
            daemon_delete_diagnostic_data,
            daemon_track_ui_event,
            daemon_submit_feedback,
            daemon_get_latest_transfer_notice,
            daemon_set_stream_dimensions,
            daemon_set_true_fullscreen,
            daemon_start_pc_mic,
            daemon_stop_pc_mic,
            daemon_poll_pc_mic_text,
            daemon_toggle_bt_audio_sink,
            daemon_get_stream_text_map,
            daemon_commit_copied_text,
            daemon_pull_audio_packets,
            daemon_set_pc_audio_enabled,
            daemon_stream_media_control,
            daemon_open_external_url,
            daemon_open_downloaded_file,
            daemon_check_update,
            daemon_get_update_progress,
            daemon_skip_update_version,
            daemon_install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running gbridge desktop application");
}
