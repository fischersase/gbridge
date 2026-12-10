//! OS-authenticated local IPC server and client (`NFR-SEC-003`, `threat-model.md` Section 4 B4).
//!
//! - **Linux:** Unix Domain Socket (`$XDG_RUNTIME_DIR/gbridge/core.sock`), parent dir mode `0700`,
//!   socket file mode `0600`, verifying kernel `SO_PEERCRED` UID == current process UID on every
//!   accepted connection.
//! - **Windows:** Local Named Pipe (`\\.\pipe\gbridge-core-<user>`) with
//!   `reject_remote_clients(true)` (never binds TCP or accepts SMB network clients).
//! - **Zero plaintext secrets:** Private identity keys and ephemeral pairing private keys never
//!   cross IPC.

use std::io;
use std::sync::Arc;

use gbridge_clip::ClipboardStatus;
use gbridge_hub::{EnhancedModeStatus, HubSnapshot, MirroredNotification};
use gbridge_qshare::{
    ContinueOnItem, QuickShareStatus, QuickShareTransfer, UsbBoostStatus, VisibilityMode,
};
use gbridge_stream::{AppEntry, StreamSessionInfo};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::doctor::{DoctorReport, run_doctor};
use crate::state::{
    DaemonState, DaemonStatus, DriveStatus, PairedPeerSummary, PairingCompleteInfo,
    PairingStartInfo, RecentMediaItem,
};

/// Strict maximum IPC JSON frame size (64 KiB) checked before buffer allocation.
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Local IPC request sent by `gbridge-cli` or `desktop-ui` to `gbridge-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    RunDoctor,
    StartPairing {
        endpoint_hint: Option<String>,
    },
    ConfirmPairing {
        peer_display_name: String,
        peer_ed25519_pub_hex: String,
        peer_x25519_pub_hex: String,
        peer_nonce_hex: String,
        sas_confirmed: bool,
    },
    ListPairedPeers,
    RevokePeer {
        fingerprint_hex: String,
    },
    GetDriveStatus,
    MountDrive {
        mount_point: Option<String>,
        volume_label: Option<String>,
    },
    UnmountDrive,
    SetDriveReadOnly {
        read_only: bool,
    },
    ListRecentMedia {
        limit: Option<u32>,
    },
    GetClipboardStatus,
    SetClipboardPaused {
        paused: bool,
    },
    PushClipboardText {
        text: String,
        sensitive: bool,
    },
    ListNotifications,
    DismissNotification {
        key: String,
    },
    ReplyNotification {
        key: String,
        action_id: Option<String>,
        reply_text: String,
    },
    MuteNotificationApp {
        package_name: String,
        muted: bool,
    },
    SetPresentationMode {
        redacted: bool,
    },
    GetHubSnapshot,
    SetRingPhone {
        active: bool,
        max_duration_secs: Option<u32>,
    },
    SetDndEnabled {
        enabled: bool,
    },
    GetEnhancedModeStatus,
    PairEnhancedMode {
        endpoint: String,
        pairing_code: String,
    },
    ListApps {
        query: Option<String>,
    },
    SetAppPinned {
        package_name: String,
        pinned: bool,
    },
    LaunchApp {
        package_name: String,
        app_label: Option<String>,
        width_px: Option<u32>,
        height_px: Option<u32>,
        dpi: Option<u32>,
    },
    MirrorPhone {
        turn_phone_screen_off: bool,
    },
    ListStreamSessions,
    ResizeStream {
        session_id: String,
        width_px: u32,
        height_px: u32,
        dpi: Option<u32>,
    },
    RotateStream {
        session_id: String,
    },
    SetStreamPaused {
        session_id: String,
        paused: bool,
    },
    SetStreamAudio {
        session_id: String,
        muted: bool,
        volume_percent: Option<u32>,
        mic_forwarding: Option<bool>,
    },
    CloseStream {
        session_id: String,
    },
    GetQuickShareStatus,
    SetQuickShareVisibility {
        mode: VisibilityMode,
    },
    SetQuickShareOverride {
        enabled: bool,
    },
    SendQuickShareFiles {
        target_peer: String,
        filenames: Vec<String>,
        total_bytes: u64,
    },
    RespondQuickShareTransfer {
        transfer_id: String,
        accept: bool,
    },
    GetContinueOn,
    DismissContinueOn,
    GetTransportBoostStatus,
    SetUsbCableAttached {
        connected: bool,
        usb_serial: Option<String>,
    },
    Shutdown,
}

/// Local IPC response emitted by `gbridge-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        app_version: String,
        protocol_version: u32,
    },
    Status(DaemonStatus),
    Doctor(DoctorReport),
    PairingStarted(PairingStartInfo),
    PairingCompleted(PairingCompleteInfo),
    PairingAborted,
    PairedPeers {
        peers: Vec<PairedPeerSummary>,
    },
    PeerRevoked {
        revoked: bool,
    },
    DriveStatus(DriveStatus),
    RecentMedia {
        items: Vec<RecentMediaItem>,
    },
    ClipboardStatus(ClipboardStatus),
    ClipboardPushResult {
        outcome: String,
        status: ClipboardStatus,
    },
    Notifications {
        items: Vec<MirroredNotification>,
    },
    NotificationDismissed {
        dismissed: bool,
    },
    NotificationReplyQueued {
        request_id: u64,
    },
    HubSnapshot(HubSnapshot),
    EnhancedModeStatus(EnhancedModeStatus),
    AppCatalog {
        apps: Vec<AppEntry>,
    },
    StreamSession(StreamSessionInfo),
    StreamSessions {
        sessions: Vec<StreamSessionInfo>,
    },
    StreamClosed {
        closed: bool,
    },
    QuickShareStatus(QuickShareStatus),
    QuickShareTransfer(QuickShareTransfer),
    ContinueOn {
        item: Option<ContinueOnItem>,
    },
    TransportBoostStatus(UsbBoostStatus),
    Ack,
    Error {
        message: String,
    },
}

/// Compute the default OS-native authenticated IPC endpoint path (`NFR-SEC-003`).
#[must_use]
pub fn default_ipc_endpoint() -> String {
    #[cfg(unix)]
    {
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
            && !runtime_dir.is_empty()
        {
            return std::path::PathBuf::from(runtime_dir)
                .join("gbridge")
                .join("core.sock")
                .to_string_lossy()
                .into_owned();
        }
        let uid = current_effective_uid().unwrap_or(0);
        format!("/tmp/gbridge-{uid}/core.sock")
    }

    #[cfg(windows)]
    {
        let raw_user = std::env::var("USERNAME").unwrap_or_else(|_| "local".to_owned());
        let safe_user: String = raw_user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let suffix = if safe_user.is_empty() {
            "local"
        } else {
            safe_user.as_str()
        };
        format!(r"\\.\pipe\gbridge-core-{suffix}")
    }

    #[cfg(not(any(unix, windows)))]
    {
        "unsupported".to_owned()
    }
}

/// Running local IPC server handle.
pub struct IpcServer {
    endpoint: String,
    shutdown: Arc<Notify>,
    task: JoinHandle<()>,
}

impl IpcServer {
    /// Start an OS-authenticated IPC server bound to `endpoint` inside the active Tokio runtime.
    ///
    /// # Errors
    /// Returns an `io::Error` if creating the secure socket directory, setting permissions,
    /// or binding the Unix socket / Named Pipe fails.
    pub fn start(endpoint: impl Into<String>, state: Arc<DaemonState>) -> io::Result<Self> {
        let endpoint = endpoint.into();
        let shutdown = Arc::new(Notify::new());

        #[cfg(unix)]
        let task = spawn_unix_server(endpoint.clone(), state, Arc::clone(&shutdown))?;

        #[cfg(windows)]
        let task = spawn_windows_pipe_server(endpoint.clone(), state, Arc::clone(&shutdown))?;

        #[cfg(not(any(unix, windows)))]
        let task = {
            let _ = (&state, &shutdown);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPC server only supported on Unix and Windows",
            ));
        };

        Ok(Self {
            endpoint,
            shutdown,
            task,
        })
    }

    /// Configured endpoint path/name.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Wait until the IPC server stops (e.g., after receiving `IpcRequest::Shutdown`).
    pub async fn wait_stopped(self) {
        let _ = self.task.await;
    }

    /// Signal the IPC server to stop and clean up any Unix socket file.
    pub fn stop(self) {
        self.shutdown.notify_waiters();
        self.task.abort();
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

/// Send a single [`IpcRequest`] to a running `gbridge-daemon` and await its [`IpcResponse`].
///
/// # Errors
/// Returns an `io::Error` if the daemon is unreachable or frame I/O fails.
pub async fn send_ipc_request(endpoint: &str, req: &IpcRequest) -> io::Result<IpcResponse> {
    #[cfg(unix)]
    let mut stream = tokio::net::UnixStream::connect(endpoint).await?;

    #[cfg(windows)]
    let mut stream = connect_windows_pipe(endpoint).await?;

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (endpoint, req);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IPC client only supported on Unix and Windows",
        ));
    }

    #[cfg(any(unix, windows))]
    {
        write_ipc_json(&mut stream, req).await?;
        read_ipc_json(&mut stream).await
    }
}

#[cfg(unix)]
fn spawn_unix_server(
    endpoint: String,
    state: Arc<DaemonState>,
    shutdown: Arc<Notify>,
) -> io::Result<JoinHandle<()>> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let path = Path::new(&endpoint);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }

    let listener = tokio::net::UnixListener::bind(path)?;
    // Strictly restrict socket file access to current owner (mode 0600, NFR-SEC-003).
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let expected_uid = current_effective_uid()?;

    let endpoint_cleanup = endpoint;
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.notified() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    // Enforce kernel SO_PEERCRED UID verification on every connection.
                    let peer_uid = stream.peer_cred().ok().map(|c| c.uid());
                    if peer_uid != Some(expected_uid) {
                        continue;
                    }
                    let st = Arc::clone(&state);
                    let sd = Arc::clone(&shutdown);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, st, sd).await;
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&endpoint_cleanup);
    });

    Ok(task)
}

#[cfg(unix)]
fn current_effective_uid() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self")?.uid())
}

#[cfg(windows)]
fn spawn_windows_pipe_server(
    endpoint: String,
    state: Arc<DaemonState>,
    shutdown: Arc<Notify>,
) -> io::Result<JoinHandle<()>> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let first_pipe = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&endpoint)?;

    let task = tokio::spawn(async move {
        let mut server = first_pipe;
        loop {
            tokio::select! {
                () = shutdown.notified() => break,
                res = server.connect() => {
                    if res.is_err() {
                        break;
                    }
                    let connected = server;
                    // Create next pipe instance before serving current client so concurrent
                    // requests never hit ERROR_PIPE_BUSY unnecessarily.
                    server = match ServerOptions::new()
                        .reject_remote_clients(true)
                        .create(&endpoint)
                    {
                        Ok(next) => next,
                        Err(_) => break,
                    };
                    let st = Arc::clone(&state);
                    let sd = Arc::clone(&shutdown);
                    tokio::spawn(async move {
                        let _ = handle_connection(connected, st, sd).await;
                    });
                }
            }
        }
    });

    Ok(task)
}

#[cfg(windows)]
async fn connect_windows_pipe(
    endpoint: &str,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;

    for _ in 0..20 {
        match ClientOptions::new().open(endpoint) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(err),
        }
    }
    ClientOptions::new().open(endpoint)
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<DaemonState>,
    shutdown: Arc<Notify>,
) -> io::Result<()> {
    let req: IpcRequest = read_ipc_json(&mut stream).await?;
    let should_shutdown = matches!(req, IpcRequest::Shutdown);
    let resp = dispatch_request(&state, req).await;
    write_ipc_json(&mut stream, &resp).await?;
    stream.flush().await?;
    if should_shutdown {
        shutdown.notify_waiters();
    }
    Ok(())
}

async fn dispatch_request(state: &DaemonState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: gbridge_proto::PROTOCOL_VERSION,
        },
        IpcRequest::GetStatus => IpcResponse::Status(state.status()),
        IpcRequest::RunDoctor => IpcResponse::Doctor(run_doctor()),
        IpcRequest::StartPairing { endpoint_hint } => match state.start_pairing(endpoint_hint) {
            Ok(info) => IpcResponse::PairingStarted(info),
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ConfirmPairing {
            peer_display_name,
            peer_ed25519_pub_hex,
            peer_x25519_pub_hex,
            peer_nonce_hex,
            sas_confirmed,
        } => {
            type PeerPairingKeys = ([u8; 32], [u8; 32], [u8; 16]);
            let parsed = (|| -> Result<PeerPairingKeys, String> {
                Ok((
                    decode_hex_fixed::<32>(&peer_ed25519_pub_hex)?,
                    decode_hex_fixed::<32>(&peer_x25519_pub_hex)?,
                    decode_hex_fixed::<16>(&peer_nonce_hex)?,
                ))
            })();
            match parsed {
                Ok((ed, x, nonce)) => {
                    match state.complete_pairing(&peer_display_name, ed, x, nonce, sas_confirmed) {
                        Ok(Some(info)) => IpcResponse::PairingCompleted(info),
                        Ok(None) => IpcResponse::PairingAborted,
                        Err(message) => IpcResponse::Error { message },
                    }
                }
                Err(message) => IpcResponse::Error { message },
            }
        }
        IpcRequest::ListPairedPeers => IpcResponse::PairedPeers {
            peers: state.list_paired_peers(),
        },
        IpcRequest::RevokePeer { fingerprint_hex } => match state.revoke_peer(&fingerprint_hex) {
            Ok(revoked) => IpcResponse::PeerRevoked { revoked },
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::GetDriveStatus => IpcResponse::DriveStatus(state.drive_status()),
        IpcRequest::MountDrive {
            mount_point,
            volume_label,
        } => match state.mount_drive(mount_point, volume_label) {
            Ok(status) => IpcResponse::DriveStatus(status),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::UnmountDrive => IpcResponse::DriveStatus(state.unmount_drive()),
        IpcRequest::SetDriveReadOnly { read_only } => {
            IpcResponse::DriveStatus(state.set_drive_read_only(read_only))
        }
        IpcRequest::ListRecentMedia { limit } => {
            match state.list_recent_media(limit.unwrap_or(12)).await {
                Ok(items) => IpcResponse::RecentMedia { items },
                Err(message) => IpcResponse::Error { message },
            }
        }
        IpcRequest::Shutdown => {
            state.clear_session_state();
            IpcResponse::Ack
        }
        other => dispatch_m3_request(state, other),
    }
}

fn dispatch_m3_request(state: &DaemonState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::GetClipboardStatus => IpcResponse::ClipboardStatus(state.clipboard_status()),
        IpcRequest::SetClipboardPaused { paused } => {
            IpcResponse::ClipboardStatus(state.set_clipboard_paused(paused))
        }
        IpcRequest::PushClipboardText { text, sensitive } => {
            let (outcome, status) = state.push_clipboard_text(&text, sensitive);
            IpcResponse::ClipboardPushResult {
                outcome: outcome.to_owned(),
                status,
            }
        }
        IpcRequest::ListNotifications => IpcResponse::Notifications {
            items: state.list_notifications(),
        },
        IpcRequest::DismissNotification { key } => IpcResponse::NotificationDismissed {
            dismissed: state.dismiss_notification(&key),
        },
        IpcRequest::ReplyNotification {
            key,
            action_id,
            reply_text,
        } => match state.reply_to_notification(&key, action_id.as_deref(), &reply_text) {
            Ok(request_id) => IpcResponse::NotificationReplyQueued { request_id },
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::MuteNotificationApp {
            package_name,
            muted,
        } => {
            state.set_notification_package_muted(&package_name, muted);
            IpcResponse::Notifications {
                items: state.list_notifications(),
            }
        }
        IpcRequest::SetPresentationMode { redacted } => IpcResponse::Notifications {
            items: state.set_presentation_mode(redacted),
        },
        IpcRequest::GetHubSnapshot => IpcResponse::HubSnapshot(state.hub_snapshot()),
        IpcRequest::SetRingPhone {
            active,
            max_duration_secs,
        } => IpcResponse::HubSnapshot(state.set_ring_phone(active, max_duration_secs)),
        IpcRequest::SetDndEnabled { enabled } => {
            IpcResponse::HubSnapshot(state.set_dnd_enabled(enabled))
        }
        IpcRequest::GetEnhancedModeStatus => {
            IpcResponse::EnhancedModeStatus(state.enhanced_mode_status())
        }
        IpcRequest::PairEnhancedMode {
            endpoint,
            pairing_code,
        } => match state.pair_enhanced_mode(&endpoint, &pairing_code) {
            Ok(status) => IpcResponse::EnhancedModeStatus(status),
            Err(message) => IpcResponse::Error { message },
        },
        other => dispatch_m4_request(state, other),
    }
}

fn dispatch_m4_request(state: &DaemonState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::ListApps { query } => IpcResponse::AppCatalog {
            apps: state.list_apps(query.as_deref().unwrap_or("")),
        },
        IpcRequest::SetAppPinned {
            package_name,
            pinned,
        } => IpcResponse::AppCatalog {
            apps: state.set_app_pinned(&package_name, pinned),
        },
        IpcRequest::LaunchApp {
            package_name,
            app_label,
            width_px,
            height_px,
            dpi,
        } => match state.launch_app(
            &package_name,
            app_label.as_deref(),
            width_px,
            height_px,
            dpi,
        ) {
            Ok(info) => IpcResponse::StreamSession(info),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::MirrorPhone {
            turn_phone_screen_off,
        } => match state.mirror_phone(turn_phone_screen_off) {
            Ok(info) => IpcResponse::StreamSession(info),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::ListStreamSessions => IpcResponse::StreamSessions {
            sessions: state.list_stream_sessions(),
        },
        IpcRequest::ResizeStream {
            session_id,
            width_px,
            height_px,
            dpi,
        } => match state.resize_stream(&session_id, width_px, height_px, dpi) {
            Ok(info) => IpcResponse::StreamSession(info),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::RotateStream { session_id } => match state.rotate_stream(&session_id) {
            Ok(info) => IpcResponse::StreamSession(info),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::SetStreamPaused { session_id, paused } => {
            match state.set_stream_paused(&session_id, paused) {
                Ok(info) => IpcResponse::StreamSession(info),
                Err(message) => IpcResponse::Error { message },
            }
        }
        IpcRequest::SetStreamAudio {
            session_id,
            muted,
            volume_percent,
            mic_forwarding,
        } => match state.set_stream_audio(&session_id, muted, volume_percent, mic_forwarding) {
            Ok(info) => IpcResponse::StreamSession(info),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::CloseStream { session_id } => IpcResponse::StreamClosed {
            closed: state.close_stream(&session_id, "user_closed"),
        },
        other => dispatch_m5_request(state, other),
    }
}

fn dispatch_m5_request(state: &DaemonState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::GetQuickShareStatus => {
            IpcResponse::QuickShareStatus(state.quick_share_status())
        }
        IpcRequest::SetQuickShareVisibility { mode } => {
            IpcResponse::QuickShareStatus(state.set_quick_share_visibility(mode))
        }
        IpcRequest::SetQuickShareOverride { enabled } => {
            IpcResponse::QuickShareStatus(state.set_quick_share_override(enabled))
        }
        IpcRequest::SendQuickShareFiles {
            target_peer,
            filenames,
            total_bytes,
        } => match state.send_quick_share_files(&target_peer, &filenames, total_bytes) {
            Ok(transfer) => IpcResponse::QuickShareTransfer(transfer),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::RespondQuickShareTransfer {
            transfer_id,
            accept,
        } => match state.respond_quick_share_transfer(&transfer_id, accept) {
            Ok(transfer) => IpcResponse::QuickShareTransfer(transfer),
            Err(message) => IpcResponse::Error { message },
        },
        IpcRequest::GetContinueOn => IpcResponse::ContinueOn {
            item: state.current_continue_on(),
        },
        IpcRequest::DismissContinueOn => {
            state.dismiss_continue_on();
            IpcResponse::Ack
        }
        IpcRequest::GetTransportBoostStatus => {
            IpcResponse::TransportBoostStatus(state.transport_boost_status())
        }
        IpcRequest::SetUsbCableAttached {
            connected,
            usb_serial,
        } => IpcResponse::TransportBoostStatus(
            state.set_usb_cable_attached(connected, usb_serial.as_deref()),
        ),
        _ => IpcResponse::Error {
            message: "unexpected IPC request".to_owned(),
        },
    }
}

async fn write_ipc_json<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> io::Result<()> {
    let payload =
        serde_json::to_vec(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC payload exceeds maximum size",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IPC payload too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    Ok(())
}

async fn read_ipc_json<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame length {len} exceeds maximum {MAX_IPC_FRAME_BYTES}"),
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 || !hex.is_ascii() {
        return Err(format!("expected {} ASCII hex characters", N * 2));
    }
    let mut out = [0u8; N];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "invalid UTF-8 hex".to_owned())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex digit".to_owned())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use gbridge_crypto::{DeviceIdentity, PairingSession};

    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    #[cfg_attr(windows, allow(unused_variables))]
    fn test_endpoint(temp_dir: &tempfile::TempDir, name: &str) -> String {
        #[cfg(unix)]
        {
            temp_dir
                .path()
                .join(format!("{name}.sock"))
                .to_string_lossy()
                .into_owned()
        }
        #[cfg(windows)]
        {
            let pid = std::process::id();
            format!(r"\\.\pipe\gbridge-test-{pid}-{name}")
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn authenticated_ipc_roundtrips_status_doctor_pairing_and_revocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let endpoint = test_endpoint(&dir, "roundtrip");
        let state = Arc::new(DaemonState::initialize_ephemeral().expect("daemon state"));
        let server =
            IpcServer::start(endpoint.clone(), Arc::clone(&state)).expect("start ipc server");

        // 1. Ping & Status
        let pong = send_ipc_request(&endpoint, &IpcRequest::Ping)
            .await
            .expect("ping");
        assert!(matches!(
            pong,
            IpcResponse::Pong {
                protocol_version: 1,
                ..
            }
        ));

        let status = send_ipc_request(&endpoint, &IpcRequest::GetStatus)
            .await
            .expect("status");
        match status {
            IpcResponse::Status(s) => {
                assert_eq!(s.device_id, state.device_id());
                assert_eq!(s.paired_peers.len(), 0);
            }
            other => panic!("unexpected status response: {other:?}"),
        }

        // 2. Doctor over IPC
        let doc = send_ipc_request(&endpoint, &IpcRequest::RunDoctor)
            .await
            .expect("doctor");
        assert!(matches!(doc, IpcResponse::Doctor(report) if report.is_healthy()));

        // 3. Start pairing & confirm with a simulated Pixel peer
        let started = send_ipc_request(
            &endpoint,
            &IpcRequest::StartPairing {
                endpoint_hint: Some("127.0.0.1:42420".to_owned()),
            },
        )
        .await
        .expect("start pairing");
        assert!(
            matches!(started, IpcResponse::PairingStarted(ref info) if info.qr_uri.starts_with("gbridge://pair/v1?"))
        );

        let pixel = DeviceIdentity::generate().expect("pixel");
        let pixel_sess = PairingSession::start(&pixel).expect("pixel sess");
        let pixel_contrib = pixel_sess.local_contribution();

        let completed = send_ipc_request(
            &endpoint,
            &IpcRequest::ConfirmPairing {
                peer_display_name: "Pixel 10 Pro".to_owned(),
                peer_ed25519_pub_hex: to_hex(&pixel_contrib.ed25519_public_key),
                peer_x25519_pub_hex: to_hex(&pixel_contrib.x25519_ephemeral_public_key),
                peer_nonce_hex: to_hex(&pixel_contrib.nonce),
                sas_confirmed: true,
            },
        )
        .await
        .expect("confirm pairing");
        let peer_fp = match completed {
            IpcResponse::PairingCompleted(info) => {
                assert_eq!(info.sas_code.len(), 7);
                assert_eq!(info.peer.display_name, "Pixel 10 Pro");
                info.peer.fingerprint_hex
            }
            other => panic!("expected PairingCompleted, got {other:?}"),
        };

        // 4. Mount drive, toggle read-only, fetch recent media, then verify revoke auto-unmounts
        let storage_dir = tempfile::tempdir().expect("storage");
        std::fs::create_dir_all(storage_dir.path().join("DCIM/Camera")).expect("mkdir camera");
        std::fs::write(
            storage_dir.path().join("DCIM/Camera/PXL_001.jpg"),
            b"jpg-bytes",
        )
        .expect("write photo");
        let backend = Arc::new(
            gbridge_vfs::LocalSandboxBackend::new(storage_dir.path(), "Pixel 10 Pro")
                .expect("sandbox"),
        );
        let engine = gbridge_vfs::VfsEngine::new(
            backend,
            &tokio::runtime::Handle::current(),
            gbridge_vfs::VfsEngineConfig::default(),
        );
        state.attach_vfs_engine(engine);

        #[cfg(unix)]
        let mount_target = dir.path().join("mnt-pixel").to_string_lossy().into_owned();
        #[cfg(windows)]
        let mount_target = "P:".to_owned();

        let mounted = send_ipc_request(
            &endpoint,
            &IpcRequest::MountDrive {
                mount_point: Some(mount_target),
                volume_label: Some("Pixel 10 Pro".to_owned()),
            },
        )
        .await
        .expect("mount drive");
        assert!(matches!(mounted, IpcResponse::DriveStatus(ref d) if d.mounted));

        let ro = send_ipc_request(&endpoint, &IpcRequest::SetDriveReadOnly { read_only: true })
            .await
            .expect("set readonly");
        assert!(matches!(ro, IpcResponse::DriveStatus(ref d) if d.read_only));

        let media = send_ipc_request(&endpoint, &IpcRequest::ListRecentMedia { limit: Some(10) })
            .await
            .expect("recent media");
        assert!(
            matches!(media, IpcResponse::RecentMedia { ref items } if items.len() == 1 && items[0].name == "PXL_001.jpg")
        );

        // 5. List & revoke peer -> must immediately unmount Virtual Drive (`FR-PAIR-006`)
        let list = send_ipc_request(&endpoint, &IpcRequest::ListPairedPeers)
            .await
            .expect("list peers");
        assert!(matches!(list, IpcResponse::PairedPeers { peers } if peers.len() == 1));

        let revoked = send_ipc_request(
            &endpoint,
            &IpcRequest::RevokePeer {
                fingerprint_hex: peer_fp,
            },
        )
        .await
        .expect("revoke");
        assert_eq!(revoked, IpcResponse::PeerRevoked { revoked: true });
        assert_eq!(state.list_paired_peers().len(), 0);
        assert!(
            !state.drive_status().mounted,
            "revoking paired peer must immediately unmount active drive"
        );

        server.stop();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linux_socket_enforces_0600_mode_and_0700_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("secure-ipc");
        let endpoint = sub.join("core.sock").to_string_lossy().into_owned();
        let state = Arc::new(DaemonState::initialize_ephemeral().expect("state"));
        let server = IpcServer::start(endpoint.clone(), state).expect("start unix ipc");

        let dir_mode = std::fs::metadata(&sub)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::metadata(&endpoint)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "IPC directory must be owner-only 0700");
        assert_eq!(sock_mode, 0o600, "IPC socket must be owner-only 0600");

        server.stop();
    }

    #[tokio::test]
    async fn rejects_oversized_ipc_frame_header() {
        let oversized = (u32::try_from(MAX_IPC_FRAME_BYTES).expect("u32") + 1).to_be_bytes();
        let mut reader: &[u8] = &oversized;
        let res: io::Result<IpcRequest> = read_ipc_json(&mut reader).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn m3_ipc_handles_clipboard_privacy_notifications_hub_enhanced_mode_and_revoke_cleanup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let endpoint = test_endpoint(&dir, "m3-ipc");
        let state = Arc::new(DaemonState::initialize_ephemeral().expect("daemon state"));
        let server =
            IpcServer::start(endpoint.clone(), Arc::clone(&state)).expect("start ipc server");

        // Pair a simulated Pixel peer so we can verify RevokePeer purges M3 state cleanly
        let _ = send_ipc_request(
            &endpoint,
            &IpcRequest::StartPairing {
                endpoint_hint: None,
            },
        )
        .await
        .expect("start pairing");
        let pixel = DeviceIdentity::generate().expect("pixel");
        let pixel_sess = PairingSession::start(&pixel).expect("pixel sess");
        let c = pixel_sess.local_contribution();
        let IpcResponse::PairingCompleted(paired) = send_ipc_request(
            &endpoint,
            &IpcRequest::ConfirmPairing {
                peer_display_name: "Pixel 10 Pro".to_owned(),
                peer_ed25519_pub_hex: to_hex(&c.ed25519_public_key),
                peer_x25519_pub_hex: to_hex(&c.x25519_ephemeral_public_key),
                peer_nonce_hex: to_hex(&c.nonce),
                sas_confirmed: true,
            },
        )
        .await
        .expect("pair") else {
            panic!("expected PairingCompleted");
        };

        // 1. Sensitive clipboard push is dropped with 0 offers sent (`FR-CLIP-004`)
        let secret_push = send_ipc_request(
            &endpoint,
            &IpcRequest::PushClipboardText {
                text: "Bitwarden-Master-Secret!".to_owned(),
                sensitive: true,
            },
        )
        .await
        .expect("secret push");
        assert!(matches!(
            secret_push,
            IpcResponse::ClipboardPushResult {
                ref outcome,
                ref status
            } if outcome == "dropped_sensitive" && status.sent_count == 0 && status.suppressed_sensitive_count == 1
        ));

        let normal_push = send_ipc_request(
            &endpoint,
            &IpcRequest::PushClipboardText {
                text: "hello from desktop".to_owned(),
                sensitive: false,
            },
        )
        .await
        .expect("normal push");
        assert!(matches!(
            normal_push,
            IpcResponse::ClipboardPushResult {
                ref outcome,
                ref status
            } if outcome == "queued_offer" && status.sent_count == 1
        ));

        // 2. Notification with EN OTP + inline reply + presentation redaction
        assert!(state.notification_store().upsert_from_wire(
            &gbridge_proto::v1::NotificationItem {
                key: "k-otp".to_owned(),
                package_name: "com.google.android.apps.messaging".to_owned(),
                app_label: "Messages".to_owned(),
                title: "Google".to_owned(),
                body: "G-482917 is your Google verification code.".to_owned(),
                posted_unix_ms: 1_760_000_000_000,
                ongoing: false,
                silent: false,
                category: "msg".to_owned(),
                actions: vec![gbridge_proto::v1::NotificationAction {
                    action_id: "reply-0".to_owned(),
                    label: "Reply".to_owned(),
                    supports_inline_reply: true,
                    reply_placeholder: "Message...".to_owned(),
                }],
                detected_otp: String::new(),
            }
        ));

        let notifs = send_ipc_request(&endpoint, &IpcRequest::ListNotifications)
            .await
            .expect("list notifs");
        assert!(matches!(
            notifs,
            IpcResponse::Notifications { ref items }
                if items.len() == 1 && items[0].detected_otp.as_deref() == Some("482917")
        ));

        let reply = send_ipc_request(
            &endpoint,
            &IpcRequest::ReplyNotification {
                key: "k-otp".to_owned(),
                action_id: None,
                reply_text: "Received!".to_owned(),
            },
        )
        .await
        .expect("reply");
        assert!(matches!(
            reply,
            IpcResponse::NotificationReplyQueued { request_id: 1 }
        ));

        let redacted = send_ipc_request(
            &endpoint,
            &IpcRequest::SetPresentationMode { redacted: true },
        )
        .await
        .expect("redact");
        assert!(matches!(
            redacted,
            IpcResponse::Notifications { ref items }
                if items.len() == 1 && items[0].body_redacted && items[0].detected_otp.is_none()
        ));

        // 3. Hub Ring + DND + Enhanced Mode (rejects port 5555, accepts valid TLS port)
        let ring = send_ipc_request(
            &endpoint,
            &IpcRequest::SetRingPhone {
                active: true,
                max_duration_secs: Some(30),
            },
        )
        .await
        .expect("ring");
        assert!(matches!(ring, IpcResponse::HubSnapshot(ref h) if h.ring_active));

        let dnd = send_ipc_request(&endpoint, &IpcRequest::SetDndEnabled { enabled: true })
            .await
            .expect("dnd");
        assert!(matches!(dnd, IpcResponse::HubSnapshot(ref h) if h.dnd_enabled));

        let bad_adb = send_ipc_request(
            &endpoint,
            &IpcRequest::PairEnhancedMode {
                endpoint: "192.168.1.42:5555".to_owned(),
                pairing_code: "482917".to_owned(),
            },
        )
        .await
        .expect("bad adb");
        assert!(matches!(bad_adb, IpcResponse::Error { ref message } if message.contains("5555")));

        let ok_adb = send_ipc_request(
            &endpoint,
            &IpcRequest::PairEnhancedMode {
                endpoint: "192.168.1.42:39481".to_owned(),
                pairing_code: "482 917".to_owned(),
            },
        )
        .await
        .expect("ok adb");
        assert!(matches!(
            ok_adb,
            IpcResponse::EnhancedModeStatus(ref s) if s.clipboard_auto_sync_available
        ));

        // 4. M4 Cast My Apps: launch app, rotate, pause, mirror, then verify RevokePeer closes all
        let _ = state.app_catalog().upsert(AppEntry {
            package_name: "com.whatsapp".to_owned(),
            label: "WhatsApp".to_owned(),
            icon_bytes_len: 128,
            pinned: false,
            last_launched_unix_ms: 1000,
            supports_resizable_display: true,
        });
        let launched = send_ipc_request(
            &endpoint,
            &IpcRequest::LaunchApp {
                package_name: "com.whatsapp".to_owned(),
                app_label: None,
                width_px: None,
                height_px: None,
                dpi: None,
            },
        )
        .await
        .expect("launch whatsapp");
        let sess_id = match launched {
            IpcResponse::StreamSession(ref info) => {
                assert_eq!(info.app_label, "WhatsApp");
                info.session_id.clone()
            }
            other => panic!("expected StreamSession, got {other:?}"),
        };
        let rotated = send_ipc_request(
            &endpoint,
            &IpcRequest::RotateStream {
                session_id: sess_id,
            },
        )
        .await
        .expect("rotate");
        assert!(matches!(
            rotated,
            IpcResponse::StreamSession(ref info) if info.width_px == 1080 && info.height_px == 540
        ));

        // 5. RevokePeer immediately clears notifications, ring/DND, enhanced mode, and streams (`FR-PAIR-006`)
        let _ = send_ipc_request(
            &endpoint,
            &IpcRequest::RevokePeer {
                fingerprint_hex: paired.peer.fingerprint_hex,
            },
        )
        .await
        .expect("revoke");
        assert_eq!(state.list_notifications().len(), 0);
        assert!(!state.hub_snapshot().ring_active);
        assert!(!state.hub_snapshot().dnd_enabled);
        assert!(!state.enhanced_mode_status().clipboard_auto_sync_available);
        assert_eq!(state.list_stream_sessions().len(), 0);
        assert_eq!(state.list_apps("").len(), 0);

        server.stop();
    }
}
