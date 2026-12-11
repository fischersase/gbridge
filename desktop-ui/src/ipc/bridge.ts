// Typed IPC bridge for `gbridge v5.0.0` Zero-Click Single-Window Phone App Frame.
// Private identity keys and ephemeral X25519 private keys NEVER cross this boundary (NFR-SEC-002).

export interface PairedPeerSummary {
  device_id: string;
  fingerprint_hex: string;
  display_name: string;
}

export interface DaemonStatus {
  app_version: string;
  platform: string;
  protocol_version: number;
  device_id: string;
  pairing_in_progress: boolean;
  paired_peers: PairedPeerSummary[];
}

export interface DriveStatus {
  mounted: boolean;
  mount_point: string;
  volume_label: string;
  read_only: boolean;
  layout_mode: "curated" | "direct_root";
  driver_ready: boolean;
  driver_name: string;
}

export interface BatteryTelemetry {
  percent: number;
  charging: boolean;
  power_save_mode: boolean;
  observed_unix_ms: number;
}

export interface NetworkTelemetry {
  kind: "unknown" | "wifi" | "cellular" | "ethernet" | "offline";
  signal_bars: number;
  transport_label: string;
  link_speed_mbps: number;
  usb_connected: boolean;
}

export interface HubSnapshot {
  battery: BatteryTelemetry | null;
  network: NetworkTelemetry | null;
  dnd_enabled: boolean;
  dnd_updated_unix_ms: number;
  ring_active: boolean;
  ring_status_message: string | null;
}

export interface AppEntry {
  package_name: string;
  label: string;
  icon_bytes_len: number;
  icon_data_url?: string | null;
  pinned: boolean;
  last_launched_unix_ms: number;
  supports_resizable_display: boolean;
}

export interface DiscoveredPhone {
  host: string;
  tcp_port: number;
  device_id: string;
  ed25519_pub_hex: string;
  model_name: string;
  enroll_x25519_pub_hex?: string | null;
  oidc_tag_hex?: string | null;
  same_google_account?: boolean;
  stun_endpoint?: string | null;
  relay_available?: boolean;
  transport_hint?: "local_wifi" | "direct_p2p" | "encrypted_relay" | string;
}

export interface TransportStatus {
  active_mode: "local_wifi" | "direct_p2p" | "encrypted_relay" | "usb3_boost" | string;
  transport_label: string;
  usb_cable_connected: boolean;
  throughput_mbps: number;
  seamless_migrations: number;
}

export interface LanPairResult {
  model_name: string;
  host: string;
  phone_id: string;
  drive: DriveStatus;
  drive_error: string | null;
}

export interface ApprovalPromptStatus {
  status: "pending_approval" | "approved" | "declined_or_expired";
  model_name: string;
  shield_code: string;
  paired: LanPairResult | null;
}

export interface GoogleAccountStatus {
  signed_in: boolean;
  email: string | null;
  display_name: string | null;
  client_id_configured: boolean;
  token_fresh?: boolean;
}

export type InlineDisplayMode = "virtual_app" | "physical_mirror";
export type StreamEngineKind = "lan_single_window";

export type StreamRuntimeState =
  "idle" | "streaming" | "accessibility_required" | "phone_locked" | "secure_window";

export type StreamMediaControlAction = "previous" | "play_pause" | "next";

export interface ScreenTextWordRect {
  w: string;
  r: [number, number, number, number];
}

export interface ScreenTextBlockItem {
  id: number;
  text: string;
  rect: [number, number, number, number];
  words: ScreenTextWordRect[];
}

export interface ScreenTextMapResponse {
  blocks: ScreenTextBlockItem[];
}

export interface StreamRuntimeHint {
  state: StreamRuntimeState;
  target_package: string;
  input_ready: boolean;
}

export interface StreamSessionInfo {
  session_id: string;
  package_name: string;
  app_label: string;
  mode: "app_window";
  display_mode?: InlineDisplayMode;
  engine?: StreamEngineKind;
  width?: number;
  height?: number;
}

export interface SystemThemePalette {
  accent_hex: string;
  bg_hex: string;
  surface_hex: string;
  surface_hover_hex: string;
  pill_hex: string;
  text_hex: string;
  text_muted_hex: string;
  accent_ui_hex: string;
  on_accent_hex: string;
  border_css: string;
  tile_hover_css: string;
  light_mode: boolean;
}

export type StreamNavAction = "back" | "home" | "recents" | "copy" | "cut";

export interface PrivacyConsentStatus {
  legal_accepted: boolean;
  policy_version: string;
  analytics_opt_in: boolean;
  cohort_id: string | null;
  legal_base_url: string;
}

export interface FeedbackAttachmentInput {
  filename: string;
  mimeType: string;
  dataBase64: string;
}

export interface FeedbackSubmitInput {
  kind: "bug" | "idea" | "other";
  message: string;
  route?: string;
  forceSubmit?: boolean;
  attachments?: FeedbackAttachmentInput[];
}

export interface FeedbackSubmitResult {
  status: "accepted" | "needs_confirmation";
  queued_offline: boolean;
  reason: string | null;
  reference_code: string | null;
}

export interface TransferNotice {
  seq: number;
  kind: "copied_url" | "opened_url" | "saved_file" | "sent_to_phone";
  label: string;
  url: string | null;
  saved_path: string | null;
}

export interface DaemonBridge {
  getStatus(): Promise<DaemonStatus>;
  discoverLanPhones(): Promise<DiscoveredPhone[]>;
  requestPhoneApproval(
    host: string,
    ed25519PubHex?: string,
    enrollX25519PubHex?: string,
  ): Promise<ApprovalPromptStatus>;
  pollPhoneApproval(): Promise<ApprovalPromptStatus>;
  enrollQrToken(qrUri: string): Promise<LanPairResult>;
  getGoogleAccount(): Promise<GoogleAccountStatus>;
  signInWithGoogle(): Promise<GoogleAccountStatus>;
  signOutGoogle?(): Promise<GoogleAccountStatus>;
  hidePopover(): Promise<void>;
  startWindowDrag(): Promise<void>;
  minimizeWindow(): Promise<void>;
  closeWindow(): Promise<void>;
  lockPhone(): Promise<boolean>;
  setWindowOrientation(landscape: boolean): Promise<void>;
  getSystemTheme(): Promise<SystemThemePalette>;
  revokePeer(fingerprintHex: string): Promise<boolean>;
  getDriveStatus(): Promise<DriveStatus>;
  openDriveInExplorer(): Promise<DriveStatus>;
  installWinFspDriver(): Promise<DriveStatus>;
  getHubSnapshot(): Promise<HubSnapshot>;
  getTransportStatus?(): Promise<TransportStatus>;
  setRingPhone(active: boolean): Promise<HubSnapshot>;
  listApps(query?: string, forceRefresh?: boolean): Promise<AppEntry[]>;
  launchApp(packageName: string, appLabel?: string): Promise<StreamSessionInfo>;
  getStreamRuntimeHint(): Promise<StreamRuntimeHint>;
  stopInlineStream(): Promise<void>;
  pullVideoPackets(sessionId: string, afterSeq: number): Promise<ArrayBuffer>;
  sendStreamTouch(
    action: number,
    x: number,
    y: number,
    width: number,
    height: number,
    buttons: number,
  ): Promise<void>;
  sendStreamDrag?(
    startX: number,
    startY: number,
    endX: number,
    endY: number,
    width: number,
    height: number,
    durationMs: number,
  ): Promise<void>;
  sendStreamScroll(
    x: number,
    y: number,
    width: number,
    height: number,
    hscroll: number,
    vscroll: number,
  ): Promise<void>;
  sendStreamKey(action: number, keycode: number, metaState: number): Promise<void>;
  sendStreamText(text: string): Promise<void>;
  sendStreamClipboardPaste(fallbackText?: string): Promise<boolean>;
  sendStreamNav(navAction: StreamNavAction): Promise<void>;
  copyStreamTextAt(
    x: number,
    y: number,
    width: number,
    height: number,
    cut?: boolean,
  ): Promise<string | null>;
  setStreamDimensions?(width: number, height: number): Promise<void>;
  setTrueFullscreen?(fullscreen: boolean, width?: number, height?: number): Promise<boolean>;
  startPcMic?(): Promise<string>;
  stopPcMic?(): Promise<void>;
  pollPcMicText?(): Promise<string[]>;
  toggleBluetoothAudioSink?(enabled: boolean): Promise<string>;
  getStreamTextMap?(): Promise<ScreenTextMapResponse>;
  commitCopiedText?(text: string): Promise<boolean>;
  pullAudioPackets?(sessionId: string, afterSeq: number): Promise<ArrayBuffer>;
  setPcAudioEnabled?(enabled: boolean): Promise<string>;
  sendStreamMediaControl?(action: StreamMediaControlAction): Promise<boolean>;
  getPrivacyConsent?(): Promise<PrivacyConsentStatus>;
  setPrivacyConsent?(
    legalAccepted: boolean,
    analyticsOptIn: boolean,
  ): Promise<PrivacyConsentStatus>;
  deleteDiagnosticData?(): Promise<PrivacyConsentStatus>;
  trackUiEvent?(eventName: string, durationMs?: number, modeTag?: string): Promise<boolean>;
  submitFeedback?(input: FeedbackSubmitInput): Promise<FeedbackSubmitResult>;
  getLatestTransferNotice?(): Promise<TransferNotice | null>;
  openExternalUrl?(url: string): Promise<boolean>;
  openDownloadedFile?(savedPath: string, revealInFolder: boolean): Promise<boolean>;
  checkForUpdate?(): Promise<UpdateInfo>;
  getUpdateProgress?(): Promise<UpdateProgress>;
  skipUpdateVersion?(version: string): Promise<boolean>;
  installUpdate?(): Promise<UpdateInstallResult>;
}

export interface UpdateInfo {
  update_available: boolean;
  skipped: boolean;
  current_version: string;
  latest_version: string;
  tag: string;
  name: string;
  notes: string;
  published_at: string;
  release_url: string;
  asset_name: string;
  download_url: string;
  sums_url: string;
  size_bytes: number;
  platform: string;
}

export interface UpdateProgress {
  active: boolean;
  stage: string;
  received: number;
  total: number;
  percent: number;
  error: string | null;
}

export interface UpdateInstallResult {
  ok: boolean;
  verified: boolean;
  file_path: string | null;
  error: string | null;
}

interface TauriInternals {
  invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
}

function getTauriInternals(): TauriInternals | null {
  if (typeof window === "undefined") {
    return null;
  }
  const maybe = (window as unknown as { __TAURI_INTERNALS__?: TauriInternals }).__TAURI_INTERNALS__;
  return maybe && typeof maybe.invoke === "function" ? maybe : null;
}

function normalizeBinaryBuffer(raw: ArrayBuffer | Uint8Array | number[]): ArrayBuffer {
  if (raw instanceof ArrayBuffer) {
    return raw;
  }
  if (raw instanceof Uint8Array) {
    const copy = new Uint8Array(raw.byteLength);
    copy.set(raw);
    return copy.buffer;
  }
  return new Uint8Array(raw).buffer;
}

const DEFAULT_PREVIEW_APPS: AppEntry[] = [
  {
    package_name: "com.whatsapp",
    label: "WhatsApp",
    icon_bytes_len: 1024,
    pinned: true,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.chess",
    label: "Chess.com",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.google.android.apps.photos",
    label: "Photos",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.google.android.apps.maps",
    label: "Maps",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.spotify.music",
    label: "Spotify",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.google.android.youtube",
    label: "YouTube",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.duolingo",
    label: "Duolingo",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
  {
    package_name: "com.android.chrome",
    label: "Chrome",
    icon_bytes_len: 1024,
    pinned: false,
    last_launched_unix_ms: 0,
    supports_resizable_display: true,
  },
];

function createMockEmptyVideoBatch(): ArrayBuffer {
  const buf = new ArrayBuffer(19);
  const view = new DataView(buf);
  view.setBigUint64(0, 0n, false);
  view.setUint32(8, 1080, false);
  view.setUint32(12, 2400, false);
  view.setUint8(16, 0);
  view.setUint16(17, 0, false);
  return buf;
}

function createMockEmptyAudioBatch(): ArrayBuffer {
  const buf = new ArrayBuffer(15);
  const view = new DataView(buf);
  view.setBigUint64(0, 0n, false);
  view.setUint32(8, 48000, false);
  view.setUint8(12, 2);
  view.setUint8(13, 1);
  view.setUint8(14, 0);
  return buf;
}

export function createDefaultDaemonBridge(
  initialDeviceLabel?: string,
  initialApps?: AppEntry[],
  options?: { initialLegalAccepted?: boolean },
): DaemonBridge {
  const tauri = getTauriInternals();
  if (tauri) {
    return {
      getStatus: () => tauri.invoke<DaemonStatus>("daemon_get_status"),
      discoverLanPhones: () => tauri.invoke<DiscoveredPhone[]>("daemon_discover_lan_phones"),
      requestPhoneApproval: (host, ed25519PubHex, enrollX25519PubHex) =>
        tauri.invoke<ApprovalPromptStatus>("daemon_request_phone_approval", {
          host,
          ed25519PubHex,
          enrollX25519PubHex,
        }),
      pollPhoneApproval: () => tauri.invoke<ApprovalPromptStatus>("daemon_poll_phone_approval"),
      enrollQrToken: (qrUri) => tauri.invoke<LanPairResult>("daemon_enroll_qr_token", { qrUri }),
      getGoogleAccount: () => tauri.invoke<GoogleAccountStatus>("daemon_get_google_account"),
      signInWithGoogle: () => tauri.invoke<GoogleAccountStatus>("daemon_sign_in_with_google"),
      signOutGoogle: () => tauri.invoke<GoogleAccountStatus>("daemon_sign_out_google"),
      hidePopover: () => tauri.invoke<void>("daemon_hide_popover"),
      startWindowDrag: () => tauri.invoke<void>("daemon_start_window_drag"),
      minimizeWindow: () => tauri.invoke<void>("daemon_minimize_window"),
      closeWindow: () => tauri.invoke<void>("daemon_close_window"),
      lockPhone: () => tauri.invoke<boolean>("daemon_lock_phone"),
      setWindowOrientation: (landscape) =>
        tauri.invoke<void>("daemon_set_window_orientation", { landscape }),
      getSystemTheme: () => tauri.invoke<SystemThemePalette>("daemon_get_system_theme"),
      revokePeer: (fingerprintHex) =>
        tauri.invoke<boolean>("daemon_revoke_peer", { fingerprintHex }),
      getDriveStatus: () => tauri.invoke<DriveStatus>("daemon_get_drive_status"),
      openDriveInExplorer: () => tauri.invoke<DriveStatus>("daemon_open_drive_in_explorer"),
      installWinFspDriver: () => tauri.invoke<DriveStatus>("daemon_install_winfsp"),
      getHubSnapshot: () => tauri.invoke<HubSnapshot>("daemon_get_hub_snapshot"),
      getTransportStatus: () => tauri.invoke<TransportStatus>("daemon_get_transport_status"),
      setRingPhone: (active) => tauri.invoke<HubSnapshot>("daemon_set_ring_phone", { active }),
      listApps: (query = "", forceRefresh = false) =>
        tauri.invoke<AppEntry[]>("daemon_list_apps", { query, forceRefresh }),
      launchApp: (packageName, appLabel) =>
        tauri.invoke<StreamSessionInfo>("daemon_launch_app", { packageName, appLabel }),
      getStreamRuntimeHint: () => tauri.invoke<StreamRuntimeHint>("daemon_get_stream_runtime_hint"),
      stopInlineStream: () => tauri.invoke<void>("daemon_stop_inline_stream"),
      pullVideoPackets: async (sessionId, afterSeq) => {
        const raw = await tauri.invoke<ArrayBuffer | Uint8Array | number[]>(
          "daemon_pull_video_packets",
          { sessionId, afterSeq },
        );
        return normalizeBinaryBuffer(raw);
      },
      sendStreamTouch: (action, x, y, width, height, buttons) =>
        tauri.invoke<void>("daemon_stream_touch", { action, x, y, width, height, buttons }),
      sendStreamDrag: (startX, startY, endX, endY, width, height, durationMs) =>
        tauri.invoke<void>("daemon_stream_drag", {
          startX,
          startY,
          endX,
          endY,
          width,
          height,
          durationMs,
        }),
      sendStreamScroll: (x, y, width, height, hscroll, vscroll) =>
        tauri.invoke<void>("daemon_stream_scroll", { x, y, width, height, hscroll, vscroll }),
      sendStreamKey: (action, keycode, metaState) =>
        tauri.invoke<void>("daemon_stream_key", { action, keycode, metaState }),
      sendStreamText: (text) => tauri.invoke<void>("daemon_stream_text", { text }),
      sendStreamClipboardPaste: (fallbackText) =>
        tauri.invoke<boolean>("daemon_stream_clipboard_paste", { fallbackText }),
      sendStreamNav: (navAction) => tauri.invoke<void>("daemon_stream_nav", { navAction }),
      copyStreamTextAt: (x, y, width, height, cut = false) =>
        tauri.invoke<string | null>("daemon_stream_copy_at", { x, y, width, height, cut }),
      setStreamDimensions: (width, height) =>
        tauri.invoke<void>("daemon_set_stream_dimensions", { width, height }),
      setTrueFullscreen: (fullscreen, width, height) =>
        tauri.invoke<boolean>("daemon_set_true_fullscreen", { fullscreen, width, height }),
      startPcMic: () => tauri.invoke<string>("daemon_start_pc_mic"),
      stopPcMic: () => tauri.invoke<void>("daemon_stop_pc_mic"),
      pollPcMicText: () => tauri.invoke<string[]>("daemon_poll_pc_mic_text"),
      toggleBluetoothAudioSink: (enabled) =>
        tauri.invoke<string>("daemon_toggle_bt_audio_sink", { enabled }),
      getStreamTextMap: () => tauri.invoke<ScreenTextMapResponse>("daemon_get_stream_text_map"),
      commitCopiedText: (text) => tauri.invoke<boolean>("daemon_commit_copied_text", { text }),
      pullAudioPackets: async (sessionId, afterSeq) => {
        const raw = await tauri.invoke<ArrayBuffer | Uint8Array | number[]>(
          "daemon_pull_audio_packets",
          { sessionId, afterSeq },
        );
        return normalizeBinaryBuffer(raw);
      },
      setPcAudioEnabled: (enabled) =>
        tauri.invoke<string>("daemon_set_pc_audio_enabled", { enabled }),
      sendStreamMediaControl: (action) =>
        tauri.invoke<boolean>("daemon_stream_media_control", { action }),
      getPrivacyConsent: () => tauri.invoke<PrivacyConsentStatus>("daemon_get_privacy_consent"),
      setPrivacyConsent: (legalAccepted, analyticsOptIn) =>
        tauri.invoke<PrivacyConsentStatus>("daemon_set_privacy_consent", {
          legalAccepted,
          analyticsOptIn,
        }),
      deleteDiagnosticData: () =>
        tauri.invoke<PrivacyConsentStatus>("daemon_delete_diagnostic_data"),
      trackUiEvent: (eventName, durationMs, modeTag) =>
        tauri.invoke<boolean>("daemon_track_ui_event", { eventName, durationMs, modeTag }),
      submitFeedback: (input) =>
        tauri.invoke<FeedbackSubmitResult>("daemon_submit_feedback", { input }),
      getLatestTransferNotice: () =>
        tauri.invoke<TransferNotice | null>("daemon_get_latest_transfer_notice"),
      openExternalUrl: (url) => tauri.invoke<boolean>("daemon_open_external_url", { url }),
      openDownloadedFile: (savedPath, revealInFolder) =>
        tauri.invoke<boolean>("daemon_open_downloaded_file", { savedPath, revealInFolder }),
      checkForUpdate: () => tauri.invoke<UpdateInfo>("daemon_check_update"),
      getUpdateProgress: () => tauri.invoke<UpdateProgress>("daemon_get_update_progress"),
      skipUpdateVersion: (version) =>
        tauri.invoke<boolean>("daemon_skip_update_version", { version }),
      installUpdate: () => tauri.invoke<UpdateInstallResult>("daemon_install_update"),
    };
  }

  let peers: PairedPeerSummary[] = initialDeviceLabel
    ? [
        {
          device_id: "a1b2c3d4e5f60708",
          fingerprint_hex: "a1b2c3d4e5f60708".repeat(4),
          display_name: initialDeviceLabel,
        },
      ]
    : [];

  let drive: DriveStatus = {
    mounted: Boolean(initialDeviceLabel),
    mount_point: "P:",
    volume_label: initialDeviceLabel ?? "Google Pixel 10 Pro",
    read_only: false,
    layout_mode: "direct_root",
    driver_ready: true,
    driver_name: "WinFsp",
  };

  let hub: HubSnapshot = {
    battery: {
      percent: 92,
      charging: false,
      power_save_mode: false,
      observed_unix_ms: Date.now(),
    },
    network: {
      kind: "wifi",
      signal_bars: 4,
      transport_label: "Wi-Fi 7",
      link_speed_mbps: 1200,
      usb_connected: false,
    },
    dnd_enabled: false,
    dnd_updated_unix_ms: Date.now(),
    ring_active: false,
    ring_status_message: null,
  };

  const apps: AppEntry[] = (initialApps ?? DEFAULT_PREVIEW_APPS).map((a) => ({ ...a }));
  let googleAccount: GoogleAccountStatus = {
    signed_in: false,
    email: null,
    display_name: null,
    client_id_configured: true,
    token_fresh: false,
  };
  let activeStreamPkg = "";
  let privacyConsent: PrivacyConsentStatus = {
    legal_accepted: options?.initialLegalAccepted ?? true,
    policy_version: "2026-12-09",
    analytics_opt_in: false,
    cohort_id: null,
    legal_base_url: "https://gbridge.tailc7b22c.ts.net",
  };

  return {
    async getStatus() {
      return {
        app_version: "7.0.0",
        platform: "desktop",
        protocol_version: 2,
        device_id: "0123456789abcdef",
        pairing_in_progress: false,
        paired_peers: [...peers],
      };
    },
    async discoverLanPhones() {
      return [
        {
          host: "192.168.178.34",
          tcp_port: 42421,
          device_id: "a1b2c3d4e5f60708",
          ed25519_pub_hex: "11".repeat(32),
          model_name: "Google Pixel 10 Pro",
          enroll_x25519_pub_hex: "22".repeat(32),
          same_google_account: googleAccount.signed_in,
        },
      ];
    },
    async requestPhoneApproval() {
      const peer: PairedPeerSummary = {
        device_id: "a1b2c3d4e5f60708",
        fingerprint_hex: "11".repeat(32),
        display_name: "Google Pixel 10 Pro",
      };
      peers = [peer];
      drive = { ...drive, mounted: true, volume_label: peer.display_name };
      return {
        status: "approved",
        model_name: peer.display_name,
        shield_code: "A7•4F",
        paired: {
          model_name: peer.display_name,
          host: "192.168.178.34",
          phone_id: peer.device_id,
          drive,
          drive_error: null,
        },
      };
    },
    async pollPhoneApproval() {
      return {
        status: "approved",
        model_name: "Google Pixel 10 Pro",
        shield_code: "A7•4F",
        paired: null,
      };
    },
    async enrollQrToken() {
      const peer: PairedPeerSummary = {
        device_id: "a1b2c3d4e5f60708",
        fingerprint_hex: "11".repeat(32),
        display_name: "Google Pixel 10 Pro",
      };
      peers = [peer];
      drive = { ...drive, mounted: true, volume_label: peer.display_name };
      return {
        model_name: peer.display_name,
        host: "192.168.178.34",
        phone_id: peer.device_id,
        drive,
        drive_error: null,
      };
    },
    async getGoogleAccount() {
      return { ...googleAccount };
    },
    async signInWithGoogle() {
      googleAccount = {
        signed_in: true,
        email: "pixel.user@gmail.com",
        display_name: "Pixel User",
        client_id_configured: true,
        token_fresh: true,
      };
      return { ...googleAccount };
    },
    async signOutGoogle() {
      googleAccount = {
        ...googleAccount,
        signed_in: false,
        email: null,
        display_name: null,
        token_fresh: false,
      };
      return { ...googleAccount };
    },
    async hidePopover() {
      activeStreamPkg = "";
    },
    async startWindowDrag() {},
    async minimizeWindow() {
      activeStreamPkg = "";
    },
    async closeWindow() {
      activeStreamPkg = "";
    },
    async lockPhone() {
      activeStreamPkg = "";
      return true;
    },
    async setWindowOrientation() {},
    async getSystemTheme() {
      return {
        accent_hex: "#4285f4",
        bg_hex: "#1d2027",
        surface_hex: "#282d37",
        surface_hover_hex: "#323846",
        pill_hex: "#2a2f3a",
        text_hex: "#eef2f9",
        text_muted_hex: "#9ea6b5",
        accent_ui_hex: "#8ab4f8",
        on_accent_hex: "#071e45",
        border_css: "rgba(255, 255, 255, 0.11)",
        tile_hover_css: "rgba(255, 255, 255, 0.09)",
        light_mode: false,
      };
    },
    async revokePeer() {
      peers = [];
      activeStreamPkg = "";
      drive = { ...drive, mounted: false };
      googleAccount = {
        ...googleAccount,
        signed_in: false,
        email: null,
        display_name: null,
        token_fresh: false,
      };
      return true;
    },
    async getDriveStatus() {
      return { ...drive };
    },
    async openDriveInExplorer() {
      drive = { ...drive, mounted: true };
      return { ...drive };
    },
    async installWinFspDriver() {
      drive = { ...drive, mounted: true, driver_ready: true };
      return { ...drive };
    },
    async getHubSnapshot() {
      return { ...hub };
    },
    async setRingPhone(active) {
      hub = { ...hub, ring_active: active };
      return { ...hub };
    },
    async listApps(query = "") {
      const q = query.trim().toLowerCase();
      return apps.filter(
        (a) => !q || a.label.toLowerCase().includes(q) || a.package_name.toLowerCase().includes(q),
      );
    },
    async launchApp(packageName, appLabel) {
      activeStreamPkg = packageName;
      return {
        session_id: "lan-stream-1",
        package_name: packageName,
        app_label: appLabel ?? packageName,
        mode: "app_window",
        display_mode: "virtual_app",
        engine: "lan_single_window",
      };
    },
    async getStreamRuntimeHint() {
      return {
        state: activeStreamPkg ? "streaming" : "idle",
        target_package: activeStreamPkg,
        input_ready: true,
      };
    },
    async stopInlineStream() {
      activeStreamPkg = "";
    },
    async pullVideoPackets() {
      await new Promise((resolve) => setTimeout(resolve, 60));
      return createMockEmptyVideoBatch();
    },
    async sendStreamTouch() {},
    async sendStreamDrag() {},
    async sendStreamScroll() {},
    async sendStreamKey() {},
    async sendStreamText() {},
    async sendStreamClipboardPaste() {
      return true;
    },
    async sendStreamNav() {},
    async copyStreamTextAt(x) {
      return x < 0 ? null : "Kopierter App-Text";
    },
    async setStreamDimensions() {},
    async setTrueFullscreen(fullscreen) {
      return fullscreen;
    },
    async startPcMic() {
      return "listening";
    },
    async stopPcMic() {},
    async pollPcMicText() {
      return [];
    },
    async toggleBluetoothAudioSink(enabled) {
      return enabled ? "connected" : "disabled";
    },
    async getStreamTextMap() {
      return { blocks: [] };
    },
    async commitCopiedText(text) {
      return text.trim().length > 0;
    },
    async pullAudioPackets() {
      await new Promise((resolve) => setTimeout(resolve, 60));
      return createMockEmptyAudioBatch();
    },
    async setPcAudioEnabled(enabled) {
      return enabled ? "capturing" : "disabled";
    },
    async sendStreamMediaControl() {
      return true;
    },
    async getPrivacyConsent() {
      return { ...privacyConsent };
    },
    async setPrivacyConsent(legalAccepted, analyticsOptIn) {
      const effectiveOptIn = legalAccepted && analyticsOptIn;
      privacyConsent = {
        ...privacyConsent,
        legal_accepted: legalAccepted,
        analytics_opt_in: effectiveOptIn,
        cohort_id: effectiveOptIn
          ? (privacyConsent.cohort_id ?? "mockcohort0123456789abcdef012345")
          : null,
      };
      return { ...privacyConsent };
    },
    async deleteDiagnosticData() {
      privacyConsent = {
        ...privacyConsent,
        analytics_opt_in: false,
        cohort_id: null,
      };
      return { ...privacyConsent };
    },
    async trackUiEvent() {
      return privacyConsent.legal_accepted && privacyConsent.analytics_opt_in;
    },
    async submitFeedback(input) {
      if (!input.forceSubmit && input.message.trim().length < 8) {
        return {
          status: "needs_confirmation",
          queued_offline: false,
          reason: "Your message is very short — would you like to send it anyway?",
          reference_code: null,
        };
      }
      return {
        status: "accepted",
        queued_offline: false,
        reason: null,
        reference_code: "FB-101",
      };
    },
    async getLatestTransferNotice() {
      return null;
    },
    async openExternalUrl() {
      return true;
    },
    async openDownloadedFile() {
      return true;
    },
  };
}
