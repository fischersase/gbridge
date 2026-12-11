import {
  type MouseEvent as ReactMouseEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { InlinePhoneScreen } from "./components/InlinePhoneScreen";
import { FeedbackModal, PrivacyLegalModal } from "./components/FeedbackAndPrivacyModals";
import { UpdateModal } from "./components/UpdateModal";
import { type Locale, detectDefaultLocale, getMessages } from "./i18n/messages";
import {
  type AppEntry,
  type DaemonBridge,
  type DaemonStatus,
  type DiscoveredPhone,
  type DriveStatus,
  type GoogleAccountStatus,
  type HubSnapshot,
  type PrivacyConsentStatus,
  type StreamSessionInfo,
  type SystemThemePalette,
  type TransferNotice,
  type TransportStatus,
  type UpdateInfo,
  createDefaultDaemonBridge,
} from "./ipc/bridge";

export interface AppProps {
  initialLocale?: Locale;
  bridge?: DaemonBridge;
}

const MONOGRAM_COLORS = [
  "#1a73e8",
  "#1e8e3e",
  "#d93025",
  "#9334e6",
  "#e8710a",
  "#00897b",
  "#3949ab",
  "#c2185b",
];

type ThemeModePreference = "system" | "dark" | "light";
const THEME_MODE_STORAGE_KEY = "gbridge_theme_mode_v1";

function loadSavedThemeMode(): ThemeModePreference {
  if (typeof window === "undefined") return "system";
  try {
    const raw = window.localStorage.getItem(THEME_MODE_STORAGE_KEY);
    if (raw === "dark" || raw === "light" || raw === "system") {
      return raw;
    }
  } catch {
    // Ignore storage errors in restricted contexts
  }
  return "system";
}

function applySystemThemeToDocument(
  pal: SystemThemePalette,
  mode: ThemeModePreference = "system",
): void {
  if (typeof document === "undefined") {
    return;
  }
  const root = document.documentElement;
  if (mode === "light") {
    root.dataset.theme = "light";
    root.style.setProperty("--gb-bg", "#f4f6fb");
    root.style.setProperty("--gb-surface", "#ffffff");
    root.style.setProperty("--gb-surface-hover", "#edf1f8");
    root.style.setProperty("--gb-pill", "#e8edf6");
    root.style.setProperty("--gb-text", "#171c26");
    root.style.setProperty("--gb-text-muted", "#596477");
    root.style.setProperty("--gb-accent", "#1a73e8");
    root.style.setProperty("--gb-on-accent", "#ffffff");
    root.style.setProperty("--gb-border", "rgba(18, 24, 36, 0.12)");
    root.style.setProperty("--gb-tile-hover", "rgba(26, 115, 232, 0.08)");
    root.style.colorScheme = "light";
    return;
  }
  if (mode === "dark") {
    root.dataset.theme = "dark";
    root.style.setProperty("--gb-bg", "#1d2027");
    root.style.setProperty("--gb-surface", "#282d37");
    root.style.setProperty("--gb-surface-hover", "#323846");
    root.style.setProperty("--gb-pill", "#2a2f3a");
    root.style.setProperty("--gb-text", "#eef2f9");
    root.style.setProperty("--gb-text-muted", "#9ea6b5");
    root.style.setProperty("--gb-accent", pal.accent_ui_hex || "#8ab4f8");
    root.style.setProperty("--gb-on-accent", pal.on_accent_hex || "#071e45");
    root.style.setProperty("--gb-border", "rgba(255, 255, 255, 0.11)");
    root.style.setProperty("--gb-tile-hover", "rgba(255, 255, 255, 0.09)");
    root.style.colorScheme = "dark";
    return;
  }
  root.dataset.theme = pal.light_mode ? "light" : "dark";
  root.style.setProperty("--gb-bg", pal.bg_hex);
  root.style.setProperty("--gb-surface", pal.surface_hex);
  root.style.setProperty("--gb-surface-hover", pal.surface_hover_hex);
  root.style.setProperty("--gb-pill", pal.pill_hex);
  root.style.setProperty("--gb-text", pal.text_hex);
  root.style.setProperty("--gb-text-muted", pal.text_muted_hex);
  root.style.setProperty("--gb-accent", pal.accent_ui_hex);
  root.style.setProperty("--gb-on-accent", pal.on_accent_hex);
  root.style.setProperty("--gb-border", pal.border_css);
  root.style.setProperty("--gb-tile-hover", pal.tile_hover_css);
  root.style.colorScheme = pal.light_mode ? "light" : "dark";
}

function colorForPackage(pkg: string): string {
  let hash = 0;
  for (let i = 0; i < pkg.length; i += 1) {
    hash = (hash * 31 + pkg.charCodeAt(i)) | 0;
  }
  return MONOGRAM_COLORS[Math.abs(hash) % MONOGRAM_COLORS.length] ?? "#1a73e8";
}

function GbridgeAppIconSvg({ size = 18 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      aria-hidden="true"
      className="gbridge-drive-app-icon"
      data-testid="gbridge-drive-app-icon"
    >
      <rect
        x="2"
        y="2"
        width="32"
        height="32"
        rx="8.5"
        fill="color-mix(in srgb, var(--gb-accent) 34%, #13161e)"
        stroke="color-mix(in srgb, var(--gb-accent) 62%, #ffffff)"
        strokeWidth="1.1"
      />
      <rect x="24.2" y="13.2" width="1.5" height="3" rx="0.75" fill="#e8eef9" />
      <rect x="24.2" y="17.6" width="1.5" height="5" rx="0.75" fill="#e8eef9" />
      <rect x="11.2" y="5.6" width="13.6" height="24.8" rx="3.8" fill="#f3f6fc" />
      <rect x="12.5" y="6.9" width="11" height="22.2" rx="2.7" fill="var(--gb-accent)" />
      <circle cx="18" cy="8.7" r="0.9" fill="#0f1219" />
      <rect x="15.4" y="11.8" width="6.6" height="1.9" rx="0.95" fill="#ffffff" opacity="0.92" />
      <rect x="14.1" y="14.8" width="7.9" height="2.7" rx="1.25" fill="#ffffff" opacity="0.48" />
      <rect x="15.3" y="26.4" width="5.4" height="1.2" rx="0.6" fill="#ffffff" opacity="0.94" />
    </svg>
  );
}

export function App({ initialLocale, bridge }: AppProps) {
  const activeBridge = useMemo(() => bridge ?? createDefaultDaemonBridge(), [bridge]);
  const [locale, setLocale] = useState<Locale>(() => initialLocale ?? detectDefaultLocale());
  const msg = getMessages(locale);

  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [apps, setApps] = useState<AppEntry[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [quickOpen, setQuickOpen] = useState(false);
  const [activeStream, setActiveStream] = useState<StreamSessionInfo | null>(null);
  const [launchingLabel, setLaunchingLabel] = useState<string | null>(null);

  const [discoveredPhones, setDiscoveredPhones] = useState<DiscoveredPhone[]>([]);
  const [scanningWifi, setScanningWifi] = useState(false);
  const [showManualWifiPanel, setShowManualWifiPanel] = useState(false);
  const [pendingApproval, setPendingApproval] = useState<{
    modelName: string;
    shieldCode: string;
  } | null>(null);

  const [googleAccount, setGoogleAccount] = useState<GoogleAccountStatus>({
    signed_in: false,
    email: null,
    display_name: null,
    client_id_configured: true,
  });
  const [signingInGoogle, setSigningInGoogle] = useState(false);

  const [showDirectLinkBox, setShowDirectLinkBox] = useState(false);
  const [directLinkInput, setDirectLinkInput] = useState("");

  const [drive, setDrive] = useState<DriveStatus | null>(null);
  const [needsWinFspInstall, setNeedsWinFspInstall] = useState(false);
  const [hub, setHub] = useState<HubSnapshot | null>(null);
  const [transportStatus, setTransportStatus] = useState<TransportStatus | null>(null);

  const [bannerText, setBannerText] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const [textPickMode, setTextPickMode] = useState(false);
  const [pcAudioEnabled, setPcAudioEnabled] = useState(true);
  const [pcMicListening, setPcMicListening] = useState(false);
  const [isTrueFullscreen, setIsTrueFullscreen] = useState(false);
  const [fullscreenHudVisible, setFullscreenHudVisible] = useState(true);
  const [headerCopyNotice, setHeaderCopyNotice] = useState<string | null>(null);
  const speechRecRef = useRef<{ stop: () => void } | null>(null);
  const nativeMicActiveRef = useRef<boolean>(false);
  const fullscreenHudTimerRef = useRef<number | null>(null);
  const observedStreamDimsRef = useRef<{ width: number; height: number }>({
    width: 1080,
    height: 2400,
  });
  const wasLandscapeStreamRef = useRef<boolean>(false);
  const [privacyConsent, setPrivacyConsent] = useState<PrivacyConsentStatus>({
    legal_accepted: true,
    policy_version: "2026-12-09",
    analytics_opt_in: false,
    cohort_id: null,
    legal_base_url: "https://gbridge.tailc7b22c.ts.net",
  });
  const [draftLegalChecked, setDraftLegalChecked] = useState(false);
  const [draftAnalyticsChecked, setDraftAnalyticsChecked] = useState(false);
  const [feedbackModalOpen, setFeedbackModalOpen] = useState(false);
  const [legalModalOpen, setLegalModalOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [themeMode, setThemeMode] = useState<ThemeModePreference>(() => loadSavedThemeMode());
  const latestSystemThemeRef = useRef<SystemThemePalette | null>(null);
  const [availableUpdate, setAvailableUpdate] = useState<UpdateInfo | null>(null);
  const [transferNotice, setTransferNotice] = useState<TransferNotice | null>(null);
  const lastSeenTransferSeqRef = useRef<number>(0);
  const searchRef = useRef<HTMLInputElement | null>(null);
  const autoPairAttemptRef = useRef<{ key: string; atMs: number } | null>(null);
  const suppressAutoPairRef = useRef<boolean>(false);
  const hasAppsLoaded = apps.length > 0;

  const pairedPeer = status?.paired_peers[0] ?? null;

  useEffect(() => {
    if (!pairedPeer || typeof activeBridge.getLatestTransferNotice !== "function") {
      return undefined;
    }
    let cancelled = false;
    let dismissTimer: number | null = null;
    const poll = async () => {
      try {
        const latest = await activeBridge.getLatestTransferNotice?.();
        if (!cancelled && latest && latest.seq > lastSeenTransferSeqRef.current) {
          lastSeenTransferSeqRef.current = latest.seq;
          setTransferNotice(latest);
          if (dismissTimer !== null) {
            window.clearTimeout(dismissTimer);
          }
          dismissTimer = window.setTimeout(() => {
            setTransferNotice((cur) => (cur?.seq === latest.seq ? null : cur));
          }, 11000);
        }
      } catch {
        // Ignore transient notice poll error
      }
    };
    void poll();
    const interval = window.setInterval(() => void poll(), 650);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
      if (dismissTimer !== null) {
        window.clearTimeout(dismissTimer);
      }
    };
  }, [activeBridge, pairedPeer]);

  const refreshConnectedState = useCallback(async () => {
    const [nextStatus, nextDrive, nextHub, nextGoogle] = await Promise.all([
      activeBridge.getStatus(),
      activeBridge.getDriveStatus(),
      activeBridge.getHubSnapshot(),
      activeBridge.getGoogleAccount(),
    ]);
    setStatus(nextStatus);
    setDrive(nextDrive);
    setHub(nextHub);
    setGoogleAccount(nextGoogle);

    if (nextStatus.paired_peers.length > 0) {
      const loadedApps = await activeBridge.listApps("", false);
      setApps(loadedApps);
    } else if (nextGoogle.signed_in || showManualWifiPanel) {
      const found = await activeBridge.discoverLanPhones();
      setDiscoveredPhones(found);
    }
  }, [activeBridge, showManualWifiPanel]);

  useEffect(() => {
    let active = true;
    Promise.all([
      activeBridge.getStatus(),
      activeBridge.getDriveStatus(),
      activeBridge.getHubSnapshot(),
      activeBridge.getGoogleAccount(),
      activeBridge.getPrivacyConsent
        ? activeBridge.getPrivacyConsent()
        : Promise.resolve<PrivacyConsentStatus>({
            legal_accepted: true,
            policy_version: "2026-12-09",
            analytics_opt_in: false,
            cohort_id: null,
            legal_base_url: "https://gbridge.app",
          }),
    ]).then(async ([nextStatus, nextDrive, nextHub, nextGoogle, nextConsent]) => {
      if (!active) return;
      setStatus(nextStatus);
      setDrive(nextDrive);
      setHub(nextHub);
      setGoogleAccount(nextGoogle);
      setPrivacyConsent(nextConsent);
      setDraftLegalChecked(nextConsent.legal_accepted);
      setDraftAnalyticsChecked(nextConsent.analytics_opt_in);
      if (nextStatus.paired_peers.length > 0) {
        const loadedApps = await activeBridge.listApps("", false);
        if (active) setApps(loadedApps);
        if (activeBridge.getTransportStatus) {
          const ts = await activeBridge.getTransportStatus().catch(() => null);
          if (active && ts) setTransportStatus(ts);
        }
      } else if (nextGoogle.signed_in) {
        const found = await activeBridge.discoverLanPhones();
        if (active) setDiscoveredPhones(found);
      }
    });
    return () => {
      active = false;
    };
  }, [activeBridge]);

  // Poll live connection transport tier (Local Wi-Fi / Direct P2P / Encrypted Relay)
  useEffect(() => {
    if (!pairedPeer || typeof activeBridge.getTransportStatus !== "function") {
      setTransportStatus(null);
      return undefined;
    }
    let cancelled = false;
    const pollTransport = async () => {
      try {
        const ts = await activeBridge.getTransportStatus!();
        if (!cancelled) setTransportStatus(ts);
      } catch {
        // Ignore transient IPC error
      }
    };
    void pollTransport();
    const timer = window.setInterval(() => void pollTransport(), 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, pairedPeer]);

  // Automatic GitHub Releases update check (3.5s after startup + every 6h, matching Aura's popup)
  useEffect(() => {
    if (typeof activeBridge.checkForUpdate !== "function") {
      return undefined;
    }
    let cancelled = false;
    const runCheck = async () => {
      try {
        const info = await activeBridge.checkForUpdate!();
        if (!cancelled && info.update_available && !info.skipped) {
          setAvailableUpdate(info);
        }
      } catch {
        // Ignore offline / rate-limited GitHub check silently
      }
    };
    const initialTimer = window.setTimeout(() => void runCheck(), 3500);
    const repeatTimer = window.setInterval(() => void runCheck(), 6 * 3600 * 1000);
    return () => {
      cancelled = true;
      window.clearTimeout(initialTimer);
      window.clearInterval(repeatTimer);
    };
  }, [activeBridge]);

  // Live Windows 11 Taskbar & Accent Color synchronization (respecting System / Dark / Light mode)
  useEffect(() => {
    let cancelled = false;
    let lastKey = "";
    const syncTheme = async () => {
      try {
        const pal = await activeBridge.getSystemTheme();
        if (cancelled) return;
        latestSystemThemeRef.current = pal;
        const key = `${themeMode}|${pal.accent_hex}|${pal.bg_hex}|${pal.light_mode}`;
        if (key !== lastKey) {
          lastKey = key;
          applySystemThemeToDocument(pal, themeMode);
        }
      } catch {
        // Keep fallback CSS palette if theme command is unavailable
      }
    };
    void syncTheme();
    const timer = window.setInterval(() => void syncTheme(), 1100);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, themeMode]);

  const handleSelectThemeMode = useCallback((next: ThemeModePreference) => {
    setThemeMode(next);
    try {
      window.localStorage.setItem(THEME_MODE_STORAGE_KEY, next);
    } catch {
      // Ignore storage write errors
    }
    if (latestSystemThemeRef.current) {
      applySystemThemeToDocument(latestSystemThemeRef.current, next);
    }
  }, []);

  // Poll live connection & Drive mount state every 3s while paired
  useEffect(() => {
    if (!pairedPeer) {
      return undefined;
    }
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const [nextStatus, nextDrive] = await Promise.all([
          activeBridge.getStatus(),
          activeBridge.getDriveStatus(),
        ]);
        if (cancelled) return;
        setStatus(nextStatus);
        setDrive(nextDrive);
        if (nextDrive.mounted) {
          setNeedsWinFspInstall(false);
        }
        if (nextStatus.paired_peers.length === 0) {
          setApps([]);
        } else if (!hasAppsLoaded) {
          const freshApps = await activeBridge.listApps("", true);
          if (!cancelled && freshApps.length > 0) {
            setApps(freshApps);
          }
        }
      } catch {
        // Ignore transient status poll errors
      }
    }, 3000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, pairedPeer, hasAppsLoaded]);

  // Discover phones on Wi-Fi ONLY when signed into Google (for 0-click auto-pair) OR when the user
  // explicitly opened manual Wi-Fi search.
  useEffect(() => {
    if (pairedPeer || pendingApproval || (!googleAccount.signed_in && !showManualWifiPanel)) {
      return undefined;
    }
    let cancelled = false;
    const runScan = async () => {
      try {
        const found = await activeBridge.discoverLanPhones();
        if (!cancelled) {
          setDiscoveredPhones(found);
        }
      } catch {
        // Ignore transient LAN poll errors
      }
    };
    void runScan();
    const timer = window.setInterval(() => void runScan(), 2500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, pairedPeer, pendingApproval, googleAccount.signed_in, showManualWifiPanel]);

  const clearFullscreenHudTimer = useCallback(() => {
    if (fullscreenHudTimerRef.current !== null) {
      window.clearTimeout(fullscreenHudTimerRef.current);
      fullscreenHudTimerRef.current = null;
    }
  }, []);

  const stopPcMicDictation = useCallback(() => {
    if (nativeMicActiveRef.current) {
      nativeMicActiveRef.current = false;
      void activeBridge.stopPcMic?.();
    }
    if (speechRecRef.current) {
      try {
        speechRecRef.current.stop();
      } catch {
        // Ignore recognizer teardown error
      }
      speechRecRef.current = null;
    }
    setPcMicListening(false);
  }, [activeBridge]);

  useEffect(() => {
    return () => {
      clearFullscreenHudTimer();
      stopPcMicDictation();
    };
  }, [clearFullscreenHudTimer, stopPcMicDictation]);

  // Poll native Windows 11 WinRT SpeechRecognizer transcripts while PC microphone dictation is active
  useEffect(() => {
    if (!pcMicListening || typeof activeBridge.pollPcMicText !== "function") {
      return undefined;
    }
    let cancelled = false;
    const timer = window.setInterval(async () => {
      if (cancelled || !nativeMicActiveRef.current) return;
      try {
        const phrases = await activeBridge.pollPcMicText!();
        if (!cancelled && Array.isArray(phrases)) {
          for (const phrase of phrases) {
            if (phrase && phrase.length > 0) {
              await activeBridge.sendStreamText(phrase);
            }
          }
        }
      } catch {
        // Ignore transient poll error
      }
    }, 220);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, pcMicListening]);

  const showTransientStreamPill = useCallback((text: string, ms = 2400) => {
    setHeaderCopyNotice(text);
    window.setTimeout(() => {
      setHeaderCopyNotice((prev) => (prev === text ? null : prev));
    }, ms);
  }, []);

  const scheduleFullscreenHudAutoHide = useCallback(() => {
    clearFullscreenHudTimer();
    fullscreenHudTimerRef.current = window.setTimeout(() => {
      fullscreenHudTimerRef.current = null;
      setFullscreenHudVisible(false);
    }, 1850);
  }, [clearFullscreenHudTimer]);

  const handleToggleTrueFullscreen = useCallback(async () => {
    if (!activeStream) return;
    const desired = !isTrueFullscreen;
    const { width, height } = observedStreamDimsRef.current;
    let applied = desired;
    if (typeof activeBridge.setTrueFullscreen === "function") {
      try {
        applied = await activeBridge.setTrueFullscreen(desired, width, height);
      } catch {
        applied = desired;
      }
    }
    setIsTrueFullscreen(applied);
    setFullscreenHudVisible(true);
    if (applied) {
      scheduleFullscreenHudAutoHide();
    } else {
      clearFullscreenHudTimer();
    }
    void activeBridge.trackUiEvent?.("fullscreen_toggled", undefined, applied ? "enter" : "exit");
  }, [
    activeBridge,
    activeStream,
    clearFullscreenHudTimer,
    isTrueFullscreen,
    scheduleFullscreenHudAutoHide,
  ]);

  const handleStreamDimensionsObserved = useCallback(
    (w: number, h: number) => {
      observedStreamDimsRef.current = { width: w, height: h };
      const nowLandscape = w > h;
      if (wasLandscapeStreamRef.current && !nowLandscape) {
        clearFullscreenHudTimer();
        setIsTrueFullscreen(false);
        setFullscreenHudVisible(true);
      }
      wasLandscapeStreamRef.current = nowLandscape;
    },
    [clearFullscreenHudTimer],
  );

  const handleFullscreenStageMouseMove = useCallback(
    (ev: ReactMouseEvent<HTMLDivElement>) => {
      if (!isTrueFullscreen) return;
      setFullscreenHudVisible(true);
      if (ev.clientY <= 52 || textPickMode || pcMicListening || feedbackModalOpen) {
        clearFullscreenHudTimer();
      } else {
        scheduleFullscreenHudAutoHide();
      }
    },
    [
      clearFullscreenHudTimer,
      feedbackModalOpen,
      isTrueFullscreen,
      pcMicListening,
      scheduleFullscreenHudAutoHide,
      textPickMode,
    ],
  );

  const handleTogglePcAudio = useCallback(async () => {
    if (!activeStream) return;
    const next = !pcAudioEnabled;
    setPcAudioEnabled(next);
    void activeBridge.trackUiEvent?.("pc_audio_toggled", undefined, next ? "on" : "off");
    if (typeof activeBridge.setPcAudioEnabled === "function") {
      try {
        const state = await activeBridge.setPcAudioEnabled(next);
        if (next && (state === "needs_turbo" || state === "needs_audio_permission")) {
          showTransientStreamPill(msg.pcAudioNeedsTurboPill, 3600);
          return;
        }
      } catch {
        // Keep local preference if audio lane temporarily busy
      }
    }
    showTransientStreamPill(next ? msg.pcAudioActivePill : msg.pcAudioMutedPill, 2100);
  }, [
    activeBridge,
    activeStream,
    msg.pcAudioActivePill,
    msg.pcAudioMutedPill,
    msg.pcAudioNeedsTurboPill,
    pcAudioEnabled,
    showTransientStreamPill,
  ]);

  const handleAudioStateCode = useCallback(
    (code: number) => {
      if (pcAudioEnabled && (code === 3 || code === 4)) {
        showTransientStreamPill(msg.pcAudioNeedsTurboPill, 3800);
      }
    },
    [msg.pcAudioNeedsTurboPill, pcAudioEnabled, showTransientStreamPill],
  );

  const handleTogglePcMic = useCallback(async () => {
    if (!activeStream) return;
    if (pcMicListening) {
      stopPcMicDictation();
      return;
    }

    // Primary path on Windows 11: Native OS WinRT SpeechRecognizer (works in WebView2 without Chrome cloud keys!)
    if (typeof activeBridge.startPcMic === "function") {
      try {
        const res = await activeBridge.startPcMic();
        if (res === "listening") {
          nativeMicActiveRef.current = true;
          setPcMicListening(true);
          void activeBridge.trackUiEvent?.("pc_mic_dictation_started", undefined, "winrt");
          return;
        }
      } catch (err) {
        const code = err instanceof Error ? err.message : String(err);
        if (code.includes("WIN_SPEECH_PRIVACY_DISABLED")) {
          showTransientStreamPill(msg.pcMicSpeechPrivacyPill, 4200);
          return;
        }
        if (!code.includes("WEB_SPEECH_FALLBACK")) {
          showTransientStreamPill(msg.pcMicUnsupportedPill, 3600);
          return;
        }
      }
    }

    interface WebSpeechResultItem {
      0?: { transcript?: string };
      isFinal?: boolean;
    }
    interface WebSpeechEvent {
      resultIndex?: number;
      results?: ArrayLike<WebSpeechResultItem>;
    }
    interface WebSpeechInstance {
      continuous: boolean;
      interimResults: boolean;
      lang: string;
      onresult: ((ev: WebSpeechEvent) => void) | null;
      onerror: (() => void) | null;
      onend: (() => void) | null;
      start: () => void;
      stop: () => void;
    }
    const SpeechCtor =
      typeof window !== "undefined"
        ? ((
            window as unknown as {
              SpeechRecognition?: new () => WebSpeechInstance;
              webkitSpeechRecognition?: new () => WebSpeechInstance;
            }
          ).SpeechRecognition ??
          (
            window as unknown as {
              webkitSpeechRecognition?: new () => WebSpeechInstance;
            }
          ).webkitSpeechRecognition)
        : undefined;

    if (!SpeechCtor) {
      showTransientStreamPill(msg.pcMicUnsupportedPill, 3600);
      return;
    }

    try {
      const rec = new SpeechCtor();
      rec.continuous = true;
      rec.interimResults = false;
      rec.lang =
        typeof navigator !== "undefined" && navigator.language ? navigator.language : "en-US";
      rec.onresult = (ev: WebSpeechEvent) => {
        const results = ev.results;
        if (!results) return;
        const start = ev.resultIndex ?? 0;
        let chunk = "";
        for (let i = start; i < results.length; i += 1) {
          const item = results[i];
          if (item && item.isFinal !== false) {
            const tr = item[0]?.transcript?.trim();
            if (tr) {
              chunk += (chunk ? " " : "") + tr;
            }
          }
        }
        if (chunk) {
          void activeBridge.sendStreamText(`${chunk} `);
        }
      };
      rec.onerror = () => {
        setPcMicListening(false);
        speechRecRef.current = null;
      };
      rec.onend = () => {
        setPcMicListening(false);
        speechRecRef.current = null;
      };
      speechRecRef.current = rec;
      rec.start();
      setPcMicListening(true);
      void activeBridge.trackUiEvent?.("pc_mic_dictation_started");
    } catch {
      stopPcMicDictation();
      showTransientStreamPill(msg.pcMicUnsupportedPill, 3600);
    }
  }, [
    activeBridge,
    activeStream,
    msg.pcMicSpeechPrivacyPill,
    msg.pcMicUnsupportedPill,
    pcMicListening,
    showTransientStreamPill,
    stopPcMicDictation,
  ]);

  const resetFullscreenUiState = useCallback(() => {
    clearFullscreenHudTimer();
    setIsTrueFullscreen(false);
    setFullscreenHudVisible(true);
    wasLandscapeStreamRef.current = false;
  }, [clearFullscreenHudTimer]);

  const handleBackToLauncher = useCallback(async () => {
    stopPcMicDictation();
    resetFullscreenUiState();
    setActiveStream(null);
    setLaunchingLabel(null);
    try {
      await activeBridge.stopInlineStream();
    } catch {
      // Ignore stream teardown error when already closed
    }
  }, [activeBridge, resetFullscreenUiState, stopPcMicDictation]);

  const handlePhoneTakeover = useCallback(() => {
    stopPcMicDictation();
    resetFullscreenUiState();
    setActiveStream(null);
    setLaunchingLabel(null);
    setBannerText(msg.phoneTakeoverBanner);
    setLiveAnnouncement(msg.phoneTakeoverBanner);
  }, [msg.phoneTakeoverBanner, resetFullscreenUiState, stopPcMicDictation]);

  const handleLockPhone = useCallback(async () => {
    stopPcMicDictation();
    resetFullscreenUiState();
    setActiveStream(null);
    setLaunchingLabel(null);
    setQuickOpen(false);
    try {
      await activeBridge.lockPhone();
      void activeBridge.trackUiEvent?.("phone_locked_from_pc");
      setBannerText(msg.phoneLockedBanner);
      setLiveAnnouncement(msg.phoneLockedBanner);
    } catch (err) {
      setBannerText(err instanceof Error ? err.message : String(err));
    }
  }, [activeBridge, msg.phoneLockedBanner, resetFullscreenUiState, stopPcMicDictation]);

  const handleMinimizeWindow = useCallback(async () => {
    stopPcMicDictation();
    resetFullscreenUiState();
    setActiveStream(null);
    setLaunchingLabel(null);
    await activeBridge.minimizeWindow();
  }, [activeBridge, resetFullscreenUiState, stopPcMicDictation]);

  const handleCloseWindow = useCallback(async () => {
    stopPcMicDictation();
    resetFullscreenUiState();
    setActiveStream(null);
    setLaunchingLabel(null);
    await activeBridge.closeWindow();
  }, [activeBridge, resetFullscreenUiState, stopPcMicDictation]);

  useEffect(() => {
    if (activeStream) {
      return undefined;
    }
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        if (feedbackModalOpen) {
          setFeedbackModalOpen(false);
        } else if (legalModalOpen) {
          setLegalModalOpen(false);
        } else if (profileMenuOpen) {
          setProfileMenuOpen(false);
        } else if (quickOpen) {
          setQuickOpen(false);
        } else {
          void handleMinimizeWindow();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    activeStream,
    feedbackModalOpen,
    handleMinimizeWindow,
    legalModalOpen,
    profileMenuOpen,
    quickOpen,
  ]);

  // Poll 1-Tap Phone Approval when manual Wi-Fi pairing was chosen
  useEffect(() => {
    if (!pendingApproval) {
      return undefined;
    }
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const res = await activeBridge.pollPhoneApproval();
        if (cancelled) return;
        if (res.status === "approved") {
          setPendingApproval(null);
          setBannerText(null);
          if (res.paired?.drive_error === "WINFSP_MISSING") {
            setNeedsWinFspInstall(true);
          }
          await refreshConnectedState();
        }
      } catch (err) {
        if (!cancelled) {
          setPendingApproval(null);
          setBannerText(err instanceof Error ? err.message : String(err));
        }
      }
    }, 1200);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, pendingApproval, refreshConnectedState]);

  const launchTargetApp = useCallback(
    async (packageName: string, label: string) => {
      setBannerText(null);
      setTextPickMode(false);
      setHeaderCopyNotice(null);
      setLaunchingLabel(label);
      try {
        const t0 = performance.now();
        const info = await activeBridge.launchApp(packageName, label);
        const initW = info.width && info.width > 0 ? info.width : 1080;
        const initH = info.height && info.height > 0 ? info.height : 2400;
        observedStreamDimsRef.current = { width: initW, height: initH };
        wasLandscapeStreamRef.current = initW > initH;
        void activeBridge.trackUiEvent?.(
          "app_tile_launched",
          Math.max(0, Math.round(performance.now() - t0)),
          info.display_mode ?? "virtual_app",
        );
        setActiveStream(info);
        setLaunchingLabel(null);
        setLiveAnnouncement(`${label} geöffnet`);
      } catch (err) {
        setLaunchingLabel(null);
        setBannerText(err instanceof Error ? err.message : String(err));
      }
    },
    [activeBridge],
  );

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return apps;
    return apps.filter(
      (a) => a.label.toLowerCase().includes(q) || a.package_name.toLowerCase().includes(q),
    );
  }, [apps, searchQuery]);

  const handleTopBarMouseDown = (ev: ReactMouseEvent<HTMLElement>) => {
    if (ev.button !== 0) return;
    const target = ev.target as HTMLElement | null;
    if (target?.closest("button")) {
      return;
    }
    void activeBridge.startWindowDrag();
  };

  const handleTopCopyTextClick = useCallback(async () => {
    if (!activeStream) return;
    if (textPickMode) {
      setTextPickMode(false);
      return;
    }
    setHeaderCopyNotice(null);
    void activeBridge.trackUiEvent?.("copy_app_text_clicked");
    try {
      // Fast check: if user already highlighted text on screen, copy it immediately in 1 click!
      const selected = await activeBridge.copyStreamTextAt(-1, -1, 1080, 2400, false);
      if (selected && selected.length > 0) {
        setHeaderCopyNotice(msg.copyAppTextSuccessPill);
        window.setTimeout(() => setHeaderCopyNotice(null), 1900);
        return;
      }
    } catch {
      // Enter interactive 1-click text pick mode
    }
    setTextPickMode(true);
  }, [activeBridge, activeStream, msg.copyAppTextSuccessPill, textPickMode]);

  const handleOrientationChange = useCallback(
    (landscape: boolean) => {
      void activeBridge.setWindowOrientation(landscape);
    },
    [activeBridge],
  );

  const handleConnectPhone = useCallback(
    async (phone: DiscoveredPhone) => {
      setBannerText(null);
      suppressAutoPairRef.current = false;
      try {
        const res = await activeBridge.requestPhoneApproval(
          phone.host,
          phone.ed25519_pub_hex,
          phone.enroll_x25519_pub_hex ?? undefined,
        );
        if (res.status === "approved") {
          autoPairAttemptRef.current = null;
          setShowManualWifiPanel(false);
          if (res.paired?.drive_error === "WINFSP_MISSING") {
            setNeedsWinFspInstall(true);
          }
          await refreshConnectedState();
        } else {
          setPendingApproval({
            modelName: res.model_name || phone.model_name,
            shieldCode: res.shield_code,
          });
        }
      } catch (err) {
        autoPairAttemptRef.current = null;
        setBannerText(err instanceof Error ? err.message : String(err));
      }
    },
    [activeBridge, refreshConnectedState],
  );

  // Continuous background LAN phone discovery while signed into Google (or on Manual Wi-Fi panel)
  // and not yet paired, so opening gbridge on the Pixel connects automatically within ~1.5s!
  useEffect(() => {
    if (
      pairedPeer ||
      pendingApproval ||
      suppressAutoPairRef.current ||
      (!googleAccount.signed_in && !showManualWifiPanel)
    ) {
      return undefined;
    }
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const [nextStatus, nextGoogle, found] = await Promise.all([
          activeBridge.getStatus(),
          activeBridge.getGoogleAccount(),
          activeBridge.discoverLanPhones(),
        ]);
        if (cancelled) return;
        setStatus(nextStatus);
        setGoogleAccount(nextGoogle);
        setDiscoveredPhones(found);
        if (nextStatus.paired_peers.length > 0) {
          const loaded = await activeBridge.listApps("", false);
          if (!cancelled) setApps(loaded);
        }
      } catch {
        // Ignore transient LAN discovery error
      }
    }, 1800);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeBridge, googleAccount.signed_in, pairedPeer, pendingApproval, showManualWifiPanel]);

  // Order-independent Zero-Click Google Account Auto-Pairing & Post-Update Auto-Reconnect
  // Retries every 4.5s if a previous attempt timed out so the Welcome screen never stalls!
  useEffect(() => {
    if (pairedPeer || pendingApproval || suppressAutoPairRef.current || !googleAccount.signed_in) {
      return;
    }
    const matchingPhone = discoveredPhones.find((p) => p.same_google_account);
    if (!matchingPhone) {
      return;
    }
    const key = matchingPhone.ed25519_pub_hex || matchingPhone.host;
    const nowMs = Date.now();
    const prev = autoPairAttemptRef.current;
    if (prev && prev.key === key && nowMs - prev.atMs < 4500) {
      return;
    }
    autoPairAttemptRef.current = { key, atMs: nowMs };
    void handleConnectPhone(matchingPhone);
  }, [pairedPeer, pendingApproval, googleAccount, discoveredPhones, handleConnectPhone]);

  const ensureLegalConsentSaved = useCallback(async (): Promise<boolean> => {
    if (privacyConsent.legal_accepted) {
      return true;
    }
    if (!draftLegalChecked) {
      setBannerText(msg.consentLegalRequiredHint);
      return false;
    }
    if (activeBridge.setPrivacyConsent) {
      const saved = await activeBridge.setPrivacyConsent(true, draftAnalyticsChecked);
      setPrivacyConsent(saved);
    } else {
      setPrivacyConsent((prev) => ({
        ...prev,
        legal_accepted: true,
        analytics_opt_in: draftAnalyticsChecked,
      }));
    }
    return true;
  }, [
    activeBridge,
    draftAnalyticsChecked,
    draftLegalChecked,
    msg.consentLegalRequiredHint,
    privacyConsent.legal_accepted,
  ]);

  const handleToggleAnalyticsOptIn = async () => {
    const nextOptIn = !privacyConsent.analytics_opt_in;
    if (activeBridge.setPrivacyConsent) {
      const updated = await activeBridge.setPrivacyConsent(true, nextOptIn);
      setPrivacyConsent(updated);
      setDraftAnalyticsChecked(updated.analytics_opt_in);
    } else {
      setPrivacyConsent((prev) => ({ ...prev, analytics_opt_in: nextOptIn }));
    }
  };

  const handleDeleteDiagnosticData = async () => {
    if (activeBridge.deleteDiagnosticData) {
      const updated = await activeBridge.deleteDiagnosticData();
      setPrivacyConsent(updated);
      setDraftAnalyticsChecked(false);
    } else {
      setPrivacyConsent((prev) => ({ ...prev, analytics_opt_in: false, cohort_id: null }));
      setDraftAnalyticsChecked(false);
    }
    setQuickOpen(false);
    setBannerText(msg.diagnosticsDeletedBanner);
  };

  const handleGoogleSignIn = async () => {
    if (!(await ensureLegalConsentSaved())) {
      return;
    }
    setBannerText(null);
    suppressAutoPairRef.current = false;
    autoPairAttemptRef.current = null;
    setSigningInGoogle(true);
    void activeBridge.trackUiEvent?.("onboarding_google_signin_clicked");
    try {
      const acc = await activeBridge.signInWithGoogle();
      void activeBridge.trackUiEvent?.("onboarding_google_signin_completed");
      setGoogleAccount(acc);
      const phones = await activeBridge.discoverLanPhones();
      setDiscoveredPhones(phones);
      const targetPhone = phones.find((p) => p.same_google_account);
      if (targetPhone) {
        autoPairAttemptRef.current = {
          key: targetPhone.ed25519_pub_hex || targetPhone.host,
          atMs: Date.now(),
        };
        await handleConnectPhone(targetPhone);
      }
    } catch (err) {
      setBannerText(err instanceof Error ? err.message : String(err));
    } finally {
      setSigningInGoogle(false);
    }
  };

  const handleGoogleSignOut = async () => {
    setBannerText(null);
    suppressAutoPairRef.current = false;
    autoPairAttemptRef.current = null;
    if (typeof activeBridge.signOutGoogle === "function") {
      const next = await activeBridge.signOutGoogle();
      setGoogleAccount(next);
    } else {
      setGoogleAccount((prev) => ({
        ...prev,
        signed_in: false,
        email: null,
        display_name: null,
        token_fresh: false,
      }));
    }
  };

  const handleManualReconnectNow = async () => {
    setBannerText(null);
    suppressAutoPairRef.current = false;
    autoPairAttemptRef.current = null;
    if (googleAccount.token_fresh === false) {
      await handleGoogleSignIn();
      return;
    }
    setScanningWifi(true);
    try {
      const [nextStatus, found] = await Promise.all([
        activeBridge.getStatus(),
        activeBridge.discoverLanPhones(),
      ]);
      setStatus(nextStatus);
      setDiscoveredPhones(found);
      if (nextStatus.paired_peers.length > 0) {
        const loaded = await activeBridge.listApps("", true);
        setApps(loaded);
        return;
      }
      const targetPhone = found.find((p) => p.same_google_account);
      if (targetPhone) {
        autoPairAttemptRef.current = {
          key: targetPhone.ed25519_pub_hex || targetPhone.host,
          atMs: Date.now(),
        };
        await handleConnectPhone(targetPhone);
      }
    } catch (err) {
      setBannerText(err instanceof Error ? err.message : String(err));
    } finally {
      setScanningWifi(false);
    }
  };

  const handleDirectLinkConnect = async () => {
    if (!directLinkInput.trim()) return;
    setBannerText(null);
    try {
      const res = await activeBridge.enrollQrToken(directLinkInput.trim());
      if (res.drive_error === "WINFSP_MISSING") {
        setNeedsWinFspInstall(true);
      }
      setDirectLinkInput("");
      setShowDirectLinkBox(false);
      setShowManualWifiPanel(false);
      await refreshConnectedState();
    } catch (err) {
      setBannerText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAppClick = async (app: AppEntry) => {
    await launchTargetApp(app.package_name, app.label);
  };

  const handleRefreshApps = async () => {
    setQuickOpen(false);
    setBannerText(null);
    const fresh = await activeBridge.listApps("", true);
    setApps(fresh);
  };

  const handleOpenDrive = async () => {
    setBannerText(null);
    try {
      const nextDrive = await activeBridge.openDriveInExplorer();
      void activeBridge.trackUiEvent?.("drive_opened");
      setDrive(nextDrive);
      setNeedsWinFspInstall(false);
    } catch (err) {
      const text = err instanceof Error ? err.message : String(err);
      if (text.includes("WINFSP_MISSING")) {
        setNeedsWinFspInstall(true);
      } else if (text.includes("STORAGE_PERMISSION_REQUIRED")) {
        setBannerText(msg.quickDrivePermissionHint);
      } else {
        setBannerText(text);
      }
    }
  };

  const handleInstallWinFsp = async () => {
    setBannerText(null);
    try {
      const nextDrive = await activeBridge.installWinFspDriver();
      setDrive(nextDrive);
      setNeedsWinFspInstall(false);
    } catch (err) {
      setBannerText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleRing = async () => {
    const next = !(hub?.ring_active ?? false);
    const snap = await activeBridge.setRingPhone(next);
    setHub(snap);
  };

  const handleSignOut = async () => {
    stopPcMicDictation();
    resetFullscreenUiState();
    suppressAutoPairRef.current = false;
    autoPairAttemptRef.current = null;
    setActiveStream(null);
    setLaunchingLabel(null);
    setPendingApproval(null);
    if (pairedPeer) {
      await activeBridge.revokePeer(pairedPeer.fingerprint_hex);
    }
    if (googleAccount.signed_in) {
      await handleGoogleSignOut();
    }
    setQuickOpen(false);
    setApps([]);
    setDiscoveredPhones([]);
    setShowManualWifiPanel(false);
    await refreshConnectedState();
  };

  const modelLabel = pairedPeer?.display_name || drive?.volume_label || "Google Pixel";
  const rawMountPoint = drive?.mount_point || "P:";
  const mountLabel = rawMountPoint.length <= 4 ? rawMountPoint : "Explorer";
  const batteryPct = hub?.battery?.percent;
  const activeHeaderTitle = activeStream?.app_label ?? launchingLabel ?? null;
  const isStreamingFrame = Boolean(activeStream);
  const effectiveTrueFullscreen = isStreamingFrame && isTrueFullscreen;
  const hideFullscreenHud =
    effectiveTrueFullscreen &&
    !fullscreenHudVisible &&
    !textPickMode &&
    !pcMicListening &&
    !feedbackModalOpen;

  return (
    <div
      className={`pixel-window-stage${isStreamingFrame ? " is-streaming" : ""}${effectiveTrueFullscreen ? " is-true-fullscreen" : ""}`}
      onMouseMove={handleFullscreenStageMouseMove}
    >
      <main className="pixel-device-chassis">
        <div
          className={`pixel-oled-screen${isStreamingFrame ? " is-streaming" : ""}${effectiveTrueFullscreen ? " is-true-fullscreen" : ""}`}
        >
          <output className="sr-live" aria-live="polite">
            {liveAnnouncement}
          </output>

          {/* Top Google Pixel Status Bar + Front-Camera Punch-Hole + Minimize & Close Controls */}
          <header
            className={`pixel-top-bar${hideFullscreenHud ? " hud-hidden" : ""}`}
            onMouseDown={handleTopBarMouseDown}
          >
            <div className="pixel-top-left">
              {activeHeaderTitle ? (
                <>
                  <button
                    type="button"
                    className="pixel-back-btn"
                    aria-label={msg.backToLauncherAria}
                    onClick={() => void handleBackToLauncher()}
                  >
                    <span aria-hidden="true">←</span>
                    <span>{msg.backToLauncherButton}</span>
                  </button>
                  <span className="pixel-active-app-name" title={activeHeaderTitle}>
                    {activeHeaderTitle}
                  </span>
                </>
              ) : (
                <>
                  <span
                    className={`pixel-status-dot${pairedPeer ? "" : " offline"}`}
                    title={
                      pairedPeer
                        ? `${modelLabel} • ${transportStatus?.transport_label || "Local Wi-Fi"}`
                        : "gbridge"
                    }
                    aria-hidden="true"
                  />
                  <span
                    className="pixel-device-badge"
                    title={
                      pairedPeer
                        ? `${modelLabel} • ${transportStatus?.transport_label || "Local Wi-Fi"}`
                        : "gbridge"
                    }
                  >
                    {pairedPeer ? modelLabel : "gbridge"}
                  </span>
                  {pairedPeer &&
                    (transportStatus?.active_mode === "encrypted_relay" ||
                      transportStatus?.active_mode === "direct_p2p") && (
                      <span
                        className="pixel-transport-pill"
                        title={`End-to-end encrypted via ${transportStatus.transport_label}`}
                      >
                        {transportStatus.active_mode === "direct_p2p" ? "P2P" : "Relay"}
                      </span>
                    )}
                </>
              )}
            </div>

            {!activeHeaderTitle && !pairedPeer && (
              <div className="pixel-camera-lens" aria-hidden="true" />
            )}

            <div className="pixel-window-controls">
              {activeStream && (
                <>
                  <button
                    type="button"
                    className={`pixel-win-btn${pcAudioEnabled ? " is-active" : ""}`}
                    aria-label={pcAudioEnabled ? msg.pcAudioOnAria : msg.pcAudioOffAria}
                    aria-pressed={pcAudioEnabled}
                    title={pcAudioEnabled ? msg.pcAudioOnAria : msg.pcAudioOffAria}
                    onClick={() => void handleTogglePcAudio()}
                  >
                    <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                      <path
                        d="M1.8 4.4H3.7L6.3 2.3V9.7L3.7 7.6H1.8V4.4Z"
                        stroke="currentColor"
                        strokeWidth="1.2"
                        strokeLinejoin="round"
                      />
                      {pcAudioEnabled ? (
                        <path
                          d="M8.1 4.1C8.8 4.9 8.8 7.1 8.1 7.9M9.6 2.8C10.8 4.4 10.8 7.6 9.6 9.2"
                          stroke="currentColor"
                          strokeWidth="1.2"
                          strokeLinecap="round"
                        />
                      ) : (
                        <path
                          d="M8.0 4.5L10.4 7.5M10.4 4.5L8.0 7.5"
                          stroke="currentColor"
                          strokeWidth="1.25"
                          strokeLinecap="round"
                        />
                      )}
                    </svg>
                  </button>
                  <button
                    type="button"
                    className={`pixel-win-btn${pcMicListening ? " is-recording" : ""}`}
                    aria-label={pcMicListening ? msg.pcMicOnAria : msg.pcMicOffAria}
                    aria-pressed={pcMicListening}
                    title={pcMicListening ? msg.pcMicOnAria : msg.pcMicOffAria}
                    onClick={() => void handleTogglePcMic()}
                  >
                    <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                      <rect
                        x="4.3"
                        y="1.6"
                        width="3.4"
                        height="5.4"
                        rx="1.7"
                        stroke="currentColor"
                        strokeWidth="1.2"
                      />
                      <path
                        d="M2.8 5.6a3.2 3.2 0 0 0 6.4 0M6 8.8v1.7M4.4 10.5h3.2"
                        stroke="currentColor"
                        strokeWidth="1.2"
                        strokeLinecap="round"
                      />
                    </svg>
                  </button>
                  <button
                    type="button"
                    className={`pixel-win-btn${effectiveTrueFullscreen ? " is-active" : ""}`}
                    aria-label={
                      effectiveTrueFullscreen ? msg.fullscreenExitAria : msg.fullscreenEnterAria
                    }
                    aria-pressed={effectiveTrueFullscreen}
                    title={
                      effectiveTrueFullscreen ? msg.fullscreenExitAria : msg.fullscreenEnterAria
                    }
                    onClick={() => void handleToggleTrueFullscreen()}
                  >
                    <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                      {effectiveTrueFullscreen ? (
                        <path
                          d="M4.2 1.8v2.4H1.8M7.8 1.8v2.4h2.4M4.2 10.2V7.8H1.8M7.8 10.2V7.8h2.4"
                          stroke="currentColor"
                          strokeWidth="1.25"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                        />
                      ) : (
                        <path
                          d="M1.8 4.3V1.8h2.5M10.2 4.3V1.8H7.7M1.8 7.7v2.5h2.5M10.2 7.7v2.5H7.7"
                          stroke="currentColor"
                          strokeWidth="1.25"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                        />
                      )}
                    </svg>
                  </button>
                  <button
                    type="button"
                    className="pixel-win-btn"
                    aria-label={msg.copyAppTextButton}
                    aria-pressed={textPickMode}
                    title={`${msg.copyAppTextButton} (Ctrl+C)`}
                    onClick={() => void handleTopCopyTextClick()}
                    style={
                      textPickMode
                        ? {
                            color: "var(--gb-on-accent)",
                            background: "var(--gb-accent)",
                          }
                        : undefined
                    }
                  >
                    <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                      <rect
                        x="3.8"
                        y="3.2"
                        width="5.8"
                        height="6.8"
                        rx="1.1"
                        stroke="currentColor"
                        strokeWidth="1.25"
                      />
                      <path
                        d="M2.4 7.8V2.5c0-.6.5-1.1 1.1-1.1h4.1"
                        stroke="currentColor"
                        strokeWidth="1.25"
                        strokeLinecap="round"
                      />
                    </svg>
                  </button>
                </>
              )}
              {!activeStream && (
                <button
                  type="button"
                  className={`pixel-win-btn pixel-profile-btn${profileMenuOpen ? " is-active" : ""}`}
                  aria-label="Profile & Settings"
                  aria-expanded={profileMenuOpen}
                  title={`Profile & Settings (gbridge v${status?.app_version || "7.0.0"})`}
                  onClick={() => {
                    setQuickOpen(false);
                    setProfileMenuOpen((v) => !v);
                  }}
                >
                  {googleAccount.signed_in &&
                  (googleAccount.display_name || googleAccount.email) ? (
                    <span className="pixel-profile-initial" aria-hidden="true">
                      {(googleAccount.display_name || googleAccount.email || "G")
                        .trim()
                        .slice(0, 1)
                        .toUpperCase()}
                    </span>
                  ) : (
                    <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                      <circle cx="6" cy="4.1" r="2" stroke="currentColor" strokeWidth="1.25" />
                      <path
                        d="M2.3 10.2c.5-1.9 1.9-2.9 3.7-2.9s3.2 1 3.7 2.9"
                        stroke="currentColor"
                        strokeWidth="1.25"
                        strokeLinecap="round"
                      />
                    </svg>
                  )}
                </button>
              )}
              {!activeStream && (pairedPeer || googleAccount.signed_in) && (
                <button
                  type="button"
                  className="pixel-win-btn"
                  aria-label={msg.headerSignOutAria}
                  title={msg.headerSignOutAria}
                  onClick={() => void handleSignOut()}
                >
                  <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                    <path
                      d="M5 2.2H2.8c-.6 0-1 .4-1 1v5.6c0 .6.4 1 1 1H5"
                      stroke="currentColor"
                      strokeWidth="1.25"
                      strokeLinecap="round"
                    />
                    <path
                      d="M7.6 3.7L10 6l-2.4 2.3M10 6H4.6"
                      stroke="currentColor"
                      strokeWidth="1.25"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </button>
              )}
              {pairedPeer && (
                <button
                  type="button"
                  className="pixel-win-btn"
                  aria-label={msg.lockPhoneAria}
                  title={msg.lockPhoneAria}
                  onClick={() => void handleLockPhone()}
                >
                  <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                    <rect
                      x="2.5"
                      y="5.5"
                      width="7"
                      height="5"
                      rx="1.2"
                      stroke="currentColor"
                      strokeWidth="1.35"
                    />
                    <path
                      d="M4.2 5.5V4a1.8 1.8 0 0 1 3.6 0v1.5"
                      stroke="currentColor"
                      strokeWidth="1.35"
                      strokeLinecap="round"
                    />
                  </svg>
                </button>
              )}
              <button
                type="button"
                className="pixel-win-btn"
                aria-label={msg.feedbackButtonAria}
                title={msg.feedbackButtonAria}
                onClick={() => {
                  setFeedbackModalOpen(true);
                  void activeBridge.trackUiEvent?.("feedback_modal_opened");
                }}
              >
                <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                  <path
                    d="M2.1 2.2h7.8c.6 0 1.1.5 1.1 1.1v4.4c0 .6-.5 1.1-1.1 1.1H4.6L2.2 10.6V8.8H2.1c-.6 0-1.1-.5-1.1-1.1V3.3c0-.6.5-1.1 1.1-1.1Z"
                    stroke="currentColor"
                    strokeWidth="1.25"
                    strokeLinejoin="round"
                  />
                  <circle cx="4.2" cy="5.5" r="0.6" fill="currentColor" />
                  <circle cx="6" cy="5.5" r="0.6" fill="currentColor" />
                  <circle cx="7.8" cy="5.5" r="0.6" fill="currentColor" />
                </svg>
              </button>
              <button
                type="button"
                className="pixel-win-btn"
                aria-label={msg.windowMinimizeAria}
                title={msg.windowMinimizeAria}
                onClick={() => void handleMinimizeWindow()}
              >
                <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                  <path
                    d="M2 6.5H10"
                    stroke="currentColor"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                  />
                </svg>
              </button>
              <button
                type="button"
                className="pixel-win-btn close"
                aria-label={msg.windowCloseAria}
                title={msg.windowCloseAria}
                onClick={() => void handleCloseWindow()}
              >
                <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                  <path
                    d="M2.5 2.5L9.5 9.5M9.5 2.5L2.5 9.5"
                    stroke="currentColor"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                  />
                </svg>
              </button>
            </div>
          </header>

          {/* VIEW A: Active Zero-Click Single-Window Phone App inside the Google Pixel Frame */}
          {activeStream ? (
            <>
              <InlinePhoneScreen
                key={activeStream.session_id}
                bridge={activeBridge}
                session={activeStream}
                msg={msg}
                textPickMode={textPickMode}
                pcAudioEnabled={pcAudioEnabled}
                pcMicListening={pcMicListening}
                isTrueFullscreen={effectiveTrueFullscreen}
                externalCopyNotice={headerCopyNotice}
                onExitTextPickMode={() => setTextPickMode(false)}
                onStopPcMic={stopPcMicDictation}
                onToggleTrueFullscreen={() => void handleToggleTrueFullscreen()}
                onStreamDimensionsObserved={handleStreamDimensionsObserved}
                onAudioStateCode={handleAudioStateCode}
                onBackToLauncher={() => {
                  setTextPickMode(false);
                  void handleBackToLauncher();
                }}
                onPhoneTakeover={() => {
                  setTextPickMode(false);
                  handlePhoneTakeover();
                }}
                onOrientationChange={handleOrientationChange}
              />

              <nav className="pixel-bottom-nav" aria-label="Android Navigation">
                <button
                  type="button"
                  className="pixel-nav-btn"
                  onClick={() => void activeBridge.sendStreamNav("back")}
                >
                  <span aria-hidden="true">◀</span>
                  <span>{msg.androidBackButton}</span>
                </button>

                <button
                  type="button"
                  className="pixel-nav-btn primary"
                  onClick={() => void handleBackToLauncher()}
                >
                  <span aria-hidden="true">⊞</span>
                  <span>{msg.androidAllAppsButton}</span>
                </button>

                <button
                  type="button"
                  className="pixel-nav-btn"
                  onClick={() => void activeBridge.sendStreamNav("recents")}
                >
                  <span aria-hidden="true">▢</span>
                  <span>{msg.androidRecentsButton}</span>
                </button>
              </nav>
            </>
          ) : !pairedPeer ? (
            /* VIEW B: Clean Single-Option Google Sign-In Welcome Screen */
            <>
              <section className="welcome-view">
                <div className="phone-glyph-badge" aria-hidden="true">
                  <svg width="36" height="36" viewBox="0 0 36 36" fill="none">
                    <rect
                      x="24.2"
                      y="13.2"
                      width="1.6"
                      height="3.2"
                      rx="0.8"
                      fill="var(--gb-text)"
                    />
                    <rect
                      x="24.2"
                      y="17.8"
                      width="1.6"
                      height="5.2"
                      rx="0.8"
                      fill="var(--gb-text)"
                    />
                    <rect x="11" y="5" width="14" height="26" rx="4" fill="var(--gb-text)" />
                    <rect
                      x="12.4"
                      y="6.5"
                      width="11.2"
                      height="23"
                      rx="2.8"
                      fill="var(--gb-accent)"
                    />
                    <circle cx="18" cy="8.5" r="0.95" fill="var(--gb-on-accent)" />
                    <rect
                      x="15.4"
                      y="11.6"
                      width="6.8"
                      height="2"
                      rx="1"
                      fill="var(--gb-bg)"
                      opacity="0.88"
                    />
                    <rect
                      x="14"
                      y="14.8"
                      width="8.2"
                      height="2.8"
                      rx="1.3"
                      fill="var(--gb-bg)"
                      opacity="0.45"
                    />
                    <rect
                      x="15.2"
                      y="26.8"
                      width="5.6"
                      height="1.2"
                      rx="0.6"
                      fill="var(--gb-bg)"
                      opacity="0.92"
                    />
                  </svg>
                </div>

                {pendingApproval ? (
                  <>
                    <h1 className="welcome-title">
                      {msg.waitingApprovalTitle.replace("{model}", pendingApproval.modelName)}
                    </h1>
                    <div className="shield-pill">{pendingApproval.shieldCode}</div>
                    <p className="welcome-body">
                      {msg.waitingApprovalBody.replace("{code}", pendingApproval.shieldCode)}
                    </p>
                    <button
                      type="button"
                      className="subtle-btn"
                      onClick={() => setPendingApproval(null)}
                    >
                      {msg.cancelButton}
                    </button>
                  </>
                ) : !privacyConsent.legal_accepted ? (
                  <>
                    <h1 className="welcome-title">{msg.consentStepTitle}</h1>
                    <p className="welcome-body" style={{ maxWidth: "332px", fontSize: "0.85rem" }}>
                      {msg.consentStepSubtitle}
                    </p>

                    {bannerText && (
                      <div className="toast-banner" role="alert">
                        {bannerText}
                      </div>
                    )}

                    <div className="pixel-consent-step" data-testid="onboarding-consent-card">
                      <div className={`pixel-consent-card${draftLegalChecked ? " checked" : ""}`}>
                        <label className="pixel-consent-row">
                          <input
                            type="checkbox"
                            checked={draftLegalChecked}
                            onChange={(e) => {
                              setDraftLegalChecked(e.target.checked);
                              if (e.target.checked && bannerText === msg.consentLegalRequiredHint) {
                                setBannerText(null);
                              }
                            }}
                          />
                          <span>
                            {msg.consentLegalPrefix}
                            <button
                              type="button"
                              className="pixel-inline-link"
                              onClick={() => setLegalModalOpen(true)}
                            >
                              {msg.consentLegalLink}
                            </button>
                            {" *"}
                          </span>
                        </label>
                      </div>

                      <div
                        className={`pixel-consent-card${draftAnalyticsChecked ? " checked" : ""}`}
                      >
                        <label className="pixel-consent-row">
                          <input
                            type="checkbox"
                            checked={draftAnalyticsChecked}
                            onChange={(e) => setDraftAnalyticsChecked(e.target.checked)}
                          />
                          <span>
                            <strong>{msg.consentAnalyticsLabel}</strong>
                            <small className="pixel-consent-sub">{msg.consentAnalyticsSub}</small>
                          </span>
                        </label>
                      </div>

                      <button
                        type="button"
                        className="primary-cta"
                        data-testid="consent-continue-btn"
                        disabled={!draftLegalChecked}
                        onClick={() => void ensureLegalConsentSaved()}
                      >
                        {msg.consentContinueButton}
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <h1 className="welcome-title">{msg.welcomeTitle}</h1>
                    <p className="welcome-body">{msg.welcomeBody}</p>

                    {bannerText && (
                      <div className="toast-banner" role="alert">
                        {bannerText}
                      </div>
                    )}

                    {!showManualWifiPanel ? (
                      <div className="cta-stack">
                        {googleAccount.signed_in && googleAccount.email ? (
                          <div className="inline-box" style={{ alignItems: "center" }}>
                            <div className="quick-substatus">
                              {msg.googleSignedInBadge.replace("{email}", googleAccount.email)}
                            </div>
                            <span style={{ fontSize: "0.75rem", color: "#9ea6b5" }}>
                              {msg.googleAutoPairingHint}
                            </span>
                            {discoveredPhones
                              .filter((p) => p.same_google_account)
                              .map((phone) => (
                                <button
                                  key={phone.ed25519_pub_hex || phone.host}
                                  type="button"
                                  className="primary-cta"
                                  onClick={() => void handleConnectPhone(phone)}
                                >
                                  {msg.connectDiscoveredButton.replace("{model}", phone.model_name)}
                                </button>
                              ))}
                            <button
                              type="button"
                              className="primary-cta"
                              disabled={signingInGoogle || scanningWifi}
                              onClick={() => void handleManualReconnectNow()}
                            >
                              {signingInGoogle
                                ? msg.signingInWithGoogleButton
                                : msg.reconnectNowButton}
                            </button>
                            <button
                              type="button"
                              className="subtle-btn"
                              onClick={() => void handleGoogleSignOut()}
                            >
                              {msg.googleSignOutButton}
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="google-btn"
                            disabled={
                              signingInGoogle ||
                              (!privacyConsent.legal_accepted && !draftLegalChecked)
                            }
                            onClick={() => void handleGoogleSignIn()}
                          >
                            <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                              <path
                                fill="#4285F4"
                                d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
                              />
                              <path
                                fill="#34A853"
                                d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
                              />
                              <path
                                fill="#FBBC05"
                                d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"
                              />
                              <path
                                fill="#EA4335"
                                d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"
                              />
                            </svg>
                            <span>
                              {signingInGoogle
                                ? msg.signingInWithGoogleButton
                                : msg.signInWithGoogleButton}
                            </span>
                          </button>
                        )}

                        <button
                          type="button"
                          className="subtle-btn"
                          onClick={async () => {
                            if (!(await ensureLegalConsentSaved())) {
                              return;
                            }
                            void activeBridge.trackUiEvent?.("onboarding_manual_wifi_opened");
                            setShowManualWifiPanel(true);
                            setScanningWifi(true);
                            try {
                              setDiscoveredPhones(await activeBridge.discoverLanPhones());
                            } finally {
                              setScanningWifi(false);
                            }
                          }}
                        >
                          {msg.manualWifiToggle}
                        </button>
                      </div>
                    ) : (
                      <div className="cta-stack">
                        {discoveredPhones.length === 0 ? (
                          <p
                            style={{
                              fontSize: "0.8rem",
                              color: "var(--gb-text-muted)",
                              margin: "0 0 4px 0",
                            }}
                          >
                            {msg.manualWifiEmptyHint}
                          </p>
                        ) : (
                          discoveredPhones.map((phone) => (
                            <button
                              key={phone.ed25519_pub_hex || phone.host}
                              type="button"
                              className="primary-cta"
                              onClick={() => void handleConnectPhone(phone)}
                            >
                              {msg.connectDiscoveredButton.replace("{model}", phone.model_name)}
                            </button>
                          ))
                        )}

                        <div
                          style={{
                            display: "flex",
                            justifyContent: "center",
                            gap: "8px",
                            flexWrap: "wrap",
                          }}
                        >
                          <button
                            type="button"
                            className="subtle-btn"
                            disabled={scanningWifi}
                            onClick={async () => {
                              setScanningWifi(true);
                              try {
                                setDiscoveredPhones(await activeBridge.discoverLanPhones());
                              } finally {
                                setScanningWifi(false);
                              }
                            }}
                          >
                            {msg.rescanWifiButton}
                          </button>

                          <button
                            type="button"
                            className="subtle-btn"
                            onClick={() => setShowDirectLinkBox((v) => !v)}
                          >
                            {msg.guestWifiToggle}
                          </button>
                        </div>

                        {showDirectLinkBox && (
                          <div className="inline-box">
                            <input
                              type="text"
                              className="inline-input"
                              placeholder={msg.guestWifiPlaceholder}
                              value={directLinkInput}
                              onChange={(e) => setDirectLinkInput(e.target.value)}
                            />
                            <button
                              type="button"
                              className="primary-cta"
                              onClick={() => void handleDirectLinkConnect()}
                            >
                              {msg.guestWifiConnectButton}
                            </button>
                          </div>
                        )}

                        <button
                          type="button"
                          className="subtle-btn"
                          onClick={() => {
                            setShowManualWifiPanel(false);
                            setShowDirectLinkBox(false);
                          }}
                        >
                          {msg.manualWifiBackToGoogle}
                        </button>
                      </div>
                    )}
                  </>
                )}
              </section>

              <div className="pixel-gesture-footer" aria-hidden="true">
                <div className="pixel-gesture-pill" />
              </div>
            </>
          ) : (
            /* VIEW C: Connected Googlebook 4-Column Phone App Launcher inside the Pixel Frame */
            <>
              <div className="pixel-launcher-body">
                <div className="search-pill">
                  <svg className="search-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                    <circle cx="11" cy="11" r="7" stroke="currentColor" strokeWidth="2.1" />
                    <path
                      d="M16.5 16.5L21 21"
                      stroke="currentColor"
                      strokeWidth="2.1"
                      strokeLinecap="round"
                    />
                  </svg>
                  <input
                    ref={searchRef}
                    type="search"
                    className="search-input"
                    aria-label={msg.searchAriaLabel}
                    placeholder={msg.searchPlaceholder}
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  <button
                    type="button"
                    className="chevron-circle-btn"
                    aria-label={msg.quickMenuAriaLabel}
                    aria-expanded={quickOpen}
                    onClick={() => setQuickOpen((v) => !v)}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                      <path
                        d="M6 9.5L12 15.5L18 9.5"
                        stroke="currentColor"
                        strokeWidth="2.4"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                  </button>
                </div>

                {!quickOpen && drive && (
                  <button
                    type="button"
                    className={`drive-bar-chip${drive.mounted ? "" : " pending"}`}
                    onClick={() =>
                      void (!drive.mounted && (needsWinFspInstall || !drive.driver_ready)
                        ? handleInstallWinFsp()
                        : handleOpenDrive())
                    }
                  >
                    <GbridgeAppIconSvg size={18} />
                    <span>
                      {drive.mounted
                        ? msg.driveReadyChip
                            .replace("{model}", modelLabel)
                            .replace("{mount}", mountLabel)
                        : (needsWinFspInstall || !drive.driver_ready
                            ? msg.driveEnableDriverChip
                            : msg.driveWaitingPermissionChip
                          ).replace("{mount}", mountLabel)}
                    </span>
                  </button>
                )}

                {quickOpen && (
                  <section className="quick-sheet" aria-label={modelLabel}>
                    <div className="quick-status-row">
                      <span className="quick-phone-name">
                        {modelLabel}
                        {batteryPct !== undefined ? ` · ${batteryPct}%` : ""}
                      </span>
                      <span className="quick-substatus">{msg.statusAllActive}</span>
                    </div>

                    <div className="quick-tiles-grid">
                      {needsWinFspInstall || (drive && !drive.driver_ready) ? (
                        <button
                          type="button"
                          className="quick-tile accent"
                          onClick={() => void handleInstallWinFsp()}
                        >
                          <GbridgeAppIconSvg size={18} />
                          <span>{msg.quickInstallDriver}</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="quick-tile accent"
                          onClick={() => void handleOpenDrive()}
                        >
                          <GbridgeAppIconSvg size={18} />
                          <span>
                            {msg.quickOpenDrive
                              .replace("{model}", modelLabel)
                              .replace("{mount}", mountLabel)}
                          </span>
                        </button>
                      )}

                      <button
                        type="button"
                        className="quick-tile"
                        onClick={() => void handleRefreshApps()}
                      >
                        {msg.quickRefreshApps}
                      </button>

                      <button
                        type="button"
                        className="quick-tile"
                        onClick={() => void handleToggleRing()}
                      >
                        {hub?.ring_active ? msg.quickStopRingPhone : msg.quickRingPhone}
                      </button>

                      <button
                        type="button"
                        className="quick-tile"
                        onClick={() => void handleToggleAnalyticsOptIn()}
                      >
                        {privacyConsent.analytics_opt_in
                          ? msg.quickAnalyticsOn
                          : msg.quickAnalyticsOff}
                      </button>

                      <button
                        type="button"
                        className="quick-tile"
                        onClick={() => setLegalModalOpen(true)}
                      >
                        {msg.quickPrivacyPolicy}
                      </button>

                      {privacyConsent.analytics_opt_in && (
                        <button
                          type="button"
                          className="quick-tile"
                          onClick={() => void handleDeleteDiagnosticData()}
                        >
                          {msg.quickDeleteDiagnostics}
                        </button>
                      )}

                      <button
                        type="button"
                        className="quick-tile danger"
                        onClick={() => void handleSignOut()}
                      >
                        {msg.quickSignOut}
                      </button>
                    </div>

                    <div className="quick-footer-row">
                      <button
                        type="button"
                        className="subtle-btn"
                        onClick={() => setLocale((l) => (l === "de" ? "en" : "de"))}
                      >
                        {locale === "de" ? "DE / EN" : "EN / DE"}
                      </button>
                      <button
                        type="button"
                        className="subtle-btn"
                        onClick={async () => {
                          setQuickOpen(false);
                          if (typeof activeBridge.checkForUpdate !== "function") return;
                          try {
                            const info = await activeBridge.checkForUpdate();
                            if (info.update_available) {
                              setAvailableUpdate(info);
                            } else {
                              setBannerText(`gbridge v${info.current_version} is up to date.`);
                            }
                          } catch (err) {
                            setBannerText(
                              err instanceof Error ? err.message : "Update check failed.",
                            );
                          }
                        }}
                      >
                        Check for updates
                      </button>
                      <button
                        type="button"
                        className="subtle-btn"
                        onClick={() => void handleMinimizeWindow()}
                      >
                        {msg.quickHideWindow}
                      </button>
                    </div>
                  </section>
                )}

                {bannerText && (
                  <div className="toast-banner" role="alert">
                    {bannerText}
                  </div>
                )}

                <section className="app-grid" aria-label="Phone Apps">
                  {filteredApps.length === 0 ? (
                    apps.length === 0 && !searchQuery.trim() ? (
                      <div
                        className="empty-apps"
                        style={{
                          display: "flex",
                          flexDirection: "column",
                          alignItems: "center",
                          gap: "10px",
                        }}
                      >
                        <p style={{ margin: 0 }}>{msg.phoneUnreachableHint}</p>
                        <button
                          type="button"
                          className="primary-cta"
                          onClick={async () => {
                            setBannerText(null);
                            await refreshConnectedState();
                            const fresh = await activeBridge.listApps("", true);
                            setApps(fresh);
                          }}
                        >
                          {msg.retryConnectionButton}
                        </button>
                        <button
                          type="button"
                          className="subtle-btn"
                          onClick={() => void handleSignOut()}
                        >
                          {msg.repairPhoneButton}
                        </button>
                      </div>
                    ) : (
                      <div className="empty-apps">{msg.emptyApps}</div>
                    )
                  ) : (
                    filteredApps.map((app) => (
                      <button
                        key={app.package_name}
                        type="button"
                        className="app-tile"
                        disabled={launchingLabel !== null}
                        onClick={() => void handleAppClick(app)}
                        title={app.label}
                      >
                        {app.icon_data_url ? (
                          <img
                            src={app.icon_data_url}
                            alt=""
                            className="app-icon-img"
                            loading="lazy"
                          />
                        ) : (
                          <span
                            className="app-icon-fallback"
                            style={{ backgroundColor: colorForPackage(app.package_name) }}
                            aria-hidden="true"
                          >
                            {app.label.slice(0, 1).toUpperCase()}
                          </span>
                        )}
                        <span className="app-label">{app.label}</span>
                      </button>
                    ))
                  )}
                </section>
              </div>

              <div className="pixel-gesture-footer" aria-hidden="true">
                <div className="pixel-gesture-pill" />
              </div>
            </>
          )}

          {transferNotice && (
            <div className="pixel-transfer-pill" role="status" data-testid="transfer-action-pill">
              <span className="pixel-transfer-pill-text">
                {transferNotice.kind === "copied_url" && `🔗 ${msg.transferCopiedUrlLabel}`}
                {transferNotice.kind === "opened_url" && `✓ ${msg.transferOpenedUrlLabel}`}
                {transferNotice.kind === "saved_file" &&
                  `📥 ${msg.transferSavedFileLabel.replace("{file}", transferNotice.label)}`}
                {transferNotice.kind === "sent_to_phone" &&
                  `📤 ${msg.transferSentToPhoneLabel.replace("{file}", transferNotice.label)}`}
              </span>
              <div className="pixel-transfer-pill-actions">
                {transferNotice.kind === "copied_url" && transferNotice.url && (
                  <button
                    type="button"
                    className="pixel-transfer-action-btn"
                    onClick={() => {
                      const targetUrl = transferNotice.url;
                      if (targetUrl) {
                        void activeBridge.openExternalUrl?.(targetUrl);
                      }
                      setTransferNotice(null);
                    }}
                  >
                    {msg.transferOpenBrowserButton}
                  </button>
                )}
                {transferNotice.kind === "saved_file" && transferNotice.saved_path && (
                  <>
                    <button
                      type="button"
                      className="pixel-transfer-action-btn"
                      onClick={() => {
                        const targetPath = transferNotice.saved_path;
                        if (targetPath) {
                          void activeBridge.openDownloadedFile?.(targetPath, false);
                        }
                      }}
                    >
                      {msg.transferOpenFileButton}
                    </button>
                    <button
                      type="button"
                      className="pixel-transfer-action-btn secondary"
                      onClick={() => {
                        const targetPath = transferNotice.saved_path;
                        if (targetPath) {
                          void activeBridge.openDownloadedFile?.(targetPath, true);
                        }
                      }}
                    >
                      {msg.transferShowFolderButton}
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="pixel-modal-close"
                  aria-label={msg.legalCloseButton}
                  onClick={() => setTransferNotice(null)}
                >
                  ✕
                </button>
              </div>
            </div>
          )}

          {feedbackModalOpen && (
            <FeedbackModal
              msg={msg}
              activeRoute={
                activeStream
                  ? `/stream/${activeStream.package_name}`
                  : pairedPeer
                    ? "/launcher"
                    : "/welcome"
              }
              onSubmit={async (input) => {
                if (!activeBridge.submitFeedback) {
                  return {
                    status: "accepted",
                    queued_offline: true,
                    reason: null,
                    reference_code: "LOCAL",
                  };
                }
                return activeBridge.submitFeedback(input);
              }}
              onSuccess={(bannerMsg) => {
                setBannerText(bannerMsg);
                setLiveAnnouncement(bannerMsg);
              }}
              onClose={() => setFeedbackModalOpen(false)}
            />
          )}

          {legalModalOpen && (
            <PrivacyLegalModal
              msg={msg}
              legalBaseUrl={privacyConsent.legal_base_url}
              onClose={() => setLegalModalOpen(false)}
            />
          )}

          {profileMenuOpen && !activeStream && (
            <div
              className="pixel-profile-backdrop"
              role="presentation"
              onClick={() => setProfileMenuOpen(false)}
            >
              <div
                className="pixel-profile-popover"
                role="dialog"
                aria-label="Profile & Settings"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="pixel-profile-head">
                  <div className="pixel-profile-avatar" aria-hidden="true">
                    {(
                      googleAccount.display_name ||
                      googleAccount.email ||
                      pairedPeer?.display_name ||
                      "G"
                    )
                      .trim()
                      .slice(0, 1)
                      .toUpperCase()}
                  </div>
                  <div className="pixel-profile-meta">
                    <div className="pixel-profile-name">
                      {googleAccount.display_name || (pairedPeer ? modelLabel : "gbridge")}
                    </div>
                    <div className="pixel-profile-email">
                      {googleAccount.email || "Local Wi-Fi mode"}
                    </div>
                  </div>
                </div>

                <div className="pixel-profile-section">
                  <span className="pixel-profile-label">Appearance</span>
                  <div className="pixel-theme-segmented" role="group" aria-label="Appearance">
                    {(["system", "dark", "light"] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`pixel-theme-seg-btn${themeMode === m ? " active" : ""}`}
                        aria-pressed={themeMode === m}
                        onClick={() => handleSelectThemeMode(m)}
                      >
                        {m === "system" ? "System" : m === "dark" ? "Dark" : "Light"}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="pixel-profile-actions">
                  <button
                    type="button"
                    className="pixel-profile-item update-cta"
                    onClick={async () => {
                      setProfileMenuOpen(false);
                      if (typeof activeBridge.checkForUpdate !== "function") return;
                      try {
                        const info = await activeBridge.checkForUpdate();
                        if (info.update_available) {
                          setAvailableUpdate(info);
                        } else {
                          setBannerText(`gbridge v${info.current_version} is up to date.`);
                        }
                      } catch (err) {
                        setBannerText(err instanceof Error ? err.message : "Update check failed.");
                      }
                    }}
                  >
                    <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                      <path
                        d="M13.5 8a5.5 5.5 0 1 1-1.35-3.6M13.5 2.8v2.7h-2.7"
                        stroke="currentColor"
                        strokeWidth="1.6"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                    <span>Check for updates</span>
                  </button>
                  <button
                    type="button"
                    className="pixel-profile-item"
                    onClick={() => {
                      setProfileMenuOpen(false);
                      setLegalModalOpen(true);
                    }}
                  >
                    <span>{msg.quickPrivacyPolicy}</span>
                  </button>
                  {(pairedPeer || googleAccount.signed_in) && (
                    <button
                      type="button"
                      className="pixel-profile-item danger"
                      onClick={() => {
                        setProfileMenuOpen(false);
                        void handleSignOut();
                      }}
                    >
                      <span>{msg.headerSignOutAria}</span>
                    </button>
                  )}
                </div>

                <div className="pixel-profile-footer">
                  <span data-testid="profile-app-version">
                    gbridge v{status?.app_version || "7.0.0"}
                  </span>
                  <span>MIT Open Source</span>
                </div>
              </div>
            </div>
          )}

          {availableUpdate && (
            <UpdateModal
              info={availableUpdate}
              bridge={activeBridge}
              onLater={() => setAvailableUpdate(null)}
              onSkip={(version) => {
                void activeBridge.skipUpdateVersion?.(version);
                setAvailableUpdate(null);
              }}
            />
          )}
        </div>
      </main>
    </div>
  );
}
