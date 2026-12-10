# System requirements

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26

Every requirement carries a stable ID, maps to one or more needs in [needs.md](../product/needs.md), specifies a MoSCoW priority for v1.0, and defines a verifiable acceptance criterion.

**Verification methods:**
- `U` = Unit test
- `C` = Contract / integration test (simulated peer or AVD emulator)
- `H` = Hardware-in-the-loop (HIL) E2E test with physical Google Pixel
- `P` = Performance / soak / battery benchmark
- `S` = Security / fuzz / static analysis check
- `M` = Manual usability / accessibility audit

---

## 1. Functional Requirements

### 1.1 Discovery, Pairing & Session Management (`FR-PAIR`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-PAIR-001 | Automatic local discovery via mDNS (`_gbridge._udp.local`) on IPv4/IPv6 LANs, with optional BLE advertisement beacon and USB (ADB forward) auto-detection. | N-40, N-41 | Must | Desktop detects phone within ≤ 2 s of both joining the same LAN or connecting via USB. | C, H |
| FR-PAIR-002 | Initial pairing uses a QR code (displayed on desktop, scanned by Android Companion) carrying an ephemeral SPAKE2/X25519 bootstrap secret + local endpoints, followed by a 6-digit human-verifiable SAS confirmation code on both screens. | N-40, N-51 | Must | Pairing succeeds end-to-end in < 90 s; mismatched SAS code aborts pairing and persists no keys. | C, H, S |
| FR-PAIR-003 | Progressive Capability Onboarding: basic QR pairing immediately activates Base Mode (Virtual Drive, Notifications, Quick Share, Phone Hub Status, Manual Clipboard). A guided in-wizard Wireless Debugging step pairs ADB-over-TLS once to unlock Enhanced Mode (Per-App Virtual Display Streaming + 24/7 Background Clipboard). | N-40, N-53 | Must | Base Mode works without Developer Options enabled; Enhanced Mode activates cleanly after 6-digit Wireless Debugging pairing code without terminal commands. | H, M |
| FR-PAIR-004 | Silent automatic reconnection across laptop sleep/wake, Wi-Fi roaming, IP changes, and dynamic Wireless Debugging port rotation (resolved via `_adb-tls-connect._tcp` mDNS + Companion handshake). | N-41 | Must | Laptop wake-from-sleep reconnects Companion tunnel in ≤ 3 s and restores Enhanced Mode without user interaction (unless phone rebooted and Android requires one-tap Wireless Debugging re-enable, in which case a clear action banner appears). | H, P |
| FR-PAIR-005 | Automatic seamless transport upgrade: when a paired phone is plugged in via USB, data-heavy streams (Virtual Drive & App Streaming) transparently migrate to USB within ≤ 2 s without unmounting the drive or closing open app windows, and fall back to Wi-Fi on unplug. | N-14, N-41 | Should | Open file read + active app stream continue uninterrupted across USB plug/unplug events. | H |
| FR-PAIR-006 | Granular per-feature permissions (App Streaming, Virtual Drive, Clipboard, Notifications, Quick Share) toggleable independently on both desktop and phone; instant one-click Unpair/Revoke from either device. | N-52, N-53 | Must | Revoking a device immediately terminates active streams, unmounts the virtual drive within ≤ 1 s, deletes pinned public keys, and rejects subsequent reconnects. | C, H, S |

### 1.2 Per-App Android Streaming ("Cast My Apps") (`FR-STREAM`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-STREAM-001 | Desktop app launcher lists all launchable Android apps installed on the paired phone (name, package ID, cached PNG/WebP icon, recently used apps, pinned favorites, instant search). | N-01 | Must | Catalog syncs in ≤ 3 s on first connect and incrementally on package install/uninstall; search filters in < 16 ms. | C, H |
| FR-STREAM-002 | Launching an Android app opens it in an independent, dedicated, resizable desktop window backed by an Android virtual display (`--new-display` / dynamic flex resize), keeping the physical phone screen off/locked. | N-01, N-02 | Must | Cold-start to first rendered frame ≤ 2.0 s; resizing the desktop window dynamically updates Android virtual display dimensions and DPI cleanly; physical phone screen remains off. | H, P |
| FR-STREAM-003 | Support running at least 3 concurrent Android app windows simultaneously, each independently focusable, movable, minimizable, and closeable. | N-02 | Must | 3 separate Android apps run concurrently for 30 min with independent input focus and zero frame deadlock. | H, P |
| FR-STREAM-004 | Full desktop input mapping: physical keyboard (UTF-8, German umlauts/dead keys, `Ctrl+C/V/X/A/Z` mapped to Android shortcuts, Alt+Tab isolation), mouse clicks/right-click (Back)/middle-click (Home), smooth trackpad/wheel scroll, pinch-zoom (`Ctrl+Scroll`), and file drag-and-drop into streamed apps. | N-03 | Must | Typing German/English text, scrolling lists, and keyboard copy/paste work reliably in WhatsApp, Chrome, and Notes test apps. | H |
| FR-STREAM-005 | Bidirectional audio streaming from Android apps to the desktop audio sink (Opus low-latency codec) with per-window mute/volume control and optional microphone forwarding for calls/voice notes. | N-04 | Must (playback) / Should (mic) | Audio latency ≤ 60 ms; A/V lip-sync drift ≤ 40 ms; muting window silences desktop output without muting phone hardware permanently. | H, P |
| FR-STREAM-006 | Hardware-accelerated video encoding (H.265/HEVC preferred, H.264 fallback, AV1 where supported) with adaptive bitrate (2–24 Mbps) and automatic pause/low-fps throttling when the desktop window is minimized or occluded. | N-02, N-42 | Must | Sustained 60 fps at 1080p on 5 GHz Wi-Fi; minimizing window drops network traffic by ≥ 90% within 2 s. | H, P |
| FR-STREAM-007 | Honest `FLAG_SECURE` & Handoff handling: detect protected windows (banking, DRM, password managers) and show a clear privacy overlay ("Protected content — view on your phone") instead of a black box; if the user opens a streamed app physically on the phone, cleanly pause/close the desktop stream with a toast notice. | N-05, N-53 | Must | Opening a `FLAG_SECURE` test activity triggers the privacy overlay within ≤ 500 ms; launching the same package on the physical phone ends the stream cleanly. | H |
| FR-STREAM-008 | Full phone screen mirror mode ("Mirror Phone") available on demand from Phone Hub for apps/settings that cannot run on a virtual display. | N-06 | Should | One click opens main display mirror with touch/keyboard control and optional "turn phone screen off while mirroring". | H |

### 1.3 Real-Time Virtual Phone Drive (`FR-VFS`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-VFS-001 | Automatically mount the connected phone's primary shared storage (`/storage/emulated/0`) as a native OS drive/mountpoint: on Windows as a mapped drive letter (default `P:\`, configurable) labeled with the device name (e.g., `Google Pixel`) via **WinFsp**; on Linux as a **FUSE3** mount at `~/Google Pixel` (configurable) with GVFS/bookmark integration. | N-10, N-60 | Must | Drive appears in Windows File Explorer ("This PC" + Quick Access) and Linux Nautilus/Dolphin within ≤ 2 s of phone connect; disappears cleanly within ≤ 1 s on disconnect/unpair. | C, H |
| FR-VFS-002 | Full real-time POSIX/Win32 file operations: list directories, stat attributes/timestamps, random-access read (streaming video/audio, opening PDFs/Office docs/images directly), create, write, truncate, atomic rename/move, mkdir/rmdir, and delete (with optional Trash/Recycle support or confirmation). | N-11 | Must | Automated VFS compliance suite (WinFsp test suite + Linux pjdfstest subset) passes 100%; opening a 100 MB MP4 in VLC seeks immediately without pre-downloading the whole file; editing & saving a `.docx`/`.txt` file updates the phone copy in real time. | C, H |
| FR-VFS-003 | Curated virtual shortcut folders at drive root (configurable) or top-level bookmarks for instant access to `Photos & Camera (DCIM)`, `Screenshots`, `Downloads`, `Documents`, and `Recent Files`, alongside full `Internal Storage`. | N-11, N-12 | Should | Navigating to `P:\Photos` or `~/Google Pixel/Screenshots` resolves directly with zero duplicate storage. | C, H |
| FR-VFS-004 | High-performance local metadata cache (TTL-bounded + real-time push invalidation via Android `FileObserver` / `ContentObserver`), thumbnail prefetching, and chunked range reads with read-ahead. | N-11, N-13 | Must | Taking a photo on the Pixel makes it visible in an already-open Explorer/Nautilus folder within ≤ 2 s; opening a 500-photo `DCIM/Camera` folder lists in ≤ 150 ms. | C, H, P |
| FR-VFS-005 | Non-blocking resilience: every VFS RPC enforces strict deadlines (≤ 3 s metadata, ≤ 10 s chunk I/O) with bounded retries; on connection loss, pending operations return clean OS `ERROR_DEV_NOT_EXIST`/`ENOTCONN` errors rather than hanging Explorer or file manager threads. | N-13 | Must | Abruptly enabling Airplane Mode on the phone during active browsing/copying causes zero Explorer/Nautilus freeze (> 3 s) and cleanly unmounts the drive. | C, H |
| FR-VFS-006 | Strict path canonicalization and sandbox enforcement on the Android File Server: reject `..` traversal, symlink escapes outside `/storage/emulated/0`, and hidden system/app private paths (`/data/data`, `/Android/data` unless explicitly permitted by OS). | N-53 | Must | Fuzz/unit suite with 100+ traversal/symlink/null-byte payloads returns `EACCES`/`ENOENT` on 100% of escape attempts. | U, S |

### 1.4 Universal Clipboard (`FR-CLIP`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-CLIP-001 | Bidirectional automatic synchronization of plain text, URLs, and rich UTF-8 text (up to 4 MB configurable) between Android and Windows/Linux without manual user action. | N-20 | Must | Copying on Pixel → `Ctrl+V` on Windows/Linux works in ≤ 300 ms (and vice versa) across 100 consecutive copies. | C, H, P |
| FR-CLIP-002 | Bidirectional synchronization of copied images & screenshots (PNG/JPEG/WebP, up to 16 MB configurable, compressed in transit). | N-21 | Must | Taking/copying a screenshot on Pixel and pressing `Ctrl+V` into a desktop editor pastes the full image within ≤ 800 ms. | C, H |
| FR-CLIP-003 | Deterministic loop prevention using SHA-256 content hashes + monotonic device sequence IDs + origin tagging. | N-20 | Must | Rapid alternating copies between PC and phone produce 0 echo loops or duplicate clipboard writes. | U, C |
| FR-CLIP-004 | Sensitive-content protection by default: honor Android's `ClipDescription.EXTRA_IS_SENSITIVE` (Android 13+) and Windows' `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory` formats; never sync flagged passwords/secrets unless the user explicitly overrides per session. | N-22, N-53 | Must | Copying a password from Bitwarden/1Password/Google Password Manager (setting `EXTRA_IS_SENSITIVE=true`) triggers 0 outbound clipboard packets. | C, H, S |
| FR-CLIP-005 | One-click "Pause Clipboard Sync" toggle (tray + Android tile) and optional auto-clear timeout (e.g., clear synced clipboard after N minutes). | N-22 | Must | Toggling Pause immediately stops bidirectional sync until resumed. | C, H |
| FR-CLIP-006 | Graceful Base-Mode fallback: if Enhanced Mode (Wireless ADB) is unavailable, PC → Phone clipboard continues seamlessly, and Phone → PC works via one-tap Quick Settings Tile / Share action / active stream window. | N-20, N-40 | Must | Disconnecting ADB degrades Phone → PC gracefully with a non-intrusive status badge instead of silent failure. | H |

### 1.5 Quick Share Interoperability (`FR-QSHARE`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-QSHARE-001 | Native Quick Share protocol receiver on Linux and Windows (mDNS + optional BLE advertisement + UKEY2/AES-256-GCM handshake + Wi-Fi LAN transfer), discoverable directly from Android's built-in Quick Share sheet. | N-25 | Should | Sending a photo/file/URL via Pixel's native Quick Share menu discovers the Linux/Windows PC and completes transfer with integrity verification. | H, S |
| FR-QSHARE-002 | Native Quick Share sender from desktop (file explorer context menu / drag-and-drop onto Phone Hub / CLI) to nearby Android devices, with automatic acceptance for already-paired `gbridge` devices. | N-26 | Should | Right-click "Send via gbridge / Quick Share" sends multi-file bundles to Pixel at ≥ 30 MB/s on 5 GHz Wi-Fi. | H |
| FR-QSHARE-003 | Visibility modes matching Google Quick Share: `Off`, `Paired Devices Only` (default), `Everyone for 10 minutes`. On Windows, detect if Google's official Quick Share app is already running to avoid port/mDNS conflicts and offer seamless coexistence. | N-25, N-53 | Should | Default visibility rejects unknown devices; coexistence check detects official Windows Quick Share and warns/defers cleanly. | C, H |

### 1.6 Unified Notifications, Phone Hub & Continue On (`FR-NOTIF`, `FR-HUB`, `FR-CONT`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-NOTIF-001 | Real-time 2-way notification sync using Android `NotificationListenerService` → native Windows Toast Notifications (WinRT) and Linux Freedesktop Notifications (D-Bus `org.freedesktop.Notifications`), preserving app icon, title, body, conversation avatar, and grouping. | N-30 | Must | Notification posted on Pixel appears on desktop within ≤ 500 ms with correct icon and text; per-app blocklist respected. | C, H |
| FR-NOTIF-002 | Bidirectional dismissal & inline messaging replies: dismissing on desktop clears the notification on Android (and vice versa); replying inline on desktop invokes Android `RemoteInput` directly. | N-31 | Must | Inline reply to WhatsApp/Messages/Signal notification sends message; dismissal syncs in ≤ 500 ms both ways. | H |
| FR-NOTIF-003 | Clicking any mirrored notification launches that app directly into a streamed desktop window (`FR-STREAM-002`) when Enhanced Mode is active (or focuses the already-open stream window). | N-32 | Must | Clicking a chat notification opens the exact app stream window within ≤ 2.0 s. | H |
| FR-NOTIF-004 | Automatic 2FA/OTP detection on incoming notifications (local regex/pattern extraction, zero cloud) offering a 1-click "Copy code" action button on the desktop notification. | N-33 | Should | SMS/notification containing a 6-digit verification code displays a "Copy 123456" action button; clicking copies to desktop clipboard. | U, C, H |
| FR-HUB-001 | Desktop Phone Hub flyout (Material 3 Expressive tray popover) showing real-time phone status: device name/model, connection mode (Wi-Fi / USB / Offline), battery % & charging state, cellular signal strength, Wi-Fi SSID/5G status, and Quick Access strip (Recent Photos/Screenshots + Recent Apps). | N-12, N-34 | Must | Status updates within ≤ 5 s of changes on phone; recent photos strip loads thumbnails in ≤ 500 ms. | C, H |
| FR-HUB-002 | Quick Controls: **Locate / Ring Phone** (triggers audible ring overriding silent/vibrate mode until dismissed on phone or PC) and **2-Way Do Not Disturb / Silence Sync**. | N-34 | Must | Clicking "Ring Phone" plays ringtone even when phone is on silent; toggling DND updates both devices within ≤ 1 s. | H |
| FR-HUB-003 | Optional **Instant Hotspot** trigger via Bluetooth fallback when desktop loses Wi-Fi (best-effort within Android OS permissions; clearly explains OEM/OS limitations if blocked). | N-36 | Could | On supported Pixel config, desktop triggers hotspot prompt/activation over BLE when offline. | H |
| FR-CONT-001 | **Continue On (Task Handoff):** Observe active foreground app / active browser URL (opt-in) on the phone and display a "Continue on PC" pill in Phone Hub; one click opens URLs in the desktop default browser or launches the Android app in a streamed window. | N-35 | Should | Opening an article or app on Pixel surfaces the handoff badge on desktop within ≤ 2 s; clicking resumes seamlessly. | H |

### 1.7 Diagnostics, CLI & Accessibility (`FR-UX`)

| ID | Requirement | Needs | Prio | Acceptance criterion | Verify |
|---|---|---|---|---|---|
| FR-UX-001 | Built-in **Doctor** self-check accessible in UI and CLI (`gbridge doctor`): verifies WinFsp/FUSE3 driver, mDNS/firewall rules, ADB binary, paired keys, Wireless Debugging status, and Companion permissions—giving actionable fix buttons. | N-43 | Must | `gbridge doctor` detects missing WinFsp/FUSE, blocked UDP 5353/QUIC port, or disabled Android notification access and reports exact remediation. | C, H |
| FR-UX-002 | One-click **Export Diagnostics Bundle** (redacted logs, OS/driver versions, protocol stats — strictly stripped of file contents, clipboard text, notifications, IPs/SSIDs/keys). | N-43, N-50 | Must | Automated redaction test confirms 0 secrets, clipboard strings, or notification bodies appear in exported bundle. | U, S |
| FR-UX-003 | Full CLI parity (`gbridge status`, `gbridge apps`, `gbridge launch <pkg>`, `gbridge mount/unmount`, `gbridge send <file>`, `gbridge clip`, `gbridge doctor`) for power users and automated testing. | N-60, N-63 | Should | All CLI subcommands return structured exit codes and optional `--json` output. | C |

---

## 2. Non-Functional Requirements

### 2.1 Performance & Resource Efficiency (`NFR-PERF`)

| ID | Requirement | Target | Verify |
|---|---|---|---|
| NFR-PERF-001 | App Stream cold start (click → first rendered frame) | ≤ 2.0 s (Wi-Fi 5/6 GHz), ≤ 1.2 s (USB) | P, H |
| NFR-PERF-002 | App Stream interactive motion-to-photon latency | ≤ 40 ms (5 GHz LAN), ≤ 20 ms (USB) at 1080p60 | P, H |
| NFR-PERF-003 | Virtual Drive directory listing (500 files, warm/cold) | ≤ 150 ms cold, ≤ 20 ms cached | P, C |
| NFR-PERF-004 | Virtual Drive sequential read/write throughput | ≥ 40 MB/s (Wi-Fi 6), ≥ 120 MB/s (USB 3) | P, H |
| NFR-PERF-005 | Universal Clipboard end-to-end latency (text ≤ 10 KB) | ≤ 300 ms p95 on LAN | P, H |
| NFR-PERF-006 | Desktop idle resource budget (connected, no active stream) | RAM ≤ 120 MB RSS total; CPU ≤ 0.5% average | P |
| NFR-PERF-007 | Android Companion idle battery impact (connected on Wi-Fi) | ≤ 1.5% battery per 8 hours idle (verified via `dumpsys batterystats`) | P, H |
| NFR-PERF-008 | Desktop cold launch to tray-ready | ≤ 1.5 s | P |

### 2.2 Reliability & Resilience (`NFR-REL`)

| ID | Requirement | Target | Verify |
|---|---|---|---|
| NFR-REL-001 | Automatic reconnect after laptop sleep/hibernate or Wi-Fi change | ≤ 3 s p95, ≥ 99% success over 50 cycles | H, P |
| NFR-REL-002 | Zero OS shell hang on abrupt disconnect | 0 Windows Explorer or Nautilus/Dolphin hangs (> 3 s) across 20 abrupt kill/Airplane-Mode tests | C, H |
| NFR-REL-003 | Long-running stability (soak test) | 24 h connected idle + 2 h continuous app streaming + 10 GB VFS transfer with 0 crashes, 0 memory leaks (< 5% RSS growth), 0 FD leaks | P, H |
| NFR-REL-004 | Graceful degradation on missing optional components | Loss of Wireless ADB degrades only Enhanced Mode features; Base Mode (VFS, Notifications, Quick Share, Status) remains 100% operational | C, H |

### 2.3 Security (`NFR-SEC`)

*(Derived from [threat-model.md](../security/threat-model.md); complete verification matrix lives there.)*

| ID | Requirement | Target | Verify |
|---|---|---|---|
| NFR-SEC-001 | All PC ↔ Android Companion traffic uses **mutual TLS 1.3 over QUIC** with per-device Ed25519 identity keys pinned during SAS-verified pairing; unauthenticated peers are dropped before parsing application frames. | 0 plaintext LAN frames; MITM/unpaired peer rejected 100% | U, C, S |
| NFR-SEC-002 | Pairing keys and credentials stored exclusively in OS-protected storage (Windows DPAPI / Credential Manager, Linux Secret Service / KWallet, Android Keystore hardware-backed TEE/StrongBox); no plaintext private keys on disk. | Key inspection & unit test per OS | U, S |
| NFR-SEC-003 | Local Desktop UI ↔ Core Daemon IPC uses authenticated per-user OS IPC (Windows Named Pipe with owner-only DACL / Linux Unix Domain Socket mode `0600` + `SO_PEERCRED`), never unauthenticated TCP sockets. | Security unit test on ACL/permissions | U, S |
| NFR-SEC-004 | Virtual Drive file server strictly sandboxes all paths under `/storage/emulated/0`, canonicalizes symlinks before every syscall, and rejects traversal (`..`), null bytes, and special device files. | Traversal fuzz suite (0 escapes) | U, S |
| NFR-SEC-005 | All GitHub Actions pinned to full commit SHAs; workflows default to `permissions: contents: read`; builds run without poisoned caches on release; every release asset carries SLSA build provenance attestation and `SHA256SUMS`. | CI lint (`actionlint`, `zizmor`) + `gh attestation verify` | S |
| NFR-SEC-006 | Static & secret scanning enforced on every PR: CodeQL, `gitleaks`, `cargo-audit`/`cargo-deny`, `npm audit`, and Android dependency verification. | 0 high/critical unmitigated findings | S |

### 2.4 Privacy (`NFR-PRIV`)

*(Derived from [privacy.md](../security/privacy.md).)*

| ID | Requirement | Target | Verify |
|---|---|---|---|
| NFR-PRIV-001 | Zero cloud dependency & zero telemetry: no analytics, no crash reporters, no remote endpoints contacted by default (only optional user-triggered update check or OS package manager). | Offline-LAN E2E test with internet blocked passes 100%; CI grep confirms 0 telemetry SDKs | C, S |
| NFR-PRIV-002 | Sensitive clipboard suppression: items flagged `EXTRA_IS_SENSITIVE` (Android) or `ExcludeClipboardContentFromMonitorProcessing` (Windows) are never transmitted or logged. | Automated sensitivity test | C, H, S |
| NFR-PRIV-003 | Streamed video frames, audio buffers, and transient notification bodies are memory-only and never persisted to disk. | Code review + filesystem audit during soak test | S, C |
| NFR-PRIV-004 | Logs redact clipboard payloads, notification contents, file contents, and key material; retention bounded (rotated at 5 MB, max 2 archives). | Redaction unit test | U, S |

### 2.5 Platforms, Localization, Accessibility & Packaging (`NFR-PLAT`, `NFR-A11Y`, `NFR-PKG`)

| ID | Requirement | Target | Verify |
|---|---|---|---|
| NFR-PLAT-001 | **Windows (Primary Tier-1):** Windows 11 (22H2–25H2+, x64; ARM64 best-effort). Native WinFsp drive, Windows Toast notifications, WinRT/Direct3D11 hardware video decode, tray & startup integration. | Full CI + Windows installer smoke test | C, H |
| NFR-PLAT-002 | **Linux (Simultaneous Tier-1):** Ubuntu 22.04/24.04 & Debian 12/13 (x64), both X11 and Wayland (GNOME & KDE Plasma). Native FUSE3 mount, Freedesktop D-Bus notifications, VA-API/Vulkan hardware decode, XDG autostart. | Full CI + Debian/Ubuntu container install test | C, H |
| NFR-PLAT-003 | **Android Companion:** Android 13–17+ (API 33+, ARM64-v8a), primary reference device Google Pixel (stock unrooted Android). | Android CI + Pixel HIL test | C, H |
| NFR-A11Y-001 | All desktop & Android UI surfaces meet **WCAG 2.2 AA** contrast, full keyboard navigation, screen-reader ARIA/TalkBack labels, and honor OS dark/light theme & `prefers-reduced-motion`. | Automated axe-core checks + manual screen-reader audit | C, M |
| NFR-A11Y-002 | Full localization in **German (`de`)** and **English (`en`)** matching OS locale with manual override; no hardcoded untranslated UI strings. | i18n key-completeness CI check | U |
| NFR-PKG-001 | **Windows Packaging:** Single NSIS installer (`gbridge-Setup.exe`) that silently checks/installs signed WinFsp runtime, bundles pinned platform-tools (`adb`), registers startup/uninstall cleanly, and passes silent install/upgrade/uninstall smoke test in CI. | CI `windows-build` + `installer-upgrade` workflows | C |
| NFR-PKG-002 | **Linux Packaging:** Lintian-clean `.deb` package (tested in minimal Ubuntu 22.04/24.04 & Debian 12/13 containers with `--no-install-recommends`), AppImage, and signed APT repository on GitHub Pages (when public) with `Valid-Until` (30d) and Ed25519 key rotation. | CI `linux-package` + `apt-repo` workflows | C |
| NFR-PKG-003 | **Android Packaging:** Signed reproducible release APK attached to every GitHub Release with `SHA256SUMS` and provenance attestation (plus QR download/install link inside desktop onboarding wizard). | CI `android-build` + release workflow | C |
