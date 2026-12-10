# Product & engineering roadmap

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26

`gbridge` follows a **Windows-first, Linux-simultaneous** delivery model: because development happens on Linux while Windows 11 is the primary target user platform, every shared capability is implemented once in the cross-platform Rust core (`gbridge-core`) and validated continuously on both Linux and Windows CI runners from Milestone 0 onward.

Each milestone has hard **Exit Gates**—no milestone closes until all automated tests, security checks, and hardware-in-the-loop (HIL) criteria are green.

---

## Milestone Overview

```mermaid
flowchart LR
  M0["M0: Foundation & Spikes<br/>Repo, CI, ADRs, S1–S4 spikes"] --> M1
  M1["M1: Core Transport & Pairing<br/>mTLS/QUIC, QR+SAS, Companion"] --> M2
  M2["M2: Real-Time Virtual Drive<br/>WinFsp + FUSE3 + MediaStore"] --> M3
  M3["M3: Universal Clipboard & Hub<br/>24/7 Clipboard, Notifs, Controls"] --> M4
  M4["M4: Cast My Apps Streaming<br/>Per-App Windows, Audio, Flex"] --> M5
  M5["M5: Quick Share & Continue On<br/>Interop, Handoff, USB Boost"] --> M6
  M6["M6: v1.0 GA Hardening & Release<br/>Installers, APT, A11y, Soak"] --> M7
  M7["M7: Live Chromebook-Parity E2E<br/>Live LAN Bridge, WinFsp Auto-Mount,<br/>Bundled scrcpy v5 + Consumer UX"] --> M8
  M8["M8: v2.0 Googlebook Zero-Config<br/>Frameless App Popover, DirectRoot P:\,<br/>2-Way Clipboard, mDNS ADB & LanBridgeV2"]
```

---

## M0 — Planning, Architecture Sign-Off & Phase-0 Spikes
**Goal:** Lock all architectural decisions (ADRs 0001–0006), set up Aura-grade CI/CD skeletons, and de-risk the 4 hardest platform boundaries via focused spikes before writing production code.

- **Deliverables:**
  - Review & accept Product Vision, Requirements, Core Spec, Threat Model, Privacy Doc, and ADRs 0001–0006.
  - Set up CI skeleton (Rust, TypeScript/UI, Android/Kotlin, `actionlint`, `zizmor`, `gitleaks`, CodeQL).
  - Execute Phase-0 Spikes (`spikes/`):
    - **S1:** WinFsp + FUSE3 virtual drive latency, 4K seek, & abrupt-disconnect freeze test.
    - **S2:** Multi-window Android virtual display (`--new-display`) + Opus audio + `FLAG_SECURE` detection on Pixel.
    - **S3:** Android 15–17 background clipboard observer + `EXTRA_IS_SENSITIVE` suppression + 8 h battery test.
    - **S4:** Rust Quick Share handshake with stock Pixel Quick Share.
- **Exit Gate:** All 6 ADRs marked `accepted` with empirical spike evidence; zero unresolved architectural blockers.

---

## M1 — Secure Transport, Pairing & Android Companion Skeleton
**Goal:** Establish rock-solid, zero-trust encrypted connectivity between Windows/Linux desktop and the Google Pixel Companion App.

- **Deliverables:**
  - Versioned Protobuf wire schema (`protocol/gbridge.proto`).
  - `gbridge-core` daemon (Rust): mDNS discovery, QUIC/mTLS 1.3 transport, Ed25519 key storage in OS keyrings (DPAPI / Secret Service / Android Keystore), QR + 6-digit SAS pairing, auto-reconnect after sleep/roaming.
  - Android Companion App (Kotlin + Jetpack Compose Material 3): Foreground service, battery-exemption guide, QR scanner, SAS confirmation, device revocation.
  - Desktop UI shell (Tauri v2): Tray icon, onboarding wizard (Base Mode), connection status, `gbridge doctor` CLI & UI.
- **Exit Gate:** Reconnect ≤ 3 s over 20 sleep/wake cycles; MITM & unpaired peer rejection verified in security tests; CI green on Windows, Linux, and Android.

---

## M2 — Real-Time Virtual Phone Drive (Windows WinFsp + Linux FUSE3)
**Goal:** Mount the Google Pixel natively as `"Google Pixel"` (`P:\` on Windows, `~/Google Pixel` on Linux) with real-time read/write/stream access and zero Explorer hangs.

- **Deliverables:**
  - Android Companion File Server (`MANAGE_EXTERNAL_STORAGE` + strict path sandbox + `FileObserver`/`ContentObserver` push invalidation + MediaStore sync + thumbnail generator).
  - `gbridge-vfs` engine in Rust: LRU metadata cache, chunked range reads with prefetch, atomic write-back, strict RPC timeouts & clean unmount.
  - **Windows Adapter:** WinFsp drive mounter with custom device label/icon and Explorer Quick Access integration.
  - **Linux Adapter:** FUSE3 mount + GTK/KDE file manager sidebar bookmark.
  - Phone Hub Quick Access strip (Recent Photos & Screenshots with drag-and-drop).
- **Exit Gate:** Passes WinFsp & Linux VFS compliance suites; 500-file `DCIM/Camera` listing ≤ 150 ms; ≥ 40 MB/s Wi-Fi 6 sequential read; 0 Explorer/Nautilus freezes across 20 abrupt Airplane-Mode disconnects; 0 traversal escapes in security fuzz suite.

---

## M3 — Universal Clipboard, Unified Notifications & Phone Hub Controls
**Goal:** Deliver effortless cross-device copy-paste, 2-way notifications with inline replies, and full Phone Hub quick controls.

- **Deliverables:**
  - Guided Enhanced Mode pairing (Wireless Debugging mDNS discovery + 6-digit code in onboarding wizard).
  - `gbridge-clip`: Bidirectional text + image sync, SHA-256 loop prevention, mandatory `EXTRA_IS_SENSITIVE` / Windows-exclude / Linux-secret suppression, Pause toggle, Base Mode fallback.
  - `gbridge-notif`: Android `NotificationListenerService` ↔ Windows Toast (WinRT) & Linux Freedesktop D-Bus notifications, inline replies (`RemoteInput`), bidirectional dismissal, per-app filters, local 2FA/OTP 1-click copy.
  - `gbridge-hub`: Real-time battery/signal/network telemetry, Locate/Ring Phone (overrides silent), 2-way Do Not Disturb sync, Material 3 Expressive Phone Hub popover.
- **Exit Gate:** Clipboard latency ≤ 300 ms p95; 0 sync loops; 100% password-manager clipboard suppression; inline reply & dismissal verified on Pixel; Android 8 h idle battery drain ≤ 1.5%.

---

## M4 — Cast My Apps (Per-App Resizable Android Windows)
**Goal:** Launch any Android app from the desktop in its own native, resizable, GPU-accelerated window while the phone stays asleep.

- **Deliverables:**
  - App catalog sync (installed apps, icons, recent apps, favorites, instant search).
  - `gbridge-stream`: Managed ephemeral device-side virtual display server over authenticated ADB-over-TLS; multi-window manager (≥ 3 concurrent apps).
  - Native GPU video surface (D3D11/DXVA2 on Windows; VA-API/Vulkan on Linux) with H.265/H.264/AV1 decode, dynamic flex window resize, and minimized-window encoding pause.
  - Full input mapping (DE/EN keyboard, shortcuts, scroll, drag-and-drop) + Opus low-latency audio forwarding + per-window mute/volume.
  - Notification-click → launch/focus streamed app window; honest `FLAG_SECURE` privacy overlay; clean handoff when opened on phone; on-demand full-screen mirror mode.
- **Exit Gate:** Cold start ≤ 2.0 s; motion-to-photon ≤ 40 ms on 5 GHz Wi-Fi / ≤ 20 ms USB; 3 concurrent apps survive 2 h soak test with 0 crashes; `FLAG_SECURE` overlay verified.

---

## M5 — Quick Share Interop, Continue On & USB Auto-Boost
**Goal:** Complete full Googlebook ecosystem parity and zero-cable/cable-boosted convenience.

- **Deliverables:**
  - `gbridge-qshare`: Native Rust Quick Share receiver & sender (mDNS + BLE + UKEY2/AES-GCM), visibility controls, Windows coexistence check with Google's official Quick Share app, desktop context-menu send.
  - **Continue On (Task Handoff):** Active phone app/tab detection surfaced in Phone Hub for 1-click resume in desktop browser or streamed app window.
  - **Seamless USB Auto-Upgrade:** Plugging in USB transparently migrates VFS + App Streams to USB speed (≥ 120 MB/s) without unmounting or closing windows, and falls back to Wi-Fi on unplug.
  - Optional Instant Hotspot BLE trigger (best-effort).
- **Exit Gate:** Bidirectional Quick Share verified with stock Pixel; seamless USB plug/unplug transition with active stream + open VFS file verified; Continue On verified for Chrome + Android apps.

---

## M6 — v1.0 GA Packaging, Accessibility, Security Audit & Release Pipeline
**Goal:** Ship a polished, signed, verifiable v1.0 release with Aura-grade delivery infrastructure.

- **Deliverables:**
  - **Windows Installer (`gbridge-Setup.exe`):** NSIS installer bundling WinFsp + pinned ADB, silent install/upgrade/uninstall CI smoke tests (`windows-build.yml`, `installer-upgrade.yml`), UI smoke test.
  - **Linux Packages (`gbridge_amd64.deb`, `gbridge-x86_64.AppImage`):** Lintian-clean `.deb`, minimal Ubuntu 22.04/24.04 & Debian 12/13 container install/purge tests (`linux-package.yml`), signed APT repo pipeline ready for GitHub Pages (`apt-repo.yml`, Ed25519 key + 30-day `Valid-Until`).
  - **Android Release APK:** Signed, reproducible APK attached to GitHub Releases + QR install in wizard.
  - **Release Integrity:** `SHA256SUMS` + `actions/attest-build-provenance` verification gate before publish (`release.yml`).
  - **Quality Polish:** Complete DE & EN translations, WCAG 2.2 AA accessibility audit, full Threat Model & Privacy review, 24 h soak test, `THIRD_PARTY_NOTICES.md`.
- **Exit Gate:** All P0/Must requirements in [system-requirements.md](../requirements/system-requirements.md) verified; 0 open high/critical security issues; clean v1.0.0 release published with verified attestations.

---

## M7 — Live Chromebook-Parity End-to-End Integration & Consumer UX Overhaul
**Goal:** Eliminate all mocked/disconnected boundaries identified during Windows 11 + Google Pixel 10 Pro field testing ([chromebook-parity-e2e-spec.md](chromebook-parity-e2e-spec.md)) so the out-of-the-box experience matches a Chromebook + Google Pixel.

- **Deliverables:**
  - **Android Live Encrypted LAN Bridge (`LanBridgeServer.kt`):** Auto-started UDP discovery responder (`42420`) + PBKDF2/HMAC 6-digit PIN pairing + AES-256-GCM encrypted TCP server (`42421`) serving real `Build.MODEL` (`Google Pixel 10 Pro`), battery/DND/ring controls, real `PackageManager` launcher apps with `64×64` PNG icons, and live `CompanionFileServer` VFS operations.
  - **Simplified Android Companion UI:** Clean single-card Pixel onboarding showing device model, 1-tap `MANAGE_EXTERNAL_STORAGE` grant, Wi-Fi IP, and large 6-digit Pairing Code.
  - **Rust Live LAN Client & Honest WinFsp Mount (`LanPhoneClient` + `LanVfsBackend`):** Connects `VfsEngine` and `MountedWinFsp` to the live phone; never reports `mounted = true` unless WinFsp/FUSE3 actually mounted; auto-labels the Windows Explorer drive with the real phone model (e.g. `Google Pixel 10 Pro (P:)`) and opens `explorer.exe P:\` on click.
  - **Self-Contained Windows App Streaming & Driver Bundle:** Bundles SHA-256-verified `scrcpy-win64-v5.0.1` (`scrcpy.exe`, `scrcpy-server`, `adb.exe`) and `winfsp-2.2.26323.msi` inside `gbridge-Setup.exe`; launches per-app resizable Windows windows via `scrcpy --new-display --flex-display --keep-active --start-app=<pkg>` with guided 1-time Wireless Debugging TLS or USB setup.
  - **Consumer Chromebook Phone Hub UI:** Focused Phone Hub flyout centered on the 4-column real-icon Phone App Launcher, 3 quick-action pills (Ring, DND, Open Pixel Drive `P:`), and a separate `⚙️` Settings drawer for advanced diagnostics.
- **Exit Gate:** Real Pixel apps with real icons load on Windows over LAN; clicking an app spawns a real resizable `scrcpy` window; clicking/auto-mounting the drive creates a real `Google Pixel 10 Pro (P:)` volume in Windows Explorer; all CI checks green.

---

## M8 — v2.0 Googlebook Zero-Settings Parity, DirectRoot Drive & `LanBridgeV2` Zero-Trust
**Goal:** Deliver the exact out-of-the-box Googlebook / Android Desktop experience ([chromebook-parity-e2e-spec.md](chromebook-parity-e2e-spec.md)) with zero settings clutter, real `/storage/emulated/0` `P:\` directories, bespoke Googlebook icons, automatic 2-way OS clipboard, mDNS QR Wireless Debugging, and forward-secret `LanBridgeV2` cryptography.

- **Deliverables:**
  - **Frameless Googlebook App Launcher Popover (`368 × 520`):** Replaces all settings tabs/cards on Windows with the dark rounded floating app grid (`Search apps from your phone` + 4-column real Pixel icons + compact `⌄` quick menu).
  - **Bespoke Googlebook Phone-Grid Icons:** High-DPI multi-size Windows `.ico`/`.png` + NSIS installer icons and Android 16 Adaptive + Monochrome Themed Icons (`ic_launcher`) matching the Googlebook dock glyph.
  - **Real `DirectRoot` Pixel Drive (`P:\`):** Eliminates synthetic curated folders; mounts real `/storage/emulated/0` only after verified live handshake (`storage_granted == true`); silently installs bundled `WinFsp` during `gbridge-Setup.exe`.
  - **Seamless Task Continuity & Automatic Background Services:** `scrcpy v5.0.1 --no-vd-destroy-content --no-vd-system-decorations`, automatic `mdns-sd` `_adb-tls-connect._tcp.local.` reconnection + 1-scan `WIFI:T:ADB` QR pairing, and real Windows ↔ Android 2-way OS clipboard sync with password-manager zero-packet guards.
  - **`LanBridgeV2` Zero-Trust Cryptography & Google OIDC PKCE:** Ephemeral `X25519` ECDH + pinned `Ed25519` mutual signatures + `HKDF-SHA256` + monotonic-counter `AES-256-GCM`, supporting both Google OIDC PKCE `nonce`-bound sign-in and 256-bit QR / 1-tap phone enrollment.
- **Exit Gate:** 0 synthetic folders on `P:\`; 0 settings tabs; crisp icons on Windows & Pixel 10 Pro; forward-secret replay-protected `LanBridgeV2` verified across Rust & Kotlin test suites; 12/12 CI green and `v2.0.0` published.
