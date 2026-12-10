# Core specification: `gbridge`

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26
Related: [Googlebook Parity Research](../research/googlebook-parity.md) · [Vision](../product/vision.md) · [System Requirements](../requirements/system-requirements.md) · [Architecture Overview](../architecture/overview.md) · [ADRs](../adr/README.md)

---

## 1. Executive Summary

`gbridge` delivers the complete **Googlebook + Android 17 Cross-Device** experience on **Windows 11** and **Linux**, plus two capabilities that go beyond stock Googlebook:

1. A **real-time OS-native Virtual Drive** (`P:\` "Google Pixel" on Windows via WinFsp; `~/Google Pixel` on Linux via FUSE3) so any desktop program can open, edit, stream, and save phone files directly over Wi-Fi or USB.
2. An **always-on, zero-friction Universal Clipboard** (text, links, images) that protects password-manager secrets by default.

All features run **100% locally** over encrypted LAN/USB transports with zero cloud servers, zero user accounts, and zero telemetry.

---

## 2. Progressive Capability Model (Base Mode vs. Enhanced Mode)

To give non-technical users an instant win while still unlocking true Googlebook-level per-app virtual displays and 24/7 background clipboard on unrooted Android phones, `gbridge` uses a two-tier capability model ([ADR 0001](../adr/0001-hybrid-android-integration.md)):

| Capability | **Base Mode** (Android Companion App only, QR pair in 60 s) | **Enhanced Mode** (Base + one-time Wireless Debugging pair in wizard) |
|---|---|---|
| **Virtual Phone Drive** (`Google Pixel` in File Explorer / Nautilus) | Full real-time read/write/stream via Companion File Server (QUIC/mTLS) | Same + automatic seamless USB throughput boost |
| **Quick Access** (Recent Photos, Screenshots, Downloads) | Full | Full |
| **Unified 2-Way Notifications + Inline Reply + 2FA Copy** | Full (`NotificationListenerService`) | Full + **click notification → opens app in streamed desktop window** |
| **Phone Hub Controls** (Battery, Signal, Ring/Locate, DND Sync) | Full | Full |
| **Quick Share Interop** (Send/Receive native Android Quick Share) | Full | Full |
| **Universal Clipboard** | PC → Phone automatic; Phone → PC via Quick-Settings Tile / Share | **24/7 automatic bidirectional** (text & images) with `EXTRA_IS_SENSITIVE` protection |
| **Cast My Apps (Per-App Resizable Windows)** | Not available (Android OS blocks third-party `CREATE_VIRTUAL_DEVICE`) | **Full multi-window per-app streaming** while phone screen stays asleep + full screen mirror |
| **Continue On (Task Handoff)** | Active browser URL / shared tasks | Active browser URL + **1-click resume in streamed Android app** |

**Degradation Contract:** If the phone reboots and Android disables Wireless Debugging until the user taps once on the phone, **Base Mode stays 100% operational without interruption**. A subtle, non-blocking pill in Phone Hub says *"App Streaming paused after phone reboot — Re-enable Wireless Debugging"* with a 1-tap deep link on the phone notification straight into the Android Wireless Debugging toggle.

---

## 3. Wire Protocol & Transport Specification

### 3.1 Discovery & Connection Lifecycle
1. **LAN Discovery:** Both desktop and phone advertise/browse `_gbridge._udp.local` via mDNS, publishing only: protocol version, random ephemeral device ID hash (no PII/model name leaked before pairing), and listening QUIC UDP port.
2. **USB Discovery:** Desktop daemon watches USB attach events via ADB transport monitor; when a paired phone serial appears, sets up a local loopback tunnel (`adb forward`) and migrates active QUIC/TCP streams transparently.
3. **Transport:** **QUIC (TLS 1.3)** over UDP (`quinn` on Rust desktop; Cronet/Kwik/embedded Rust via JNI on Android) with:
   - **Mutual Ed25519 certificate authentication** (keys pinned during pairing).
   - **Independent multiplexed streams** so a 2 GB Virtual Drive file transfer never stalls clipboard packets or notification latency (zero head-of-line blocking!).
   - **QUIC Connection Migration** for seamless Wi-Fi AP roaming and Wi-Fi ↔ USB failover.
   - **Keepalive & Battery Profile:** Adaptive heartbeat (15 s active → 90 s idle) aligned with Android Doze maintenance windows; instant wake via lightweight UDP/BLE nudge when desktop initiates an action.

### 3.2 Logical Multiplexed Channels (Protobuf / Versioned Schema)
All control & data messages use versioned **Protocol Buffers (`proto3`)** stored in `protocol/gbridge.proto`:

| Channel ID / Stream | Semantics | Priority | Payload Examples |
|---|---|---|---|
| `0` Control & Handshake | Bidirectional ordered | Critical | `Hello`, `Capabilities`, `Heartbeat`, `FeatureToggle`, `Unpair`, `AdbEndpointHint` |
| `1` Telemetry & Hub | Bidirectional ordered | Normal | `BatteryStatus`, `NetworkStatus`, `DndState`, `RingPhone`, `ContinueOnState` |
| `2` Notifications | Bidirectional ordered | High | `NotificationPosted`, `NotificationUpdated`, `NotificationRemoved`, `InlineReply`, `ActionInvoke` |
| `3` Clipboard | Bidirectional ordered | High | `ClipboardOffer` (hash, mime, size, origin, sensitive=false), `ClipboardFetch`, `ClipboardChunk` |
| `4..N` VFS RPC Streams | Concurrent request/response streams | Normal/Bulk | `Stat`, `ReadDir`, `Open`, `ReadRange`, `WriteRange`, `Create`, `Rename`, `Unlink`, `Mkdir`, `FsWatchEvent`, `ThumbnailGet` |
| `Media` App Stream | Dedicated ADB/QUIC low-latency streams | Real-time | H.265/H.264/AV1 NAL units, Opus audio frames, HID/touch/key input events |

---

## 4. Subsystem Specifications

### 4.1 Real-Time Virtual Phone Drive (`gbridge-vfs`)

#### User Experience
- **Windows:** When paired & connected, `P:\` (user-configurable drive letter or next available letter) appears immediately in Windows File Explorer under **This PC** as **`Google Pixel (P:)`** (using the phone's actual friendly name, e.g., `Pixel 10 Pro`), with a custom phone drive icon. Double-clicking any photo, PDF, Word document, or video opens it directly in the default Windows app; saving writes straight back to the phone.
- **Linux:** Mounted via **FUSE3** at `~/Google Pixel` (or `$XDG_RUNTIME_DIR/gbridge/<device>` symlinked to `~/Google Pixel` + registered in GTK/KDE `bookmarks` so it shows directly in the Nautilus/Dolphin sidebar). Works natively from every GUI app and terminal (`ls`, `cp`, `code`, `vlc`).

#### Drive Directory Layout
```text
P:\  (or ~/Google Pixel/)
├── Internal Storage\          -> /storage/emulated/0 (full phone storage)
├── Photos & Camera\           -> virtual view / junction to DCIM/Camera
├── Screenshots\               -> virtual view / junction to Pictures/Screenshots
├── Downloads\                 -> virtual view / junction to Download
└── Documents\                 -> virtual view / junction to Documents
```
*(Users can toggle whether the root shows curated shortcuts + `Internal Storage` or maps directly to `/storage/emulated/0`.)*

#### Performance & Consistency Architecture
- **Metadata Cache:** In-memory LRU inode/attr/dentry cache in `gbridge-core` (TTL = 10 s), **immediately invalidated** by push `FsWatchEvent` notifications from Android's `FileObserver` + `ContentObserver` (MediaStore) so newly captured photos or downloaded PDFs appear in Explorer within ≤ 2 s.
- **Chunked Range I/O + Prefetch:** Reads occur in 128 KB–1 MB aligned blocks with sequential read-ahead (4 blocks) so scrubbing a 4K video in VLC or scrolling a 500-photo gallery is instantaneous without downloading the whole file.
- **Safe Write-Back:** Small writes buffer briefly (coalesced on `flush`/`fsync`/`release`) and commit atomically on close; write errors propagate synchronously back to the desktop application (no silent data loss!).
- **Strict Non-Blocking Deadlines:** Metadata RPC timeout = 3 s; data chunk timeout = 10 s. If the phone goes out of range, the transport marks the session `Disconnected`, cancels all in-flight RPCs immediately (`ENOTCONN` / `ERROR_DEV_NOT_EXIST`), and cleanly unmounts the volume so Windows Explorer never locks up.
- **MediaStore Sync:** Whenever desktop creates, modifies, renames, or deletes a media file on Android, the Companion File Server notifies Android's `MediaScannerConnection` so the file appears immediately in Google Photos and Android apps.

### 4.2 Per-App Android Streaming ("Cast My Apps") (`gbridge-stream`)

#### User Experience
1. User clicks the **Phone Hub** tray icon (or global hotkey, e.g., `Win+Alt+P` / `Super+Alt+P`).
2. Phone Hub shows **Recent Apps**, **Pinned Apps**, and a searchable grid of all installed Android apps.
3. Clicking an app (or clicking an incoming messaging notification) opens a **native, borderless-header Material 3 window** sized to the app's natural aspect ratio (phone portrait or resizable tablet/desktop layout).
4. **Dynamic Flex Resize:** Dragging any window edge resizes the Android virtual display smoothly (using Android's dynamic virtual display resize + DPI scaling), letting apps like WhatsApp, Gmail, or Spotify adapt cleanly to desktop proportions.
5. **Phone Stays Asleep:** The physical phone screen stays off and locked in the user's pocket; launching the same app on the physical phone pauses/closes the desktop window cleanly.
6. **Hardware Video & Low-Latency Audio:** Encoded on the Pixel's hardware `MediaCodec` (H.265/HEVC default, H.264 fallback), decoded on the desktop GPU (Direct3D11/DXVA2 on Windows; VA-API/Vulkan Video on Linux) inside a native GPU surface (SDL3/`wgpu`) for < 40 ms Wi-Fi / < 20 ms USB latency. Audio streams via Opus.
7. **Window Controls Header:** Compact Material 3 title bar with Android `Back`, `Home`, `App Switcher`, `Rotate`, `Mute Audio`, `Pin Always-on-Top`, and `Fullscreen`.
8. **Privacy Guard (`FLAG_SECURE`):** Detects secure surface state and displays a polished localized placeholder card explaining that the app restricts screen mirroring for security.

#### Technical Execution Path
- Managed **device-side stream server** (built on the battle-tested `scrcpy-server` Apache-2.0 protocol architecture, [ADR 0004](../adr/0004-per-app-streaming-engine.md)), pushed ephemerally to `/data/local/tmp/` over authenticated ADB-over-TLS and cleaned up on exit.
- Each app window maps to an isolated virtual display (`--new-display=<w>x<h>/<dpi>`) launched with `--start-app=<package>`, or shares a managed multi-display controller.
- **Idle Power Optimization:** When a streamed window is minimized or hidden for > 2 s, the desktop sends a `PAUSE_VIDEO` control frame so Android stops encoding frames immediately (0% GPU/network drain) and resumes within < 150 ms when restored.

### 4.3 Universal Clipboard (`gbridge-clip`)

#### Behavior & State Machine
- **Event-Driven Observation:**
  - *Windows:* `AddClipboardFormatListener` via hidden message window (zero polling).
  - *Linux:* X11 `XFixesSelectSelectionInput` / Wayland `zwlr_data_control_manager_v1` (with `ext_data_control_v1` support + GTK/portal fallback on GNOME Wayland).
  - *Android:* Hybrid bridge ([ADR 0005](../adr/0005-universal-clipboard-sync.md)) — Companion app receives PC → Phone writes directly; Phone → PC reads automatically via the Enhanced Mode shell-privileged clipboard observer (no root) with Base Mode fallback via Quick Settings tile / active stream window.
- **Lazy Offer-Fetch Protocol:** When a device copies content, it sends a tiny `ClipboardOffer` (`sha256`, `mime_types`, `byte_size`, `seq_id`). Text ≤ 64 KB is pushed eagerly for sub-300 ms paste; larger images (up to 16 MB) are fetched lazily or streamed asynchronously on a separate QUIC stream so large screenshots never delay subsequent text copies.
- **Loop & Race Prevention:** Every write tags `last_applied_hash` and `last_origin_device`. If the OS fires a clipboard-change event matching `last_applied_hash` within 2 s, it is suppressed cleanly.
- **Privacy Filter (Non-Negotiable Default):**
  - Android: Inspects `ClipDescription.extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE)` → if `true`, **drop immediately** without hashing or transmitting.
  - Windows: Inspects `ExcludeClipboardContentFromMonitorProcessing` and `CanIncludeInClipboardHistory` formats → if present with value `0`, **drop immediately**.
  - Linux: Honors `x-kde-passwordManagerHint` (`secret`) MIME type → **drop immediately**.

### 4.4 Quick Share Interoperability (`gbridge-qshare`)
- Pure-Rust Quick Share protocol implementation inside `gbridge-core` ([ADR 0006](../adr/0006-quick-share-protocol-interop.md)):
  - Advertises & discovers Quick Share endpoints over mDNS (`_FC9F5ED42C8A._tcp.local`) and optional BLE Fast Advertisement.
  - Performs Google's **UKEY2** key exchange + AES-256-GCM encrypted payload framing over TCP/Wi-Fi LAN.
  - Shows native desktop accept/decline toast with 4-digit PIN verification for non-paired senders; **auto-accepts** for already-paired `gbridge` devices when configured.
  - **Windows Coexistence:** Checks whether Google's official *Quick Share for Windows* service is installed/running; defaults to deferring Quick Share advertisement on Windows if the official app is active (user can toggle "Use built-in gbridge Quick Share" anytime), while always active by default on Linux where no official Google client exists.

### 4.5 Unified Notifications, Phone Hub & Continue On (`gbridge-hub`)
- **Notifications:** Android `NotificationListenerService` streams active notifications (filtered by user's per-app allow/deny list, excluding ongoing system noise unless enabled). Desktop displays native OS notifications (Windows Toast via WinRT `ToastNotificationManager`; Linux via `org.freedesktop.Notifications` D-Bus) with:
  - Inline reply text box (maps directly to Android `Notification.Action` with `RemoteInput`).
  - Action buttons (e.g., "Mark as read", "Archive").
  - Local regex-based **2FA/OTP extractor** adding a 1-click **"Copy code `XXXXXX`"** button.
  - Clicking the notification body triggers `FR-NOTIF-003` (launches or focuses the app's streamed window).
  - Bidirectional dismissal sync.
- **Phone Hub Flyout UI:** Material 3 Expressive panel anchored to system tray:
  - Header: Device photo/icon, name, connection badge (`Wi-Fi 6 · 866 Mbps` or `USB 3`), battery %, signal bars, quick toggles (`DND`, `Ring Phone`, `Clipboard Pause`, `Drive Open`).
  - Section 1: **Continue On** card (if active phone app/tab detected).
  - Section 2: **Recent Apps / Cast My Apps** launcher strip + full searchable app drawer.
  - Section 3: **Recent Photos & Files** thumbnail strip (drag-and-drop directly into any desktop app or click to open in Virtual Drive).
  - Section 4: **Active Notifications** feed (mirroring phone shade).

---

## 5. First-Time Onboarding & Recovery Flows

### 5.1 Onboarding Wizard (< 2 Minutes)
1. **Desktop Launch:** Welcome screen (German/English auto-detected) checks OS prerequisites (WinFsp on Windows, FUSE3 on Linux) — already pre-installed by the installer.
2. **Install Companion App:** Displays QR code to install the signed `gbridge` Android Companion APK (from local LAN mini-HTTP one-time server bundled in the wizard OR GitHub Release link — zero cables needed!).
3. **Pair (Base Mode):** User scans QR code in Companion App → both screens show identical 6-digit SAS code (e.g., `482 917`) → user clicks **Confirm** on both → **Base Mode live!** Virtual Drive mounts immediately, notifications & Quick Share work.
4. **Activate Enhanced Mode (Optional, Recommended — 60 s):**
   - Illustrated 3-step guide with deep-link buttons on the phone:
     1. Enable Wireless Debugging (deep link opens Android Developer Options directly).
     2. Tap *"Pair device with pairing code"*.
     3. Desktop auto-discovers `_adb-tls-pairing._tcp` via mDNS → user enters the 6-digit pairing code into `gbridge` → **Enhanced Mode live!** Cast My Apps & 24/7 Clipboard activate immediately.

### 5.2 Honest Failure & Recovery States
Every failure mode has a deterministic state, plain-language message (DE/EN), and one-click recovery:
- **Phone out of Wi-Fi range / asleep:** Tray icon dims gracefully; Drive unmounts cleanly; auto-reconnects silently when back.
- **Phone rebooted (Android reset Wireless Debugging):** Base Mode stays connected; Phone Hub shows gentle recovery pill + pushes a local notification to the phone whose tap jumps directly to the Wireless Debugging toggle.
- **Firewall blocking UDP/mDNS:** `gbridge doctor` detects blocked ports and offers one-click Windows Firewall rule setup (via installer/UAC) or prints exact `ufw`/`firewalld` command on Linux.
- **`FLAG_SECURE` app:** Stream window displays clean privacy card rather than a broken black screen.

---

## 6. Open Technical Questions to Validate in Phase 0 (Spikes)

Before committing to full implementation in M1, Phase 0 validates four high-risk platform unknowns with throwaway spikes (matching Aura's Phase-0 spike methodology):

1. **Spike S1 — Windows Virtual Drive Latency & Explorer Stability:** Benchmark WinFsp (`winfsp-rs`) over local QUIC/mTLS with a 1,000-photo directory, VLC 4K seek, and abrupt network disconnect to confirm zero Explorer freezes and ≥ 40 MB/s throughput.
2. **Spike S2 — Android 15–17 Per-App Flex Virtual Display:** Validate `scrcpy-server` `--new-display` + dynamic flex resize + Opus audio + `FLAG_SECURE` detection across 3 concurrent apps on a real Google Pixel while physical screen stays off.
3. **Spike S3 — Android 15–17 Seamless 24/7 Background Clipboard:** Validate shell-privileged clipboard listener via Wireless ADB + `EXTRA_IS_SENSITIVE` inspection across Pixel Doze cycles and measure exact battery impact via `dumpsys batterystats`.
4. **Spike S4 — Quick Share Interop & Windows Coexistence:** Verify bidirectional UKEY2 + LAN transfer between a Rust Quick Share prototype and stock Google Pixel Quick Share on both Linux and Windows (including coexistence check with Google's official Windows Quick Share).
