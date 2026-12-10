# `gbridge` — Containers and components (C4 levels 2/3)

Status: draft for review (proposed architecture; subject to Phase-0 spikes & ADR acceptance) · Owner: maintainer · Last updated: 2026-11-26
Outside view: [context.md](context.md) · ADRs: [docs/adr/](../adr/README.md) · Wire spec: [core-specification.md](../specs/core-specification.md)

---

## 1. Container Architecture (C4 Level 2)

```mermaid
flowchart LR
  subgraph pc["Desktop Machine (Windows 11 / Linux)"]
    subgraph ui["gbridge-ui (Tauri v2 + TypeScript / Material 3)"]
      hub["Phone Hub Flyout<br/>Status, Recent Apps/Photos,<br/>Notifications, Continue On"]
      wizard["Onboarding & Settings<br/>QR Pair, Wireless ADB,<br/>Feature Toggles, Doctor"]
    end

    subgraph core["gbridge-core (Rust Background Daemon)"]
      disc["Discovery & Reconnect<br/>mDNS · BLE · USB ADB Watch"]
      net["QUIC / mTLS Transport<br/>quinn · rustls · Ed25519"]
      vfs["VFS Engine<br/>LRU Cache · Range Prefetch"]
      clip["Clipboard Engine<br/>Anti-Loop · Privacy Filter"]
      notif["Notification & Hub Router<br/>2FA Extractor · DND Sync"]
      qshare["Quick Share Engine<br/>UKEY2 · AES-GCM · LAN"]
      stream_mgr["Stream Session Manager<br/>ADB-TLS · Flex Displays"]
    end

    stream_win["Native Stream Windows<br/>(SDL3 / wgpu GPU Decode)<br/>D3D11 (Win) / VA-API (Linux)"]
    winfsp["WinFsp Adapter (Win)<br/>or FUSE3 Adapter (Linux)"]
    cli["gbridge-cli (Rust)<br/>status · apps · mount · doctor"]
  end

  subgraph phone["Google Pixel / Android Companion (Android 13–17+)"]
    subgraph app["gbridge Android Companion (Kotlin + Compose)"]
      svc["Foreground Service<br/>mDNS · QUIC Server · Doze"]
      fserv["Sandboxed File Server<br/>FileObserver · MediaStore"]
      nserv["NotificationListener<br/>RemoteInput · Dismissal"]
      tserv["Telemetry & Controls<br/>Battery · Ring · DND · Continue"]
    end
    adb_srv["Ephemeral Stream & Clipboard Server<br/>(app_process over ADB-TLS)<br/>VirtualDisplay · MediaCodec · Opus · Clip"]
  end

  ui <-- "Local Authenticated IPC<br/>(Named Pipe / Unix Socket)" --> core
  cli <-- "Local Authenticated IPC" --> core
  core <--> winfsp
  stream_mgr <--> stream_win
  net <-- "QUIC / mTLS 1.3<br/>(Wi-Fi LAN or USB forward)" --> svc
  stream_mgr <-- "ADB over TLS / USB" --> adb_srv
  svc <--> fserv
  svc <--> nserv
  svc <--> tserv
```

---

## 2. Planned Repository & Module Layout

*(No application source files exist yet during M0 planning; this structure defines the target layout once M1 begins.)*

```text
gbridge/
├── protocol/
│   └── gbridge.proto                # Single source of truth for PC ↔ Android Protobuf wire schema
├── core/                            # Rust workspace (gbridge-core, gbridge-cli, platform adapters)
│   ├── crates/
│   │   ├── gbridge-proto/           # Generated Protobuf bindings & protocol version checks
│   │   ├── gbridge-crypto/          # Ed25519 identity, SPAKE2 QR pairing, SAS, mTLS cert pinning
│   │   ├── gbridge-transport/       # QUIC (quinn), mDNS discovery, USB ADB tunnel & migration
│   │   ├── gbridge-vfs/             # VFS client, LRU cache, prefetch, timeout/unmount state machine
│   │   ├── gbridge-vfs-win/         # Windows WinFsp adapter (P:\ drive, icon, Explorer integration)
│   │   ├── gbridge-vfs-linux/       # Linux FUSE3 adapter (~/Google Pixel, GTK/KDE bookmarks)
│   │   ├── gbridge-clip/            # Cross-device clipboard sync, anti-loop, sensitivity filters
│   │   ├── gbridge-notif/           # Windows WinRT Toast & Linux D-Bus notifications + OTP extractor
│   │   ├── gbridge-stream/          # ADB-TLS controller, scrcpy-protocol client, GPU window host
│   │   ├── gbridge-qshare/          # Native Rust Quick Share protocol (mDNS/BLE + UKEY2 + LAN)
│   │   ├── gbridge-daemon/          # Orchestrator daemon + authenticated IPC server + doctor
│   │   └── gbridge-cli/             # Command-line interface & JSON automation output
├── desktop-ui/                      # Tauri v2 + TypeScript + Material 3 Expressive UI (EN/DE)
├── android/                         # Kotlin + Jetpack Compose Android Companion App (API 33+)
├── packaging/
│   ├── windows/                     # NSIS installer script, WinFsp bundle hook, firewall helper
│   ├── linux/                       # .deb control/postinst/prerm, lintian overrides, APT keyring
│   └── site/                        # Landing page & signed APT repo template (GitHub Pages)
├── spikes/                          # Throwaway Phase-0 spikes (S1–S4) with recorded benchmark reports
├── tests/                           # Cross-component contract tests, VFS compliance, HIL E2E harness
├── scripts/                         # Build, vendor, installer smoke test, APT repo signing, prod-release
└── docs/                            # Product, Requirements, Specs, Architecture, ADRs, Security, Release
```

---

## 3. Key Sequence Flows

### 3.1 Launch Android App into Dedicated Desktop Window ("Cast My Apps")

```mermaid
sequenceDiagram
  participant U as User
  participant UI as Phone Hub UI
  participant Core as gbridge-core
  participant ADB as Android adbd (TLS)
  participant Srv as Ephemeral Stream Server
  participant Win as Native GPU Window

  U->>UI: Click "WhatsApp" (or click incoming notification)
  UI->>Core: ipc.stream.launch(package="com.whatsapp")
  Core->>ADB: Ensure ADB-over-TLS connected (mDNS or USB)
  Core->>ADB: Verify SHA-256 & start ephemeral server (if not running)
  Core->>Srv: CreateVirtualDisplay(w, h, dpi, start_app="com.whatsapp")
  Srv-->>Core: DisplayReady(display_id, codec=H265, audio=Opus)
  Core->>Win: Spawn native GPU window (D3D11 / VA-API)
  loop Active Session
    Srv-->>Win: Encoded H.265 frames + Opus audio
    U->>Win: Keyboard / Mouse / Scroll / Resize
    Win->>Srv: HID Input / SetDisplaySize(w', h', dpi)
  end
  Note over Win,Srv: Minimize window > 2s → PAUSE_VIDEO (0% encode load)
  U->>Win: Close window
  Core->>Srv: DestroyVirtualDisplay(display_id)
```

### 3.2 Opening a Phone File Directly from Windows File Explorer / Nautilus

```mermaid
sequenceDiagram
  participant App as Desktop App (VLC / Word / Explorer)
  participant OS as WinFsp (Win) / FUSE3 (Linux)
  participant VFS as gbridge-vfs (Cache + RPC)
  participant QUIC as QUIC mTLS Tunnel
  participant Phone as Android Companion File Server

  App->>OS: Open("P:\\Photos & Camera\\IMG_2026.jpg")
  OS->>VFS: lookup + getattr
  alt Metadata in LRU cache (fresh)
    VFS-->>OS: Cached inode & size (< 1 ms)
  else Cache miss
    VFS->>QUIC: VfsStat(path) [deadline 3 s]
    QUIC->>Phone: VfsStat
    Phone->>Phone: Canonicalize & sandbox check (/storage/emulated/0)
    Phone-->>VFS: StatResult
    VFS-->>OS: inode & size
  end
  App->>OS: Read(offset=0, len=256KB)
  VFS->>QUIC: VfsReadRange(offset=0, len=1MB prefetch) [deadline 10 s]
  QUIC->>Phone: Read file bytes
  Phone-->>VFS: Bytes
  VFS-->>App: Requested 256 KB (remaining 768 KB cached for next read)
```

### 3.3 Universal Clipboard with Privacy Filter & Loop Prevention

```mermaid
sequenceDiagram
  participant P as Pixel Clipboard
  participant Bridge as Android Clipboard Bridge
  participant Core as gbridge-core (gbridge-clip)
  participant OS as Desktop Clipboard (Win32 / Wayland)

  P->>Bridge: OnPrimaryClipChanged(clip)
  Bridge->>Bridge: Check EXTRA_IS_SENSITIVE
  alt Sensitive (password manager)
    Bridge--xBridge: Drop immediately (0 packets sent)
  else Normal text/image
    Bridge->>Core: ClipboardOffer(sha256, mime, size, seq, origin=pixel)
    Core->>Core: Compare sha256 != last_applied_hash
    Core->>OS: Write clipboard & record last_applied_hash = sha256
    OS-->>Core: OS fires clipboard-changed echo
    Core->>Core: Matches last_applied_hash → suppress echo!
  end
```

---

## 4. Local Data & Configuration Locations

| Purpose | Windows | Linux | Permissions / Protection |
|---|---|---|---|
| Config & preferences | `%APPDATA%\gbridge\config.toml` | `~/.config/gbridge/config.toml` | User-only (`0600`) |
| Paired device metadata (public keys, names, toggles) | `%APPDATA%\gbridge\devices.json` | `~/.config/gbridge/devices.json` | User-only (`0600`) |
| Private identity keys & ADB private key | Windows Credential Manager / DPAPI | Linux Secret Service (GNOME Keyring / KWallet) | OS-encrypted keyring (no plaintext fallback by default) |
| App icon & thumbnail cache (bounded LRU) | `%LOCALAPPDATA%\gbridge\cache\` | `~/.cache/gbridge/` | User-only, auto-pruned (max 150 MB) |
| Redacted logs (rotated 5 MB × 2) | `%LOCALAPPDATA%\gbridge\logs\` | `~/.local/state/gbridge/logs/` | User-only (`0600`) |
| IPC Endpoint | `\\.\pipe\gbridge-core-<SID>` | `$XDG_RUNTIME_DIR/gbridge/core.sock` | Owner-only DACL / `0600` + `SO_PEERCRED` |
| Virtual Drive Mount | `P:\` (configurable drive letter) | `~/Google Pixel` (configurable FUSE3 mountpoint) | Mounted only while connected |

---

## 5. Cross-Cutting Architectural Invariants

1. **Single Core, Thin OS Adapters:** All crypto, protocol, VFS caching, clipboard anti-loop logic, OTP parsing, and Quick Share framing live in Rust crates tested identically on Windows and Linux.
2. **Never Block UI or Explorer Threads:** All network/ADB/VFS I/O runs on an async Tokio runtime with explicit bounded deadlines.
3. **Zero Plaintext Secrets on Disk or in IPC:** WebView (`desktop-ui`) never receives private keys, ADB keys, or raw clipboard secrets.
4. **Clean License Hygiene:** Core crates target MIT / Apache-2.0 compatible dependencies; any copyleft third-party tools (if ever optional) are strictly out-of-process or avoided in favor of clean-room / Apache-2.0 implementations.
