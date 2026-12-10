# `gbridge` — System context (C4 level 1)

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26
Inside view (containers, components, protocols): [overview.md](overview.md) · Decisions: [docs/adr/](../adr/README.md) · Threat model: [threat-model.md](../security/threat-model.md)

---

## What `gbridge` is

`gbridge` is a local-first, cross-platform desktop + Android companion system that brings Googlebook-grade smartphone continuity to **Windows 11** and **Linux**:

- **Cast My Apps:** Independent, resizable desktop windows running Android apps directly from the user's phone while the phone screen stays off.
- **Virtual Phone Drive:** Real-time OS-native drive mount (`P:\` "Google Pixel" on Windows via WinFsp; `~/Google Pixel` on Linux via FUSE3).
- **Universal Clipboard:** Always-on bidirectional copy-paste (text, links, images) with automatic password-manager protection.
- **Phone Hub, Notifications & Continue On:** 2-way notifications with inline replies, 2FA OTP copy, battery/signal telemetry, Ring Phone, DND sync, and task handoff.
- **Quick Share Interop:** Native peer-to-peer file sharing compatible with Android's built-in Quick Share sheet.

There is **no cloud backend**, **no user account**, and **no telemetry**.

---

## Context diagram

```mermaid
flowchart TB
  user["User<br/>[Person]<br/>Uses Windows/Linux laptop and Google Pixel / Android phone"]

  subgraph desktop["Desktop PC (Windows 11 / Linux)"]
    gbridge_pc["gbridge Desktop<br/>[Software System]<br/>Rust core daemon + Tauri v2 Phone Hub UI<br/>+ Native GPU Stream Windows"]
    os_vfs["OS Virtual Filesystem<br/>[External System]<br/>WinFsp (Windows) / FUSE3 (Linux)"]
    os_shell["Desktop OS Services<br/>[External System]<br/>File Explorer / Nautilus, Clipboard,<br/>WinRT Toast / Freedesktop D-Bus,<br/>D3D11 / VA-API GPU, Audio Sink"]
    os_keyring["OS Keyring<br/>[External System]<br/>Windows DPAPI / Linux Secret Service"]
    apps_pc["Desktop Applications<br/>[External System]<br/>Office, VS Code, VLC, Browser, Shell"]
  end

  subgraph phone["Android Smartphone (Google Pixel, Android 13–17+)"]
    gbridge_android["gbridge Companion App<br/>[Software System]<br/>Kotlin + Jetpack Compose Foreground Service<br/>File Server, Notifications, Telemetry, Quick Share"]
    android_adb["Android Wireless/USB ADB & Virtual Display<br/>[External System]<br/>adbd TLS + ephemeral app_process stream server"]
    android_os["Android OS Services<br/>[External System]<br/>Shared Storage, MediaStore, NotificationListener,<br/>ClipboardManager, Audio, Keystore (TEE)"]
  end

  nearby["Nearby Android Devices<br/>[External System]<br/>Stock Android Quick Share peers"]
  gh["GitHub Releases & Signed APT Repo<br/>[External System]<br/>Verified installers, APK, SHA256SUMS, attestations"]

  user -- "Phone Hub, Stream Windows,<br/>File Explorer, Ctrl+C/V" --> gbridge_pc
  user -- "Pairing, permissions,<br/>daily phone use" --> gbridge_android
  apps_pc -- "Normal file I/O (P:\\ or ~/Google Pixel)" --> os_vfs
  os_vfs <--> gbridge_pc
  gbridge_pc <--> os_shell
  gbridge_pc <--> os_keyring
  gbridge_pc <-- "mTLS 1.3 over QUIC (LAN / USB tunnel)<br/>VFS, Clipboard, Notifications, Telemetry" --> gbridge_android
  gbridge_pc <-- "ADB over TLS / USB (Enhanced Mode)<br/>Virtual Displays, H.265/Opus, Input, Clipboard" --> android_adb
  gbridge_pc <-- "Quick Share (mDNS/BLE + UKEY2/AES-GCM)" --> nearby
  gbridge_android <--> android_os
  android_adb <--> android_os
  gh -- "Signed packages & APK" --> user
```

---

## External interfaces

Direction is relative to `gbridge` (`→` outgoing, `←` incoming).

| Neighbour | Dir. | Data exchanged | Protocol / transport | Trust |
|---|---|---|---|---|
| **User** | ← → | Pairing confirmation (QR + SAS), tray/hub interactions, keyboard/mouse into streamed apps, file operations, feature toggles | Tauri UI, Native GPU windows, OS File Explorer, Android Companion UI | Trusted |
| **OS Virtual Filesystem** | ← → | POSIX/Win32 filesystem syscalls (`stat`, `readdir`, `read`, `write`, `rename`, `unlink`) | WinFsp DLL/kernel driver (Windows); `/dev/fuse` FUSE3 (Linux) | Trusted OS boundary |
| **OS Clipboard** | ← → | Plain text, UTF-8, images (PNG/JPEG), sensitivity flags | Win32 `AddClipboardFormatListener` (Windows); X11 XFixes / Wayland data-control (Linux) | Trusted (content untrusted) |
| **OS Notifications** | ← → | Toast payloads, icons, inline replies, dismissal events | WinRT `ToastNotificationManager` (Windows); D-Bus `org.freedesktop.Notifications` (Linux) | Trusted |
| **OS GPU & Audio** | → | Hardware-decoded video frames, Opus PCM audio | Direct3D11/DXVA2 + WASAPI (Windows); VA-API/Vulkan + PipeWire/PulseAudio (Linux) | Trusted |
| **OS Keyring / Keystore** | ← → | Device Ed25519 identity private keys, pinned peer certificates, ADB RSA/Ed25519 key | Windows DPAPI / Credential Manager; Linux Secret Service / KWallet; Android Keystore TEE | Trusted |
| **Local Network (LAN Wi-Fi/Ethernet)** | ← → | mDNS discovery packets, QUIC/mTLS streams, ADB-over-TLS, Quick Share frames | UDP 5353 (mDNS), UDP ephemeral/configured (QUIC), TCP (ADB TLS, Quick Share) | **Untrusted network** (zero-trust LAN) |
| **USB Transport** | ← → | ADB multiplexed TCP forwards (QUIC tunnel + App Stream) | USB Bulk (`adb forward`) | Physically local, ADB-key authenticated |
| **Nearby Quick Share Devices** | ← → | Discovery beacons, UKEY2 handshake, offered files/URLs | BLE + mDNS + TCP (AES-256-GCM) | **Untrusted until user accepts** (or paired peer) |
| **GitHub Releases / APT Repo** | ← | Installers (`.exe`, `.deb`, `.AppImage`), Companion `.apk`, `SHA256SUMS`, attestations | HTTPS (user-initiated or OS package manager only) | Verified by cryptographic signature & attestation |

---

## Trust boundaries

| # | Boundary | Primary Security Mechanism |
|---|---|---|
| **B1** | **Desktop PC ↔ Local Network (LAN)** | Zero-trust LAN assumption. Mandatory mTLS 1.3 (QUIC) with SAS-verified pinned Ed25519 certificates; all unauthenticated packets dropped pre-parse. |
| **B2** | **Desktop PC ↔ Android Wireless ADB** | ADB-over-TLS (`_adb-tls-pairing` + `_adb-tls-connect`) with hardware-stored ADB keypair; ephemeral server binary SHA-256 verified before execution; zero plaintext TCP ADB (`adb tcpip 5555`) used by default. |
| **B3** | **Desktop VFS Client ↔ Android File Server** | Strict path canonicalization inside Android File Server locking all operations to `/storage/emulated/0`; symlink escape & traversal rejection; OS-enforced Scoped Storage / `MANAGE_EXTERNAL_STORAGE` boundaries. |
| **B4** | **Desktop UI Renderer ↔ Rust Core Daemon** | Per-user authenticated OS IPC (Windows Named Pipe with owner-only DACL / Linux Unix socket `0600` + `SO_PEERCRED`), Tauri strict CSP + capability allow-list, no raw secrets sent to WebView. |
| **B5** | **Desktop ↔ Nearby Unpaired Quick Share Peers** | Visibility defaults to `Paired Devices Only`; untrusted transfers require explicit user acceptance with 4-digit verification code and write exclusively to a quarantined Downloads folder with safe filename sanitization. |
| **B6** | **Sensitive Content ↔ Cross-Device Sync** | Android `EXTRA_IS_SENSITIVE`, Windows clipboard exclusion formats, Linux secret MIME hints, and Android `FLAG_SECURE` windows are respected and never bypassed or transmitted. |
| **B7** | **Build / Release Pipeline ↔ End User** | SHA-pinned GitHub Actions, cacheless release builds, SLSA build provenance attestations, `SHA256SUMS`, signed APT repo (`Valid-Until` 30 d), signed Android APK. |

---

## Platform Matrix

| Platform | Priority | Target Versions | Packaging |
|---|---|---|---|
| **Windows (x64)** | Primary Tier-1 | Windows 11 (22H2–25H2+) | NSIS Installer (`gbridge-Setup.exe`, bundles WinFsp + ADB) |
| **Linux (x64)** | Simultaneous Tier-1 | Ubuntu 22.04/24.04, Debian 12/13 (X11 + GNOME/KDE Wayland) | `.deb` + Signed APT Repo + AppImage |
| **Android (ARM64)** | Primary Companion | Android 13–17+ (API 33+, Google Pixel reference) | Signed Release APK (direct QR install + GitHub Releases) |
