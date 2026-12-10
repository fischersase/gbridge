# Chromebook / Googlebook Zero-Settings Parity & Zero-Trust E2E Specification (M7–M9 / v2.2)

Status: accepted · Owner: maintainer · Last updated: 2026-12-08

## 1. Postmortem of `v1.0.2` & `v1.1.0` Real-Hardware Field Testing

Testing on a real **Windows 11 PC + Google Pixel 10 Pro** identified five fundamental gaps between engineering prototypes and the native **Googlebook / Android Desktop** Phone Launcher experience:

1. **Synthetic "Pseudo-Folders" on `P:\` (`GAP-DIRECT-ROOT`):**
   - `VfsEngineConfig::default()` defaulted to `LayoutMode::Curated`, rendering 5 hardcoded English virtual directories (`Internal Storage`, `Photos & Camera`, `Screenshots`, `Downloads`, `Documents`) locally in RAM even before verifying live phone connectivity or `MANAGE_EXTERNAL_STORAGE` grant.
   - **v2.0 Contract:** Live phone mounts MUST always use **`LayoutMode::DirectRoot`**, mapping `P:\` 1:1 to `/storage/emulated/0` (`DCIM`, `Download`, `Pictures`, `Documents`, `Music`, `Movies`, etc.), and MUST verify a live `vfs_statfs` + `storage_granted == true` handshake before mounting `WinFsp`.
2. **Overwhelming Settings & Tab Clutter (`GAP-ZERO-SETTINGS`):**
   - Exposing 3 navigation tabs and 10+ engineering cards on both Windows and Android confused users instead of providing an immediate out-of-the-box experience.
   - **v2.0 Contract:** Zero tabs, zero manual IP/port fields, zero nerd toggles. Clicking the taskbar/tray Phone icon opens a **frameless dark rounded floating launcher popover (`368 × 520 px`)** displaying **only** the top search pill (`Search apps from your phone` + `⌄` quick menu) and the **4-column real-icon phone app grid**.
3. **Missing Android APK Icon & Non-Googlebook Windows Icon (`GAP-ICONS`):**
   - `AndroidManifest.xml` lacked `android:icon` / `android:roundIcon`, and Windows used a generic blue arch icon.
   - **v2.0 Contract:** Both Windows (`.ico` 16–256 px, taskbar, tray, NSIS setup) and Android (Adaptive Icon + Android 13–16 Monochrome Themed Icon) ship the minimalist **Googlebook Smartphone-with-2×3-App-Dots** glyph.
4. **Disconnected Background Automation for Clipboard & Seamless App Continuity (`GAP-SEAMLESS`):**
   - `DaemonState` used `MemoryClipboardBackend` instead of the real Windows OS clipboard; `scrcpy` lacked `--no-vd-destroy-content` and `--no-vd-system-decorations`; Wireless Debugging required manual IP/port entry.
   - **v2.2 Contract:**
     - Real 2-way Windows ↔ Android OS clipboard synchronization runs automatically 24/7 in the background: `Windows → Pixel` pushes every new local text copy immediately over both `ScrcpyNativeEngine` (`ControlMessage::TYPE_SET_CLIPBOARD`, `UID 2000`) and `LanBridgeV2` (`clipboard_set`), while `Pixel → Windows` receives instant `DeviceMessage::TYPE_CLIPBOARD` events (enforcing zero-packet exclusion for sensitive clipboard items `EXTRA_IS_SENSITIVE`).
     - Clicked Android apps open **inline directly inside the rounded `gbridge` Google Pixel 10 Pro window** (`ScrcpyNativeEngine` binary H.264 IPC → WebView2 WebCodecs `VideoDecoder` + `<canvas>`) with zero rectangular external SDL windows, top **`← Apps`** + bottom **`⊞ App-Launcher`** Back navigation, top-right Windows **Minimize (`—`)** & **Close (`✕`)** controls, and automatic **`FLAG_SECURE` Banking / Biometric black-screen detection** with 1-click handoff to the physical Google Pixel OLED display (`display_id=0`).
     - Wireless Debugging uses automatic `mdns-sd` discovery of `_adb-tls-connect._tcp.local.`, 1-scan QR pairing (`WIFI:T:ADB;S:studio-<id>;P:<pass>;;`), and a firewall-proof 6-digit code fallback.
5. **Cryptographic Hardening to State-of-the-Art Zero-Trust (`GAP-CRYPTO-V2`):**
   - `v1.1.0` derived a static AES-256-GCM key from a 6-digit PIN without per-connection Perfect Forward Secrecy or monotonic sequence replay counters.
   - **v2.0 Contract (`LanBridgeV2`):** Hardware/OS-vault-backed `Ed25519` device identities + 256-bit QR / 1-Tap LAN enrollment & Google OIDC PKCE `nonce`-bound key verification + per-connection ephemeral `X25519` ECDH + mutual `Ed25519` transcript signatures + `HKDF-SHA256` directional keys + strict 64-bit monotonic counter `AES-256-GCM` nonces.

---

## 2. Target Customer Experience ("Googlebook + Pixel" Zero-Config Contract)

```mermaid
flowchart LR
  Install["1. Run gbridge-Setup.exe<br/>(Auto-installs WinFsp + Tray Icon)"] --> Login["2. Sign In Once<br/>(Google Sign-In or 1x Pixel Approval)"]
  Login --> Popover["3. Click Phone Icon<br/>(Frameless 4x5 Real App Grid)"]
  Login --> Auto["Automatic Background Engine<br/>Real P:\ Drive + 2-Way Copy/Paste + mDNS Reconnect"]
  Popover --> AppWin["Click Any App -> Seamless Window<br/>(Resumes Exact Phone State)"]
```

### 2.1 Windows Floating App Launcher (`368 × 520 px`, Frameless Dark Popover)
- **Before Sign-In (First Run Only):**
  - Single minimalist welcome card:
    1. **`Mit Google anmelden`** (RFC 8252 Loopback OAuth 2.0 + PKCE `S256` + OIDC `nonce`-bound `Ed25519` verification).
    2. **Instant Pixel 1-Tap / 1-Scan Connect** right below: auto-discovers any Pixel Companion on Wi-Fi (`1 Klick -> Auf deinem Google Pixel 10 Pro bestätigen`) plus an optical 256-bit QR code — working immediately with zero cloud console setup.
- **Out-of-the-Box Connected View:**
  - **Top Search Pill:** `🔍 Apps vom Smartphone suchen` + circular `⌄` quick-action toggle.
  - **4-Column App Grid:** Real installed Pixel launcher apps (`52 × 52` PNG icons + clean 2-line labels), keyboard & mouse navigable.
  - **Compact `⌄` Quick Sheet (4 actions only):**
    1. `Google Pixel 10 Pro (P:) öffnen` (opens `explorer.exe P:\` showing real `/storage/emulated/0` folders)
    2. `Bildschirm spiegeln`
    3. `Handy klingeln`
    4. `Abmelden`

### 2.2 Android Pixel Companion (`MainActivity.kt` + `BootCompletedReceiver.kt`)
- Auto-starts `CompanionForegroundService` on app open and on `BOOT_COMPLETED`.
- Single clean Material 3 screen:
  1. **Connection / Approval Banner:** Displays `"Verbunden mit Windows-PC"` (or a prominent **"Verbindung mit Windows-PC erlauben"** 1-tap approval card when a PC requests enrollment, plus `"Mit Google anmelden"`).
  2. **2-Item First-Time Checklist (auto-hides once granted):**
     - *Dateizugriff für Laufwerk `P:` erlauben* (`ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION`)
     - *Nahtloses App-Streaming aktivieren* (deep-link to Wireless Debugging QR scanner or auto-detected USB)

---

## 3. `LanBridgeV2` Cryptographic & Security Specification

1. **Identity & Key Storage:**
   - Desktop: 32-byte `Ed25519` seed stored exclusively in `OsKeyringStore` (Windows Credential Manager DPAPI / Linux Secret Service) and wrapped in `Zeroizing`.
   - Android: `Ed25519` / AES-256-GCM wrapped trust store backed by hardware `AndroidKeystore`.
2. **Enrollment Modes:**
   - **Mode A — Google OIDC `nonce`-Bound Mutual Match:** Both peers authenticate via OAuth 2.0 + PKCE (`S256`) with `nonce = Base64Url(SHA-256("gbridge-oidc-v2" || ed25519_pub))`. Inside an ephemeral `X25519`-encrypted channel (zero cleartext PII on LAN), both peers verify Google's RS256 JWKS signature, `email_verified == true`, `nonce` match against the peer's `Ed25519` public key, and `peer.sub == local.sub`, followed by 1-tap user confirmation on the Pixel on initial enrollment.
   - **Mode B — 256-Bit Optical QR / 1-Tap Verified Enrollment:** Windows displays/initiates an enrollment session bound to a fresh 256-bit CSPRNG token and `pc_ed25519_pub`; user approves with 1 tap on the Pixel (`PeerTrustStore` pins `pc_ed25519_pub`, returns signed `pixel_ed25519_pub`).
3. **Per-Session Ephemeral Handshake & Transport (`TCP 42421`):**
   - `ClientHello`: `v=2`, `client_ed25519_pub (32B)`, `client_x25519_eph_pub (32B)`, `client_random (16B)`, `sig_ed25519("gbridge-v2-hello" || client_x25519_eph_pub || client_random)`.
   - `ServerHello`: `v=2`, `server_ed25519_pub (32B)`, `server_x25519_eph_pub (32B)`, `server_random (16B)`, `sig_ed25519("gbridge-v2-server" || client_x25519_eph_pub || server_x25519_eph_pub || client_random || server_random)`.
   - Shared secret `dh = X25519(eph_priv, peer_eph_pub)`; `HKDF-SHA256(salt = client_random || server_random, ikm = dh, info = "gbridge-lan-v2" || client_ed25519_pub || server_ed25519_pub)` derives:
     - `c2s_key` (32 bytes), `s2c_key` (32 bytes), `c2s_iv_salt` (4 bytes), `s2c_iv_salt` (4 bytes).
   - Every encrypted RPC frame uses `nonce = iv_salt (4B) || seq_u64_be (8B)` and `AAD = direction_byte || seq_u64_be || client_ed25519_pub`. Receivers reject any frame whose `seq` does not match the expected monotonic counter.
4. **Hard Platform Guards:**
   - `PathSandbox` blocks traversal (`..`), NUL/control characters, external symlinks, `Android/data`, `Android/obb`, and `data/data`.
   - Insecure cleartext `adb tcpip 5555` is strictly rejected (`NFR-SEC-007`).
