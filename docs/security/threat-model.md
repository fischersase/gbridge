# `gbridge` Threat model

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26
Review cadence: on every change to a trust boundary, protocol, or driver integration, and before every minor/major release.
Related: [privacy.md](privacy.md) · [SECURITY.md](../../SECURITY.md) · [context.md](../architecture/context.md) · [ADRs](../adr/README.md)

---

## 1. Scope and Method

**In scope:**
- Desktop Rust core daemon (`gbridge-core`), CLI (`gbridge-cli`), and Tauri v2 desktop UI (`desktop-ui`).
- Virtual filesystem adapters (WinFsp on Windows, FUSE3 on Linux).
- Native GPU streaming windows and ADB-over-TLS controller (`gbridge-stream`).
- Built-in Quick Share protocol engine (`gbridge-qshare`).
- Android Companion App (`android/`) including its sandboxed File Server, Notification Listener, and Clipboard Bridge.
- Build, packaging, signing, and release pipeline (`.github/workflows/`, NSIS installer, `.deb`/APT repo, Android APK).

**Out of scope:**
- Compromised OS kernel or root-level malware already running on the user's PC or phone.
- Security vulnerabilities inside Android OS itself, Windows kernel, Linux kernel, or upstream Google Play Services.
- Physical theft of an unlocked phone or unlocked laptop (mitigated by OS lock screen, disk encryption, and unpair/revoke).

**Method:**
1. Enumerate assets (Section 2) and threat actors (Section 3).
2. Map trust boundaries (`B1`–`B7`) and evaluate **STRIDE** threats (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege).
3. Define concrete mitigations and derive testable security requirements (`NFR-SEC-*`) mapped into [system-requirements.md](../requirements/system-requirements.md).

---

## 2. Assets

| ID | Asset | Impact if Compromised |
|---|---|---|
| **A1** | **Phone personal files** (photos, documents, downloads on `/storage/emulated/0`) | Mass exfiltration, ransomware encryption, or deletion via Virtual Drive |
| **A2** | **Live phone screen & UI control** (App Streaming + HID input injection) | Attacker operates banking/messaging apps, reads private chats, approves 2FA prompts |
| **A3** | **Clipboard contents** (URLs, notes, screenshots, potentially copied secrets/OTPs) | Credential theft, session hijacking, privacy breach |
| **A4** | **Notifications & Messaging** (SMS, 2FA OTPs, chats, inline replies) | Account takeover via stolen 2FA codes or spoofed replies |
| **A5** | **Cryptographic Identity & Pairing Keys** (Ed25519 device keys, mTLS certs, ADB TLS keypair) | Persistent silent impersonation of a paired PC or phone |
| **A6** | **Desktop PC filesystem & user session** (Windows/Linux host) | Arbitrary file overwrite via Quick Share path traversal or compromised WebView RCE |
| **A7** | **Build & Release Supply Chain** (NSIS installer, `.deb`, APT repo, Android APK, bundled ADB/WinFsp) | Trojanized binaries shipped to every user |

---

## 3. Threat Actors

| ID | Actor | Capabilities | Primary Targets |
|---|---|---|---|
| **X1** | **Hostile LAN / Coffee-Shop Wi-Fi Attacker** | Sniffs Wi-Fi, spoofs mDNS/ARP/DHCP, injects rogue packets, probes open TCP/UDP ports, attempts MITM during pairing or reconnect | A1, A2, A3, A4, A5 |
| **X2** | **Malicious Nearby Quick Share Sender** | Broadcasts BLE/mDNS Quick Share beacons, sends crafted payloads, oversized files, zip-bombs, or path-traversal filenames (`../../.bashrc`) | A6 |
| **X3** | **Malicious App on Android Phone** | Installed user app without root; tries to inject fake intents, read Companion app private storage, or exploit unprotected Android components | A1, A5 |
| **X4** | **Compromised Desktop WebView / Malicious Website** | XSS inside desktop UI or local browser attempting CSRF/DNS-rebinding against daemon IPC | A1, A2, A5, A6 |
| **X5** | **Malicious File / Notification Payload** | Crafted filename, EXIF/thumbnail image, or notification text attempting parser crash, memory corruption, XSS, or terminal escape injection | A6 |
| **X6** | **Supply-Chain Attacker** | Compromises Cargo/npm/Gradle dependency, GitHub Action, bundled ADB/scrcpy-server binary, or APT signing key | A7 → A1–A6 |

---

## 4. Trust Boundaries & STRIDE Analysis

### B1 — Local Network (PC ↔ Android Companion QUIC/mTLS)

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **S** | Attacker on public Wi-Fi impersonates the paired phone or desktop via mDNS spoofing | Mutual TLS 1.3 (QUIC) with Ed25519 certificates pinned during QR+SAS pairing. Unrecognized certificates are rejected during TLS handshake before any Protobuf frame is decoded. mDNS TXT records expose no PII (only opaque protocol version + truncated hash). | Low |
| **T** | MITM intercepts QR pairing or modifies VFS/clipboard packets in transit | QR carries ephemeral X25519/SPAKE2 secret; both devices compute and display a 6-digit Short Authentication String (SAS) bound to both public keys that the user visually confirms. QUIC provides AEAD integrity on every packet. | User ignoring SAS mismatch (mitigated by prominent clear UI) |
| **I** | LAN eavesdropper sniffs files, notifications, or clipboard text | 100% TLS 1.3 encryption with forward secrecy (ephemeral ECDHE); zero plaintext protocol fallback. | Metadata (packet timing/size on LAN) |
| **D** | LAN attacker floods QUIC port or mDNS listener with bogus handshakes | QUIC retry tokens + per-IP rate limiting + strict handshake timeout (3 s) + bounded concurrent connection slots (max 4). | Local LAN flood (inherent to Wi-Fi) |

### B2 — Wireless Debugging / ADB-over-TLS (Enhanced Mode)

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **S / E** | Attacker hijacks open ADB port on public Wi-Fi | **Never** enable unauthenticated `adb tcpip 5555`. Use Android 11+ **ADB-over-TLS** exclusively, requiring both the OS pairing code and the paired desktop's RSA/Ed25519 ADB key stored in OS keyring. | User manually enabling legacy TCP ADB outside `gbridge` (detected & warned by `gbridge doctor`) |
| **T** | Tampered `scrcpy-server` / device-side helper pushed to phone | Embed or pin exact **SHA-256 hash** of the signed stream server binary inside `gbridge-core`; verify hash before pushing and clean up `/data/local/tmp` artifacts on session close. | Low |
| **I / E** | Stream bypasses banking/DRM protections (`FLAG_SECURE`) | Never attempt to defeat `FLAG_SECURE`; detect protected surfaces honestly and show a privacy placeholder overlay. | None (OS enforced) |

### B3 — Virtual Drive (Desktop WinFsp/FUSE3 ↔ Android Companion File Server)

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **E / I** | Path traversal (`../../data/data/...`) or symlink escape reads Android private app storage | Android File Server resolves every path via `File.canonicalPath` / `Os.realpath` and verifies strict prefix containment under `/storage/emulated/0` before every syscall. Rejects null bytes, control chars, and symlink targets outside root. | Low |
| **T** | Ransomware or runaway script on compromised PC wipes phone drive | Optional "Read-Only Drive Mode" toggle in Phone Hub + Android Companion toggle to disable Virtual Drive instantly. (Same-user PC malware is largely out of scope as it already owns the desktop user session.) | Accepted under same-user desktop model |
| **D** | Slow wireless link hangs Windows File Explorer or exhausts desktop RAM via giant directory/thumbnail | Strict RPC timeouts (3 s metadata, 10 s chunk), bounded LRU caches (max 150 MB), streaming chunked I/O, and immediate clean unmount on disconnect. Thumbnail decoding runs in memory-safe Rust (`image` crate) with strict dimension limits (≤ 16 MP). | Low |

### B4 — Desktop UI Renderer ↔ Rust Core Daemon (Local IPC)

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **S / E** | Malicious website in user's browser or another local user account calls daemon IPC | Never bind an unauthenticated HTTP/TCP API. Use OS-authenticated IPC only: Windows Named Pipe (`\\.\pipe\gbridge-core-<SID>`) with owner-only DACL; Linux Unix Domain Socket (`$XDG_RUNTIME_DIR/gbridge/core.sock`, mode `0600`) verifying `SO_PEERCRED` UID == current user. | Same-user local malware (out of scope) |
| **T / I** | XSS inside Tauri WebView (`desktop-ui`) steals private keys or executes shell commands | Strict Tauri v2 CSP (`default-src 'self'; script-src 'self'`), strict capability allow-lists, zero HTML rendering of untrusted notification/clipboard/filename text (always `textContent` / framework auto-escaping), private keys never cross IPC to WebView. | Low |

### B5 — Quick Share Interop (Nearby Unpaired Peers)

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **S / T** | Nearby stranger drops malicious executable or overwrites `~/.bashrc` / Windows Startup folder via crafted filename (`..\..\AppData\Roaming\...\evil.exe`) | Default visibility = **`Paired Devices Only`**. All incoming filenames are stripped to basename, sanitized (reject `..`, drive prefixes, Windows reserved names `CON`/`NUL`, control chars, leading dots), deduplicated cleanly, and written exclusively to the user's configured Downloads directory without auto-opening executables. | User manually double-clicking an untrusted downloaded file (mitigated by Mark-of-the-Web `Zone.Identifier` on Windows!) |
| **D** | Zip-bomb or 500 GB transfer fills user's disk | Enforce free-disk-space check + configurable max single-transfer size before accepting; stream directly to temp file with atomic rename on verified completion. | Low |

### B6 — Sensitive Content & Clipboard Privacy

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **I** | Password manager copies secret on phone or PC and `gbridge` broadcasts it across devices or writes it to logs | Mandatory default check on Android `EXTRA_IS_SENSITIVE`, Windows `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory`, and Linux `x-kde-passwordManagerHint`. Clipboard payloads are **never** written to disk logs. | Password managers that fail to set OS sensitivity flags (mitigated by 1-click "Pause Clipboard" toggle + optional per-app blocklist) |
| **I** | Shoulder-surfing or unwanted notification previews on shared PC screen | Configurable "Hide notification body while PC is locked / presentation mode" + per-app notification blocklist. | Low |

### B7 — Build, Packaging & Supply Chain

| STRIDE | Threat | Required Mitigation | Residual Risk |
|---|---|---|---|
| **T** | Compromised GitHub Action, dependency, or release binary | All Actions pinned to full 40-char commit SHAs; `permissions: contents: read` default; lockfiles (`Cargo.lock`, `package-lock.json`, Gradle verification metadata) enforced; `npm ci --ignore-scripts`; cacheless release builds; `cargo-audit` + CodeQL + `gitleaks`; `actions/attest-build-provenance` + `SHA256SUMS` verified before publishing draft release. | Upstream zero-day in compiler/OS |
| **T / S** | Freeze/replay attack on Linux APT repository | Signed `InRelease`/`Release.gpg` using dedicated `github-pages` environment Ed25519 secret, `Valid-Until` (30 days) refreshed weekly via cron workflow, `.deb` attestation & SHA-256 verified before signing. | Low |
| **T** | Bundled third-party binaries (`adb`, WinFsp MSI, stream server) tampered | Pinned versions with verified SHA-256 checksums checked in CI build scripts; WinFsp MSI verifies Microsoft/WinFsp Authenticode signature. | Low |

---

## 5. Derived Security Requirements

All requirements below are tracked in [system-requirements.md](../requirements/system-requirements.md#23-security-nfr-sec):

| ID | Requirement | Verification |
|---|---|---|
| NFR-SEC-001 | Mutual TLS 1.3 over QUIC with pinned SAS-verified Ed25519 keys for all PC ↔ Companion traffic; drop unauthenticated peers pre-parse. | Integration test with rogue cert + packet capture audit |
| NFR-SEC-002 | Private keys stored exclusively in OS keyrings (DPAPI / Secret Service / Android Keystore TEE); never plaintext on disk or in IPC to UI. | OS keystore unit tests + filesystem audit |
| NFR-SEC-003 | Daemon IPC uses owner-only Named Pipe DACL (Windows) / `0600` Unix socket + `SO_PEERCRED` (Linux); zero unauthenticated TCP listeners. | IPC security unit tests |
| NFR-SEC-004 | Android File Server canonicalizes every path and enforces `/storage/emulated/0` containment; Quick Share sanitizes filenames & applies Windows Mark-of-the-Web (`Zone.Identifier`). | Traversal & filename fuzz suite (100+ payloads) |
| NFR-SEC-005 | SHA-pinned Actions, minimal workflow permissions, cacheless release builds, SLSA build provenance attestations, `SHA256SUMS`, signed APT repo (`Valid-Until` 30 d). | `actionlint`, `zizmor`, `gh attestation verify` in release workflow |
| NFR-SEC-006 | CodeQL, `gitleaks`, `cargo-audit`/`cargo-deny`, and dependency lockfiles enforced as required PR checks. | GitHub Ruleset on `main` |
| NFR-SEC-007 | Zero plaintext `adb tcpip`; Enhanced Mode uses ADB-over-TLS exclusively; pushed stream server binary verified against pinned SHA-256. | Unit & HIL security tests |
| NFR-SEC-008 | All untrusted external text (notifications, filenames, app labels, clipboard) escaped strictly in UI; CSP blocks inline scripts & remote origins. | Automated XSS regression tests + Tauri CSP check |
