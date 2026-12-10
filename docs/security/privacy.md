# `gbridge` Privacy documentation

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26
Related: [threat-model.md](threat-model.md) · [vision.md](../product/vision.md) · [system-requirements.md](../requirements/system-requirements.md)

---

## 1. Summary

- **`gbridge` is 100% local-first.** There is **no `gbridge` cloud server, no user account, no telemetry, no analytics, and no automatic crash reporting**.
- Every byte exchanged between your Android phone and your Windows or Linux PC—screen streams, files, clipboard contents, notifications, and device status—travels **exclusively over your local network (Wi-Fi/Ethernet LAN) or USB cable**, encrypted end-to-end with mutual TLS 1.3.
- Your data stays strictly on your own devices.

---

## 2. Data Inventory

| Data Category | Source | Where Stored | Retention | Leaves Your Local Devices? | How to Delete |
|---|---|---|---|---|---|
| **Paired Device Identity & Keys** (Ed25519 certs, device name, ADB keypair) | Pairing flow | OS Keyring (DPAPI / Secret Service / Android Keystore) + `devices.json` | Until unpaired | **Never** | Click **Unpair** on PC or Phone |
| **App Settings & Feature Toggles** (drive letter, mount path, language, per-app notification filters) | User | `config.toml` / Android DataStore | Until changed or uninstalled | **Never** | Reset settings or delete config dir |
| **Streamed Video & Audio Frames** | Phone display & audio | **RAM only** (never written to disk) | Frame lifetime (< 100 ms) | **Never** (LAN/USB only) | Automatic |
| **Virtual Drive File Contents** | Phone storage (`/storage/emulated/0`) | Streamed on demand; ephemeral RAM read-ahead buffers only (no permanent desktop copy unless user explicitly copies/saves elsewhere) | Buffer lifetime | **Never** (LAN/USB only) | Unmount / disconnect |
| **Thumbnails & App Icons Cache** | Phone MediaStore / PackageManager | Desktop cache dir (bounded LRU ≤ 150 MB) | LRU evicted; cleared on unpair | **Never** | Settings → Clear Cache or Unpair |
| **Clipboard Payloads** | Phone / Desktop OS clipboard | **RAM only** (active clipboard + optional opt-in bounded memory history, cleared on exit/timeout) | Until replaced / timeout / app exit | **Never** (LAN/USB only) | Clear clipboard / Pause sync |
| **Notifications & Inline Replies** | Android `NotificationListenerService` | **RAM only** while active; never logged to disk | Until dismissed or disconnected | **Never** (LAN/USB only) | Dismiss notification |
| **Quick Share Incoming Files** | Nearby peer | User's Downloads folder (after explicit accept or paired auto-accept) | User managed | **Never** | Normal OS file deletion |
| **Operational Logs** | `gbridge-core` / Companion | Local log folder (rotated 5 MB × 2); strictly redacted (no clipboard text, no notification text, no file contents, no keys) | Max 10 MB rolling | **Never** (unless user manually exports & shares a diagnostics bundle) | Delete log folder |

---

## 3. Outbound Network Endpoints

By default during daily operation, `gbridge` makes **zero internet connections**.

The only optional internet connections are explicitly user-initiated or standard OS package management:
1. **GitHub Releases (`github.com/fischersase/gbridge`)** — only when the user manually clicks *"Check for updates"* or downloads a release installer/APK.
2. **APT Repository (`fischersase.github.io/gbridge/apt`, when public)** — managed by the Linux user's `apt update` / `apt upgrade` (opt-outable via `/etc/default/gbridge`).

No third-party CDNs, analytics endpoints, font hosts, or crash-reporting servers are contacted at runtime.

---

## 4. Consent & Privacy Controls

| Control | Default State | Where Configurable |
|---|---|---|
| **Pairing Consent** | Explicit QR scan + 6-digit SAS code confirmation on both devices | Onboarding wizard |
| **Sensitive Clipboard Protection** (`EXTRA_IS_SENSITIVE`, Windows exclude flag, Linux secret hint) | **ON (protected)** — sensitive items never sync | Settings → Clipboard (with explicit warning if disabled) |
| **Clipboard Sync Toggle** | ON (after pairing) | 1-click toggle in Desktop Tray & Android Quick Settings |
| **Virtual Drive Access** | ON (after pairing); optional Read-Only mode | Desktop Settings & Android Companion |
| **Per-App Notification Filter** | System/sensitive apps configurable; blocklist editable anytime | Desktop Settings & Android Companion |
| **Notification Lock-Screen Privacy** | Hide message body when desktop screen is locked | Desktop Settings |
| **`FLAG_SECURE` Protection** | Always enforced by Android OS (never bypassed) | Non-overridable |
| **Quick Share Visibility** | **`Paired Devices Only`** (rejects strangers by default) | Desktop Phone Hub & Settings |
| **Instant Revocation (Unpair)** | 1 click on either device immediately cuts all tunnels, unmounts drive, wipes cache & keys | Phone Hub / Android Companion |

---

## 5. Legal & Regulatory Alignment (GDPR / EU CRA — Informative, Not Legal Advice)

- **GDPR:** The `gbridge` maintainers never receive, process, or store any personal data. All processing occurs solely on devices owned and controlled by the user (typically falling under the personal/household exemption Art. 2(2)(c) GDPR). Right of access and erasure (Art. 15/17) are trivially satisfied because all local state is documented in Section 2 and wiped via Unpair + Uninstall.
- **EU Cyber Resilience Act (CRA) Principles:** `gbridge` follows security-by-design and privacy-by-default: zero default unauthenticated network listeners, encrypted local-only transport, automated vulnerability scanning (CodeQL, `cargo-audit`, `gitleaks`), SBOM/provenance attestations, and a documented vulnerability disclosure policy ([SECURITY.md](../../SECURITY.md)).

---

## 6. Derived Privacy Requirements

Tracked in [system-requirements.md](../requirements/system-requirements.md#24-privacy-nfr-priv):

- **NFR-PRIV-001:** Zero telemetry/analytics SDKs; 100% of core features pass offline-LAN E2E tests with internet access blocked.
- **NFR-PRIV-002:** Items flagged `EXTRA_IS_SENSITIVE` (Android), `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory` (Windows), or `x-kde-passwordManagerHint` (Linux) produce zero outbound clipboard packets.
- **NFR-PRIV-003:** Streamed video frames, audio buffers, and notification bodies remain memory-only and are never persisted to disk.
- **NFR-PRIV-004:** Operational logs and exported diagnostic bundles strictly redact clipboard contents, notification bodies, file contents, and keys, verified by automated unit tests.
- **NFR-PRIV-005:** Unpairing a device wipes its cached thumbnails, app icons, and pinned keys from both devices within ≤ 2 s.
