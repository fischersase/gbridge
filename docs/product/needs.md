# Needs analysis

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26

Needs describe *what stakeholders must be able to achieve*, independent of implementation details. Each need carries a stable ID (`N-xx`) referenced by [system-requirements.md](../requirements/system-requirements.md). Personas are defined in [stakeholders.md](stakeholders.md).

- **Kano:** `B` = Basic (expected; absence causes strong dissatisfaction), `P` = Performance (better = more satisfaction), `D` = Delighter.
- **MoSCoW** for v1.0: `Must`, `Should`, `Could`, `Won't` (in v1.0).

---

## 1. Per-App Android Usage & Streaming ("Cast My Apps")

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-01 | Browse installed Android apps from the desktop (with search, icons, and recently used apps) and launch any app directly in its own standalone desktop window | P1, P2, P4 | B | Must |
| N-02 | Resize, move, minimize, and run multiple Android app windows side-by-side with normal Windows/Linux windows while the phone screen stays locked/asleep | P1, P2 | P | Must |
| N-03 | Interact with streamed Android apps using physical keyboard (incl. DE/EN layouts, shortcuts like Ctrl+C/V/A/Z), mouse/trackpad scroll, and drag-and-drop | P1, P2, P4 | B | Must |
| N-04 | Hear audio from streamed Android apps routed seamlessly to the laptop's audio output with volume/mute control | P1, P2 | P | Must |
| N-05 | Understand immediately when an app blocks mirroring (`FLAG_SECURE` / banking / DRM) instead of seeing a broken black screen, and cleanly hand off when opening the app physically on the phone | P1, P3, P4 | B | Must |
| N-06 | Mirror the full phone display on demand (e.g., for apps or settings that require the main display) | P1, P2 | P | Should |

## 2. Real-Time Virtual Drive & File Access ("Google Pixel Drive")

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-10 | See the connected phone automatically as a named drive ("Google Pixel" / device name) in Windows File Explorer and Linux file managers without plugging in a cable | P1, P2, P4 | B | Must |
| N-11 | Open, preview (thumbnails/PDFs/photos/videos), edit, save, rename, delete, and drag-and-drop files on the phone in real time from any desktop application | P1, P2, P4 | B | Must |
| N-12 | Access recent photos, screenshots, and downloads instantly from the Phone Hub quick-view panel in addition to the full virtual drive | P1, P4 | D | Should |
| N-13 | Never freeze Windows File Explorer or Linux file managers if the phone disconnects, sleeps, or switches networks; recover cleanly when the phone returns | P1, P2, P4 | B | Must |
| N-14 | Seamlessly upgrade throughput when connected via USB cable while keeping the exact same drive path/letter | P1, P2 | P | Should |

## 3. Universal Clipboard (Cross-Device Copy & Paste)

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-20 | Copy text or links on the Android phone and immediately paste (`Ctrl+V`) on Windows/Linux—and vice versa—without clicking any manual "Send" button | P1, P2, P4 | B | Must |
| N-21 | Copy an image or screenshot on one device and paste it directly into an app on the other device | P1, P2 | P | Must |
| N-22 | Protect secrets automatically: never sync password-manager entries (`EXTRA_IS_SENSITIVE`) by default, and allow one-click pause/clear of clipboard sync | P3, P1 | B | Must |
| N-23 | Optionally inspect recent synced clipboard items (local-only, bounded history, clearable) | P2 | D | Could |

## 4. Quick Share & Ad-Hoc Transfers

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-25 | Receive files, photos, and links sent from Android's native **Quick Share** menu directly on Linux and Windows without needing a separate closed-source client | P2, P1, P4 | P | Should |
| N-26 | Send files or links from the desktop right-click context menu / drag-and-drop to nearby Quick Share devices (with auto-accept for own paired devices) | P1, P2 | P | Should |

## 5. Unified Notifications, Phone Hub Controls & Task Continuity

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-30 | Receive Android notifications natively in Windows Action Center / Linux notification daemon with app icons and sender previews | P1, P2, P4 | B | Must |
| N-31 | Reply inline to messaging notifications directly from the desktop notification and synchronize dismissals bidirectionally (dismiss on PC → clears on phone and vice versa) | P1, P2, P4 | B | Must |
| N-32 | Click a notification to immediately open that exact app/conversation in a streamed desktop window ("Cast My Apps" trigger) | P1, P2 | D | Must |
| N-33 | Automatically surface one-click "Copy 2FA Code" actions for incoming OTP/verification notifications | P1, P4 | D | Should |
| N-34 | View real-time phone status (battery %, charging, cellular signal, Wi-Fi/5G, connection transport) and trigger quick actions (Locate/Ring even on silent, Silence/DND 2-way sync) from the desktop tray | P1, P2, P4 | B | Must |
| N-35 | Resume active phone tasks and browser tabs on the laptop with one click ("Continue On" handoff) | P1, P2 | D | Should |
| N-36 | Trigger Instant Hotspot / tethering from the laptop when offline (within Android OS constraints, via Bluetooth fallback) | P1, P4 | D | Could |

## 6. Seamless Onboarding, Connectivity & Reliability

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-40 | Pair a Google Pixel and laptop in under 2 minutes via QR code with clear step-by-step guidance (including optional one-time Wireless Debugging setup for Enhanced Mode) | P4, P1, P2 | B | Must |
| N-41 | Reconnect silently and automatically whenever both devices share a network or USB connection—including after laptop sleep/hibernate or Wi-Fi roaming | P1, P2, P4 | B | Must |
| N-42 | Operate reliably with minimal phone battery drain and low desktop CPU/RAM footprint when idle | P1, P2, P3 | P | Must |
| N-43 | Diagnose connection, driver, firewall, or Android-permission problems with one built-in self-check ("Doctor") and export redacted diagnostics | P4, P1, P2 | P | Must |

## 7. Security, Privacy & Trust

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-50 | Keep 100% of phone data (screens, files, clipboard, notifications) strictly on the local network or USB—zero cloud relays, zero accounts, zero telemetry | P3, P1, P2 | B | Must |
| N-51 | Authenticate paired devices cryptographically with human-verified pairing (SAS code) and end-to-end encrypt all traffic (mTLS 1.3 / QUIC) even on untrusted Wi-Fi | P3, P1, P2 | B | Must |
| N-52 | Revoke/unpair any device instantly from either phone or desktop, immediately terminating active streams, virtual drives, and stored keys | P3, P1 | B | Must |
| N-53 | Respect Android security guarantees: no root required, no `FLAG_SECURE` bypass, granular per-feature toggles (Files, Clipboard, Notifications, Streaming) on both phone and PC | P3, P4 | B | Must |

## 8. Platforms, Accessibility, Packaging & Project Health

| ID | Need | Personas | Kano | MoSCoW |
|---|---|---|---|---|
| N-60 | Run natively on Windows 11 (x64, primary) and Linux (Ubuntu 22.04/24.04 & Debian 12/13, X11 + GNOME/KDE Wayland, simultaneous) with a unified feature set | P1, P2 | B | Must |
| N-61 | Use the app in German or English matching the system language, fully navigable by keyboard and screen reader (WCAG 2.2 AA) | P1, P4, P5 | B | Must |
| N-62 | Install and update cleanly via platform-native channels (Windows NSIS installer with bundled WinFsp/ADB; Linux `.deb` + signed APT repository + AppImage; signed Android Companion APK) with verifiable checksums and provenance attestations | P1, P2, P3, P4 | B | Must |
| N-63 | Maintain Google-grade engineering hygiene: strict CI on Windows/Linux/Android, automated HIL/contract/security tests, clear ADRs, and rapid onboarding | Maintainer, Contributors | B | Must |

---

## Traceability

Every functional and non-functional requirement in [system-requirements.md](../requirements/system-requirements.md) maps explicitly to one or more `N-xx` needs above. Needs without requirements are tracked as open specification gaps; requirements without needs are rejected in review.
