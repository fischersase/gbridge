# Product vision

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26

## Problem

Google Pixel and Android users who work on **Windows** or **Linux** laptops are locked out of the seamless multi-device continuity that Googlebook and Apple ecosystem users take for granted:

- **App workflows are fragmented.** Checking a mobile-only app (messaging, banking 2FA, smart home, transit, authenticator, mobile tools) forces you to pick up your phone—or rely on vendor-locked tools like Microsoft Phone Link that exclude Google Pixel from app streaming and universal clipboard.
- **Files are trapped behind cables and cloud round-trips.** Getting a photo, scan, voice memo, or document off a phone still means plugging in a flaky MTP cable, waiting for Google Drive sync, or emailing files to yourself.
- **Copy-paste stops at the screen edge.** Copying a verification code, URL, address, or screenshot on a phone and pasting it on a laptop still requires awkward workarounds.
- **Linux is ignored entirely.** There is no official Quick Share client, no Phone Link, and no cohesive Phone Hub experience for Linux desktops—even though many engineers develop and work on Linux daily.

People want their Android phone and their Windows or Linux laptop to behave like **one unified workspace**—instantly, reliably, and privately on their own network.

## Vision

> **`gbridge` brings Googlebook-grade Android integration to Windows and Linux: your phone's apps, files, clipboard, and notifications work natively on your desktop—seamlessly, fast, and 100% locally.**

You sit down at your Windows or Linux laptop while your Google Pixel stays in your pocket or on your desk. Within seconds, your phone connects silently over encrypted local Wi-Fi (or USB). Your phone appears as a real **"Google Pixel" drive** in Windows File Explorer and your Linux file manager where you open and edit files in real time. Copying on your phone lets you press `Ctrl+V` on your laptop immediately. Clicking any phone app or notification opens that app in its own crisp, resizable desktop window while the phone screen stays off.

## Goals

| ID | Goal | Measured by (target) |
|---|---|---|
| G1 | **Native-feeling Per-App Streaming.** Launch and use Android apps in dedicated resizable windows with keyboard, mouse, audio, and clipboard while the phone stays asleep. | Stream cold-start ≤ 2.0 s; interactive motion-to-photon latency ≤ 40 ms on 5 GHz Wi-Fi / ≤ 20 ms on USB; 60 fps sustained at 1080p; zero crash in 2 h soak test. |
| G2 | **Real-Time Virtual Phone Drive.** Access, open, edit, and drag-and-drop phone files directly in Windows File Explorer (`P:\` / "Google Pixel") and Linux file managers as a native drive. | Directory listing of 500 files ≤ 150 ms; sequential LAN read/write ≥ 40 MB/s (Wi-Fi 6) / ≥ 120 MB/s (USB 3); passes WinFsp & FUSE3 POSIX/Win32 compliance test suite. |
| G3 | **Invisible Universal Clipboard.** Seamless bidirectional copy-paste of text, links, and images between Pixel and Windows/Linux without manual triggers. | End-to-end sync latency ≤ 300 ms on LAN; 0 sync loops; 100% suppression of `EXTRA_IS_SENSITIVE` password-manager entries by default. |
| G4 | **Complete Googlebook Phone Hub Parity.** Unified 2-way notifications with inline reply & dismissal, Continue On handoff, battery/signal telemetry, Ring/Locate, DND sync, and native Quick Share interop. | 100% of P0 Googlebook parity features verified in automated integration + Pixel hardware-in-the-loop (HIL) E2E suite. |
| G5 | **Seamless, Boring Reliability.** Automatic discovery, instant reconnect after sleep/network switch, clear self-diagnosis, and negligible phone battery drain. | Reconnect after laptop wake ≤ 3 s; Android companion background battery impact ≤ 1.5% / 8 h idle; idle desktop RAM ≤ 120 MB. |
| G6 | **Private & Local by Default.** Zero cloud servers, zero accounts, zero telemetry; every byte between phone and PC is mutually authenticated and end-to-end encrypted. | 100% of features work with internet blocked (LAN/USB only); mTLS 1.3 with pinned device keys; 0 telemetry endpoints; threat model verified by automated security tests. |
| G7 | **Windows-First, Linux-Simultaneous Excellence.** Windows 11 and Linux (Ubuntu/Debian, X11 + Wayland) ship with feature parity, English & German UI, and WCAG 2.2 AA accessibility. | Both platforms pass the same contract & integration test suites in CI; single-step install (NSIS installer on Windows, `.deb`/signed APT repo + AppImage on Linux). |
| G8 | **Google-Grade Engineering & Trustworthy Delivery.** Reproducible, attested builds, strict CI/CD gates, clean ADRs, and rapid contributor onboarding. | CI green on Windows, Linux, and Android before merge; SLSA build provenance attestation + `SHA256SUMS` on every release; OpenSSF Scorecard ≥ 8 (once public). |

## Non-goals

- **No cloud relay service and no mandatory user account.** `gbridge` never routes your screen, files, clipboard, or notifications through a third-party or project-operated cloud server. (Tailscale/WireGuard user-managed VPNs work naturally because they are IP networks, but `gbridge` runs no cloud backend.)
- **No root requirement and no security-flag bypass.** `gbridge` never requires rooting the phone and never attempts to defeat `FLAG_SECURE`, DRM protection, or banking-app anti-mirroring controls.
- **No iOS support** in v1.x (Apple's closed Continuity ecosystem prevents equivalent virtual-display and filesystem capabilities without jailbreak).
- **No macOS support** in v1.x (architecture keeps OS boundaries clean so macOS can be added later, but v1 focuses strictly on Windows and Linux).
- **No full Android emulator / local APK runtime.** `gbridge` integrates your real smartphone; it does not emulate Android on the PC (unlike WSA or Waydroid).
- **No telemetry, ads, or analytics.** Diagnostics are strictly local and exported only when the user explicitly clicks "Export diagnostics".
- **No enterprise MDM / fleet management** in v1.x.

## Product principles

1. **Invisible when it works, honest when it can't.** Pairing happens once; reconnection is silent. If Wi-Fi drops, Wireless Debugging resets after a phone reboot, or an app sets `FLAG_SECURE`, the UI explains *why* in plain language and offers a one-click fix.
2. **Local-first, zero-trust LAN.** Assume the coffee-shop Wi-Fi is hostile. Every connection uses mutual cryptographic authentication (TOFU pairing with SAS verification code) and TLS 1.3 / QUIC encryption—even on home Wi-Fi.
3. **Native OS citizen, never a clunky foreign layer.** On Windows, the phone drive lives in File Explorer like a real drive, notifications use native Windows Toast actions, and the tray obeys Windows 11 conventions. On Linux, it uses native FUSE3/GVFS, Freedesktop Notifications (D-Bus), and XDG portals.
4. **Battery and resource respect.** The Android companion app sleeps aggressively when idle; video encoding starts only when a streamed window is visible and pauses when minimized.
5. **Privacy by construction.** Password-manager clipboard entries (`EXTRA_IS_SENSITIVE`), incognito tabs, and private notifications are protected by default—never opt-in after the fact.
6. **Windows priority, Linux parity.** Every shared feature lives in the cross-platform Rust core; thin, idiomatic platform adapters ensure Windows polish while enabling full daily development and testing on Linux.
7. **Evidence over assumptions.** Every architectural choice is documented in an ADR; risky platform assumptions (WinFsp, Wireless ADB stability, Android 17 clipboard, Quick Share handshake) are proven via Phase-0 spikes before building product features on top of them.
8. **Accessible and bilingual from day one.** English and German localization (`en`, `de`) and full keyboard/screen-reader accessibility (WCAG 2.2 AA) are built into every component, not bolted on later.

## Related documents

- [Googlebook Parity Research](../research/googlebook-parity.md)
- [Stakeholders](stakeholders.md) · [Needs](needs.md) · [System Requirements](../requirements/system-requirements.md)
- [Core Specification](../specs/core-specification.md) · [Roadmap](../specs/roadmap.md)
- [System Context](../architecture/context.md) · [Architecture Overview](../architecture/overview.md)
- [Threat Model](../security/threat-model.md) · [Privacy Documentation](../security/privacy.md) · [ADRs](../adr/README.md)
