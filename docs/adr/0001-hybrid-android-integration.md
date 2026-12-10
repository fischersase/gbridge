# ADR 0001: Hybrid Android Integration (Companion App + One-Time Wireless ADB)

Status: **accepted** (owner decision, 2026-11-26) · Date: 2026-11-26

## Context

`gbridge` must deliver full Googlebook parity on **unrooted** Android smartphones (specifically Google Pixel on Android 13–17+):
1. Per-app standalone resizable desktop windows while the phone screen stays asleep ("Cast My Apps").
2. Seamless 24/7 bidirectional copy-paste ("Universal Clipboard").
3. Real-time Virtual Phone Drive with high-speed LAN/USB throughput.
4. Persistent 2-way notifications, inline replies, battery/signal telemetry, Ring Phone, DND sync, and Continue On.

On stock unrooted Android, OS security boundaries create a sharp split:
- Standard Android apps **can** run persistent foreground services, serve files at high throughput (`MANAGE_EXTERNAL_STORAGE`), listen/reply to notifications (`NotificationListenerService`), and publish battery/DND/mDNS state.
- Standard Android apps **cannot** create background virtual displays (`CREATE_VIRTUAL_DEVICE` is signature/system-only) and **cannot** silently read the system clipboard in the background (restricted since Android 10).
- Conversely, Android's `shell` UID (accessible legitimately without root via user-paired **Wireless Debugging / ADB-over-TLS**) **can** create per-app virtual displays (`DisplayManager` via `app_process`) and observe clipboard changes cleanly, **but** is session-oriented and poor at 24/7 Doze-resilient notifications, MediaStore sync, and file serving.

## Options Considered

1. **Companion App Only (no Developer Options):**
   - *Pros:* Simplest onboarding.
   - *Cons:* Fails core requirements—cannot do per-app virtual displays (only full-screen `MediaProjection` with per-session consent popup and awake phone screen) and cannot do silent 24/7 Phone → PC clipboard sync.
2. **ADB-Only (no Companion App, pure `scrcpy` wrapper):**
   - *Pros:* Nothing to install on Android.
   - *Cons:* No 2-way notifications/inline replies, no battery/DND/Ring/Continue-On hub, slow ADB-push/pull file protocol, brittle across Doze & phone reboots.
3. **Hybrid Progressive Capability Architecture (Selected):**
   - **Base Mode** = Always-on Android Companion App (Kotlin) over mTLS 1.3 / QUIC. Handles discovery, Virtual Drive File Server, Notifications, Telemetry/Controls, Quick Share, and PC → Phone clipboard.
   - **Enhanced Mode** = Adds guided one-time **Wireless Debugging (ADB-over-TLS)** pairing inside the same wizard. Unlocks Per-App Virtual Display Streaming (`Cast My Apps`) and 24/7 automatic Phone → PC clipboard.

## Decision

Adopt the **Hybrid Progressive Capability Architecture** (Companion App + one-time Wireless ADB-over-TLS pairing).

- Base Mode functions completely independently; losing Wireless Debugging (e.g., after a phone reboot) degrades only Enhanced Mode features and surfaces a 1-tap recovery deep-link into Android's Wireless Debugging settings.
- `gbridge` strictly uses **ADB-over-TLS** (Android 11+); plaintext `adb tcpip 5555` is never enabled.

## Consequences

- **Positive:** Achieves true Googlebook parity (and beyond) on unrooted Google Pixel phones while remaining rock-solid for files and notifications 24/7.
- **Negative:** We build and maintain both a Kotlin Android Companion App and an ADB-over-TLS controller in Rust.
- **Mitigation:** Keep the Android Companion App focused and slim; automate APK builds and signing in GitHub Actions; deliver APK directly via QR during onboarding.
