# ADR 0004: Per-App Virtual Display Streaming Engine ("Cast My Apps")

Status: **proposed** (validated by Phase-0 Spike S2) · Date: 2026-11-26

## Context

Googlebook's signature feature is **Cast My Apps**: launching individual Android apps in independent, resizable desktop windows with physical keyboard/mouse/audio support while the physical phone stays asleep. We must replicate this faithfully on Windows and Linux for unrooted Google Pixel phones (Android 13–17+) with ≤ 2.0 s startup, ≤ 40 ms Wi-Fi / ≤ 20 ms USB latency, 60 fps sustained, and ≥ 3 concurrent app windows.

## Options Considered

1. **Managed `scrcpy-server` (Apache-2.0) Device Protocol + Native Rust/SDL3 GPU Client (Recommended):**
   - *Pros:* `scrcpy` (Apache-2.0 licensed!) already solved years of subtle Android `DisplayManager` / `SurfaceControl` / `InputManager` / `AudioRecord` / `MediaCodec` compatibility across Android 13–17, including `--new-display`, `--start-app`, dynamic flex display resize, virtual display cleanup, and Opus audio capture. Embedding or pinning the Apache-2.0 `scrcpy-server` JAR (verified by SHA-256) and driving its wire protocol cleanly from our Rust `gbridge-stream` client gives us:
     - Clean Apache-2.0 license compatibility.
     - Full UI/window control (Material 3 title bar, `FLAG_SECURE` detection overlay, notification-click routing, idle-minimize pause, multi-window orchestration).
     - Hardware-accelerated GPU decode (D3D11/DXVA2 on Windows; VA-API/Vulkan Video on Linux) via native SDL3/`wgpu` surfaces.
   - *Cons:* Must track upstream `scrcpy-server` protocol updates across new Android major releases (e.g., Android 17/18).
2. **Spawning external `scrcpy` CLI child processes:**
   - *Pros:* Fastest prototype.
   - *Cons:* Poor UX polish—no custom Material 3 header controls, no clean `FLAG_SECURE` privacy card, brittle window lifecycle tracking, difficult audio mute/volume integration, and clunky multi-window management.
3. **Writing a brand-new Android reflection/hidden-API display server from scratch:**
   - *Pros:* Complete ownership.
   - *Cons:* Enormous maintenance burden duplicating years of hidden-API compatibility work across Android 13–17 without user-visible benefit.

## Decision

Build `gbridge-stream` around the **Apache-2.0 `scrcpy-server` device-side protocol** (pinned release + verified SHA-256 checksum, pushed ephemerally over ADB-over-TLS and removed on exit), paired with our own **Rust native client + GPU video decoder + SDL3 window host** supporting:
- Multi-display per-app windows (`≥ 3` concurrent).
- Dynamic window resize (flex display dimensions & DPI).
- Hardware H.265/H.264/AV1 decode + Opus audio.
- Automatic encode pause when minimized (> 2 s).
- Honest `FLAG_SECURE` overlay detection and physical-phone handoff detection.

## Validation Criteria (Phase-0 Spike S2)

- Cold launch ≤ 2.0 s on Pixel over 5 GHz Wi-Fi.
- Smooth dynamic resize and 60 fps sustained across 3 concurrent windows.
- Verified `FLAG_SECURE` detection on a protected test activity + clean session teardown when app is opened on the phone.

## Consequences

- **Positive:** Googlebook-grade UX and latency without reinventing Android hidden-API reflection; clean Apache-2.0 attribution in `THIRD_PARTY_NOTICES.md`.
- **Negative:** Requires pinning and periodically testing `scrcpy-server` against new Android Developer Previews / Pixel Feature Drops.
