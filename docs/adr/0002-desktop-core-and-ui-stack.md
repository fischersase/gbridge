# ADR 0002: Desktop Core Daemon (Rust) + UI Shell (Tauri v2) + Native GPU Stream Windows

Status: **accepted** (owner decision, 2026-11-26) · Date: 2026-11-26

## Context

`gbridge` is an always-on desktop system utility running continuously in the background on Windows 11 (primary) and Linux (simultaneous):
- It mounts a real-time kernel-backed virtual filesystem (WinFsp / FUSE3) where every Explorer `stat`/`readdir`/`read` syscall hits our code path.
- It multiplexes QUIC/mTLS 1.3 streams, parses mDNS/BLE/Quick Share frames, manages ADB-over-TLS, and decodes 60 fps H.265/H.264/AV1 video + Opus audio with sub-40 ms latency.
- It must stay under **120 MB idle RAM** and **0.5% idle CPU** (NFR-PERF-006) while providing a crisp Material 3 Expressive Phone Hub flyout and onboarding wizard.

## Options Considered

1. **Rust Core Daemon (`gbridge-core`) + Tauri v2 UI + Native GPU Stream Windows (`SDL3` / `wgpu`) (Recommended):**
   - *Pros:* Memory safety + zero GC pauses on VFS syscalls; first-class crates (`winfsp`, `fuser`, `quinn`, `rustls`, `mdns-sd`, `prost`, `wgpu`); ~15–25 MB installer and ~40–80 MB idle RAM (vs. ~250 MB Electron); single binary compiles cleanly for both Windows and Linux; Tauri v2 provides strict CSP/capabilities and Material 3 TypeScript UI using native WebView2 (Win11 built-in) and WebKitGTK (Linux); native GPU windows decode hardware video directly via D3D11/VA-API without DOM/WebView frame copies.
   - *Cons:* WebKitGTK on Linux has minor CSS differences vs. WebView2 on Windows (mitigated by standard CSS + Playwright/UI tests); native video window requires FFmpeg/GStreamer or `ffmpeg-next` + SDL3/wgpu integration.
2. **Electron + Rust Sidecar (closer to `aura`'s shell):**
   - *Pros:* Identical Chromium rendering across Windows/Linux; familiar `electron-builder` NSIS/`.deb`/AppImage pipeline.
   - *Cons:* Ships a ~120 MB Chromium runtime and consumes 180–300 MB RAM idling in the system tray—excessive for an always-on phone-bridge daemon.
3. **Pure Native UI (WinUI 3 + GTK4/libadwaita) or Flutter Desktop:**
   - *Pros:* Maximum native feel (WinUI/GTK).
   - *Cons:* Maintaining two completely separate UI codebases doubles UI maintenance cost; Flutter's Linux/Windows multi-window + tray maturity lags Tauri v2.

## Decision

Adopt a **three-layer desktop architecture**:
1. **`gbridge-core` (Rust daemon + CLI):** Owns all networking, cryptography, pairing, VFS, clipboard, notifications, Quick Share, ADB, and stream orchestration.
2. **`desktop-ui` (Tauri v2 + React + Vite + TypeScript + Material 3 Expressive, managed with `npm`):** Renders the Phone Hub tray flyout, App Drawer, Onboarding Wizard, Settings, and Doctor diagnostics. Uses strict `package-lock.json` (`npm ci --ignore-scripts`) and talks to `gbridge-core` over authenticated local IPC.
3. **Native Stream Windows (`gbridge-stream` via SDL3 / hardware D3D11 & VA-API decode):** Spawned for each streamed Android app window so video/audio/input bypasses WebView completely for minimal latency.

## Validation Criteria (M0)

- Verify clean cross-platform build in GitHub Actions (`windows-latest` + `ubuntu-24.04`) producing both NSIS and `.deb` artifacts.
- Measure idle RSS of `gbridge-core` + Tauri tray shell (< 120 MB target).

## Consequences

- **Positive:** Blazing-fast VFS syscalls, ultra-low idle RAM, single Rust codebase across Windows and Linux, and zero-copy hardware video rendering.
- **Negative:** Requires Rust toolchain + Node.js (UI) + Gradle/Kotlin (Android) in CI (standard for multi-platform systems projects).
