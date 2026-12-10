# gbridge

> **Googlebook-grade Android (Google Pixel) integration for Windows and Linux — seamless, fast, and 100% local.**

`gbridge` brings the deep smartphone-to-laptop continuity of Googlebooks (2026) and ChromeOS Phone Hub to **Windows 11** and **Linux**, while adding a real-time OS-native **Virtual Phone Drive** and an always-on **Universal Clipboard**—with zero cloud servers, zero accounts, and zero telemetry.

> **Project Status:** **Milestone 0 — Planning, Research & Specification.**
> No application code has been written yet. All product goals, requirements, architecture decisions, security threat models, and testing/release plans are documented below for review before Phase-0 spikes and M1 implementation begin.

---

## Core Capabilities (Planned for v1.0)

| Capability | Experience |
|---|---|
| **Cast My Apps (Per-App Streaming)** | Launch installed Android apps from your desktop in independent, resizable, GPU-accelerated windows (60 fps, H.265/Opus audio, full keyboard/mouse/scroll) while your phone stays asleep in your pocket. |
| **Real-Time Virtual Phone Drive** | Your phone mounts automatically as **"Google Pixel"** (`P:\` in Windows File Explorer via WinFsp; `~/Google Pixel` on Linux via FUSE3). Open, stream, edit, save, and drag-and-drop phone files in real time from any desktop program. |
| **Universal Clipboard** | Copy text, links, or screenshots on your Pixel and press `Ctrl+V` on Windows/Linux immediately (and vice versa). Automatically protects password-manager entries (`EXTRA_IS_SENSITIVE`). |
| **Unified 2-Way Notifications & 2FA Copy** | Native Windows Toast and Linux Freedesktop notifications with inline messaging replies, bidirectional dismissal, click-to-stream app launch, and 1-click 2FA/OTP code copy. |
| **Phone Hub Controls & Continue On** | Live battery %, cellular/Wi-Fi status, Locate/Ring Phone (overrides silent), 2-way Do Not Disturb sync, Recent Photos strip, and Continue On task handoff. |
| **Quick Share Interoperability** | Built-in peer-to-peer Quick Share protocol receiver & sender on Linux and Windows (coexisting cleanly with Google's official Windows Quick Share). |
| **100% Local & End-to-End Encrypted** | Mutual TLS 1.3 over QUIC with QR + 6-digit SAS pairing, hardware/OS keyring storage, zero cloud relays, zero telemetry, and honest respect for Android `FLAG_SECURE`. |

---

## Documentation Map

### Research & Product
- [Googlebook & ChromeOS Parity Research](docs/research/googlebook-parity.md) — Complete baseline of 2026 Googlebook features, existing Windows/Linux gaps, and unrooted Android OS constraints
- [Product Vision](docs/product/vision.md) — Problem statement, vision, measurable goals (`G1`–`G8`), non-goals, and product principles
- [Stakeholder Analysis](docs/product/stakeholders.md) — Personas (`P1`–`P5`), stakeholder register, and conflict resolutions
- [Needs Analysis](docs/product/needs.md) — Prioritized needs (`N-01`–`N-63`) with Kano & MoSCoW classification

### Requirements, Specification & Roadmap
- [System Requirements](docs/requirements/system-requirements.md) — Complete traceable `FR-*` and `NFR-*` catalog with objective acceptance criteria
- [Core Specification](docs/specs/core-specification.md) — Progressive Capability Model, wire protocol, Virtual Drive, App Streaming, Clipboard, Quick Share, and Onboarding specs
- [Roadmap](docs/specs/roadmap.md) — Phased Milestones `M0`–`M6` (Windows-first, Linux-simultaneous) with strict exit gates

### Architecture & Decisions
- [System Context (C4 Level 1)](docs/architecture/context.md) — System boundaries, external interfaces, and trust boundaries
- [Architecture Overview (C4 Levels 2/3)](docs/architecture/overview.md) — Containers, planned repository layout, sequence diagrams, and data locations
- [Architecture Decision Records (ADRs)](docs/adr/README.md) — ADRs `0001`–`0006` (Hybrid Android model, Rust + Tauri stack, WinFsp/FUSE3 VFS, Per-App Streaming, Universal Clipboard, Quick Share)

### Security, Privacy & Engineering Standards
- [Threat Model](docs/security/threat-model.md) — STRIDE analysis across trust boundaries `B1`–`B7` and derived `NFR-SEC-*`
- [Privacy Documentation](docs/security/privacy.md) — Zero-cloud guarantee, data inventory, consent defaults, and derived `NFR-PRIV-*`
- [Working Agreement](docs/engineering/working-agreement.md) — Definition of Ready, Definition of Done, PR & review rules
- [Testing & Verification Strategy](docs/engineering/testing-strategy.md) — 7-layer test pyramid, CI gates, and HIL Pixel benchmarks
- [Release & Deployment Architecture](docs/RELEASING.md) — Automated CI/CD, Windows NSIS, Linux `.deb`/APT repo, Android APK, and SLSA provenance attestations

---

## Trademark Notice

*Google, Googlebook, Pixel, Android, ChromeOS, Quick Share, Windows, and Linux are trademarks of their respective owners. `gbridge` is an independent project and is not affiliated with, endorsed by, or sponsored by Google LLC or Microsoft Corporation.*

## License

[MIT License](LICENSE)
