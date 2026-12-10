# Architecture Decision Records (ADRs)

Each architectural decision lives in its own file: **Context**, **Options Considered**, **Decision**, **Validation / Spike Criteria**, and **Consequences**.

During Milestone 0 (Planning & Specification), ADRs carry status `proposed` (or `accepted` where decided directly with the project owner) and are finalized with empirical data from Phase-0 spikes (`spikes/`) before production implementation begins.

| No. | Decision | Status | Related Requirements |
|---|---|---|---|
| [0001](0001-hybrid-android-integration.md) | Hybrid Android integration: Kotlin Companion App (Base Mode) + one-time Wireless ADB-over-TLS pairing (Enhanced Mode) | accepted | FR-PAIR-003, FR-STREAM-*, FR-CLIP-* |
| [0002](0002-desktop-core-and-ui-stack.md) | Shared Rust core daemon (`gbridge-core`) + Tauri v2 (React/Vite/TS) Material 3 UI + native GPU stream windows | accepted | NFR-PERF-006, NFR-PLAT-001/002 |
| [0003](0003-virtual-drive-architecture.md) | Real-time Virtual Phone Drive via WinFsp (Windows) and FUSE3 (Linux) over multiplexed QUIC/mTLS | proposed | FR-VFS-001..006, NFR-PERF-003/004 |
| [0004](0004-per-app-streaming-engine.md) | Per-App Virtual Display streaming via managed `scrcpy-server` (Apache-2.0) protocol + hardware GPU decode | proposed | FR-STREAM-001..008, NFR-PERF-001/002 |
| [0005](0005-universal-clipboard-sync.md) | Universal 24/7 Clipboard sync via Enhanced Mode shell observer + Base Mode fallback + `EXTRA_IS_SENSITIVE` guard | proposed | FR-CLIP-001..006, NFR-PRIV-002 |
| [0006](0006-quick-share-protocol-interop.md) | Clean-room Rust Quick Share engine (MIT/Apache-2.0) with Windows coexistence detection | proposed | FR-QSHARE-001..003 |
