# Third-Party Open-Source Notices

`gbridge` is licensed under the MIT License (see `LICENSE`). This document lists the primary third-party open-source components and runtime interfaces used by `gbridge`. Full transitive dependency license compliance is continuously enforced in CI via `cargo-deny` (`core/deny.toml`) and `npm audit`.

## Rust Core (`core/`)
- **Quinn** (`quinn`, Apache-2.0 OR MIT) — QUIC transport implementation.
- **Rustls** (`rustls`, Apache-2.0 OR ISC OR MIT) — TLS 1.3 mTLS engine.
- **ring** (`ring`, ISC / OpenSSL / BoringSSL-derived permissive licenses) — Ed25519, X25519, HKDF-SHA256, AES-256-GCM cryptography.
- **Prost & Protox** (`prost`, `protox`, Apache-2.0 / MIT) — Pure-Rust Protobuf compilation and wire framing.
- **Tokio** (`tokio`, MIT) — Async runtime and OS-native local IPC primitives.
- **Serde & Serde JSON** (`serde`, `serde_json`, MIT OR Apache-2.0) — Typed IPC serialization.
- **Zeroize** (`zeroize`, Apache-2.0 OR MIT) — Zeroization of sensitive cryptographic key material on drop.
- **mDNS-SD** (`mdns-sd`, MIT OR Apache-2.0) — Local-network zero-PII mDNS service discovery.

## Windows Virtual Drive Runtime Interface (`gbridge-vfs-win`)
- **WinFsp** (`https://winfsp.dev`, GPLv3 with FLOSS License Exception; dynamic runtime DLL loading via clean-room MIT FFI bindings in `gbridge-vfs-win`, with zero GPL code statically linked into `gbridge`).

## Android Streaming Helper (`gbridge-stream`)
- **scrcpy-server** (`https://github.com/Genymobile/scrcpy`, Apache-2.0) — Pinned, SHA-256-verified ephemeral virtual display helper launched strictly over authenticated ADB-over-TLS.

## Desktop UI (`desktop-ui/`)
- **React & React DOM** (MIT)
- **Vite & Vitest** (MIT)
- **Tauri v2** (MIT OR Apache-2.0)

## Android Companion (`android/`)
- **AndroidX & Jetpack Compose / Material 3** (Apache-2.0)
- **Kotlin Standard Library & Coroutines** (Apache-2.0)
- **Bouncy Castle Provider** (`org.bouncycastle:bcprov-jdk18on`, MIT-style Bouncy Castle License) — RFC 8032 Ed25519 and RFC 7748 X25519 cryptography on Android.
