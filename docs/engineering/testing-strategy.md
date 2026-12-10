# Testing & verification strategy

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26
Related: [system-requirements.md](../requirements/system-requirements.md) · [working-agreement.md](working-agreement.md) · [RELEASING.md](../RELEASING.md)

`gbridge` spans three operating systems (Windows 11, Linux, Android), kernel-facing virtual filesystems (WinFsp, FUSE3), real-time video/audio streaming, and cryptographic LAN protocols. Relying on manual checks would guarantee regressions. We enforce a **7-layer test pyramid** modeled on Google's testing rigor and `aura`'s cross-platform CI/installer verification discipline.

---

## 1. Test Pyramid

| Layer | Scope | Runs Where | Gate |
|---|---|---|---|
| **L1. Static Analysis & Supply Chain** | `cargo fmt`, `cargo clippy -D warnings`, `cargo-audit`/`cargo-deny`, `tsc --noEmit`, ESLint, Prettier, Kotlin `ktlint`/Detekt, `shellcheck`, `actionlint`, `zizmor`, CodeQL, `gitleaks`, i18n key check | Every PR (`lint.yml`, `codeql.yml`, `secret-scan.yml`) | Required to merge |
| **L2. Unit Tests** | Pure logic in `gbridge-crypto` (SPAKE2, SAS, Ed25519 pinning), `gbridge-vfs` (LRU cache, path sandbox, timeout state machine), `gbridge-clip` (anti-loop, sensitivity filter), `gbridge-notif` (2FA/OTP regex), `gbridge-qshare` (UKEY2 & filename sanitizer), Android ViewModels & FileServer path jail | Every PR (`ci.yml`: Linux, Windows, Android) | Required to merge |
| **L3. Property & Fuzz Tests** | Fuzzing Protobuf decoders, VFS path canonicalizer, Quick Share packet & filename parser, thumbnail image decoder (`cargo-fuzz` / `proptest`) | Nightly + targeted deterministic corpus on every PR | Required (corpus) / Nightly (deep fuzz) |
| **L4. Cross-Process & Driver Contract Tests** | Real QUIC/mTLS loopback peer tests; **real WinFsp mount tests on `windows-latest`**; **real FUSE3 mount tests on `ubuntu-24.04`** (listing, read/write/seek, rename, delete, abrupt peer drop with ≤ 3 s error return); IPC Named Pipe DACL / Unix `SO_PEERCRED` checks | Every PR (`ci.yml`: Linux & Windows) | Required to merge |
| **L5. Android Emulator (AVD) Integration** | Headless Android 15/16 AVD running Companion APK + ADB-over-TLS + `scrcpy-server` virtual display launch + notification listener + clipboard bridge against `gbridge-core` | PRs touching `android/` or `gbridge-stream` + Nightly | Required on relevant PRs |
| **L6. Packaging, Installer & Upgrade Smoke Tests** | **Windows (`windows-build.yml` + `installer-upgrade.yml`):** Silent `/S` install of `gbridge-Setup.exe` (incl. WinFsp check), upgrade from previous release, `gbridge doctor --json`, UI smoke test via DevTools/WebView2, clean uninstall. **Linux (`linux-package.yml`):** Minimal `ubuntu:22.04`, `ubuntu:24.04`, `debian:13` containers with `--no-install-recommends`, `ldd` zero missing libs, `lintian --fail-on error`, `gbridge --selftest`, `apt purge` clean removal. | PRs touching packaging/core/UI + every Release | Required before release |
| **L7. Hardware-in-the-Loop (HIL) Pixel E2E & Soak Benchmarks** | Real Google Pixel (stock Android 15–17) over 5 GHz Wi-Fi & USB: QR+SAS pairing, 500-photo Explorer/Nautilus browse, VLC 4K seek, 20× Airplane-Mode disconnect freeze check, 100× clipboard loop/sensitivity test, 3× concurrent app streams (2 h soak), `FLAG_SECURE` test app, 20× sleep/wake reconnect, 8 h `dumpsys batterystats` battery test, Quick Share interop, Offline-LAN zero-internet privacy test | Pre-milestone exit gate & pre-release checklist (local HIL harness) | Required for milestone & release sign-off |

---

## 2. Quantitative Release Gates (SLOs)

No release (`vX.Y.Z`) ships unless all benchmarks meet their requirement targets:

| Metric | Requirement | Release Gate |
|---|---|---|
| App Stream cold start | NFR-PERF-001 | ≤ 2.0 s (Wi-Fi) / ≤ 1.2 s (USB) |
| App Stream latency (motion-to-photon) | NFR-PERF-002 | ≤ 40 ms (5 GHz Wi-Fi) / ≤ 20 ms (USB) |
| VFS 500-file directory list | NFR-PERF-003 | ≤ 150 ms cold / ≤ 20 ms cached |
| VFS sequential throughput | NFR-PERF-004 | ≥ 40 MB/s (Wi-Fi 6) / ≥ 120 MB/s (USB 3) |
| Clipboard sync latency | NFR-PERF-005 | ≤ 300 ms p95 (text ≤ 10 KB) |
| Desktop idle RSS / CPU | NFR-PERF-006 | ≤ 120 MB RAM / ≤ 0.5% CPU |
| Android Companion 8 h idle battery | NFR-PERF-007 | ≤ 1.5% (`dumpsys batterystats`) |
| Reconnect after sleep/wake | NFR-REL-001 | ≤ 3.0 s p95, ≥ 99% over 20 cycles |
| Explorer / Nautilus hang on abrupt disconnect | NFR-REL-002 | 0 hangs (> 3 s) across 20 runs |
| Security & Privacy invariants | NFR-SEC-001..008, NFR-PRIV-001..005 | 0 failures (unpaired cert drop, traversal escape, sensitive clipboard leak, telemetry check) |

---

## 3. Deterministic Test Fixtures & Fakes

Matching `aura`'s `testing/` design, `gbridge-core` will include a dedicated `gbridge-testkit` crate providing:
- **Fake Android Companion Peer:** Speaks real QUIC/mTLS and Protobuf VFS/Clipboard/Notification channels over loopback with injectable faults (packet drop, 5 s latency spike, sudden disconnect, malformed filenames, `EXTRA_IS_SENSITIVE=true` clips).
- **Fake ADB / Virtual Display Server:** Simulates device attach/detach, Wireless Debugging port rotation, and `FLAG_SECURE` state transitions for fast deterministic CI tests without hardware.
- **Test-Only Sensitive Android App (`android-test-app`):** Small test APK with a `FLAG_SECURE` activity and a sensitive-clipboard button for repeatable HIL verification.
