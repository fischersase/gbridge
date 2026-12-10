# Spike S1 Report: Real-Time Virtual Phone Drive (`ADR-0003`)

- **Date:** 2026-11-26
- **Issue:** #2 (`spike(vfs): S1 — validate WinFsp + FUSE3 latency, 4K seek, and disconnect stability`)
- **Validates:** [ADR-0003](../../docs/adr/0003-virtual-drive-architecture.md)
- **Status:** Linux FUSE3 validation **PASS (all gates green)** · Windows 11 WinFsp validation **pending Windows host** (critical `winfsp-rs` GPL-3.0 license finding discovered below — requires ADR-0003 revision before M2)

---

## 1. Test Environment

| Component | Value |
|---|---|
| **OS / Kernel** | Ubuntu 24.04.5 LTS (`Linux 7.0.0-38-generic x86_64`) |
| **CPU / RAM** | AMD Ryzen 9 7900 (12-Core / 24-Thread), 93 GiB RAM |
| **Rust Toolchain** | `rustc 1.100.0` / `cargo 1.100.0` (release profile) |
| **FUSE Stack** | `fuser 0.19.0` (MIT, pure-Rust `/dev/fuse` + `fusermount3 3.14.0`, zero `libfuse3-dev`) |
| **Transport Stack** | `quinn 0.11.12` + `rustls 0.23.46` (`ring`) + `rcgen 0.14.10` (ephemeral Ed25519 mTLS 1.3) |
| **Network Profiles** | Raw loopback (`0 ms` RTT) and FIFO-delayed `UdpFaultProxy` (`3 ms` RTT, simulating Wi-Fi 6 LAN + silent bidirectional UDP blackhole for Airplane Mode) |
| **Windows 11 Host** | *Not available on this Linux workstation — Windows WinFsp benchmark remains to be executed on Windows 11 after replacing the GPL-3.0 `winfsp` crate (see Section 3 & 4).* |

---

## 2. Raw Measured Benchmarks (Linux FUSE3)

Command executed: `cd spikes/s1-vfs && cargo run --release -- benchmark`

### Security & Transport Sanity Check

- **mTLS unpaired rogue peer rejection:** **PASS** (server `WebPkiClientVerifier` rejected untrusted client certificate; zero application RPCs served).
- **Path-traversal component guard (`NFR-SEC-004`):** **PASS** (unit-tested in `server::tests::blocks_path_traversal_components`).

### AC1 & AC2: Directory Listing, Sequential Read, and 200 MiB Random-Access Seek

| Profile | Simulated RTT | Photos in `DCIM/Camera` | Cold Listing (`ls -la`) | Server RPCs (`ReadDir` / `GetAttr`) | Warm Listing (cached) | 200 MiB Seq Read | 200 MiB Seek (20× 256 KiB: min / p50 / p95 / max) | Byte Integrity |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `loopback-500-photos` | 0 ms | 500 | **6.21 ms** | 1 / 0 | **1.45 ms** | **471.54 MB/s** (`0.424 s`) | 1.90 / 5.53 / 8.03 / **8.80 ms** | OK |
| `wifi6-3ms-rtt-500-photos` | 3 ms | 500 | **29.23 ms** | 1 / 0 | **1.56 ms** | **50.23 MB/s** (`3.982 s`) | 13.53 / 63.16 / 118.53 / **125.69 ms** | OK |
| `wifi6-3ms-rtt-1000-photos` | 3 ms | 1,000 | **34.08 ms** | 1 / 0 | **2.51 ms** | **43.59 MB/s** (`4.588 s`) | 11.41 / 59.63 / 94.53 / **97.40 ms** | OK |
| **ADR-0003 / Issue #2 Target** | — | 500–1,000 | **≤ 150 ms** | — | **≤ 20 ms** | **≥ 40 MB/s** | **< 500 ms** | 100% |
| **Linux FUSE3 Verdict** | — | — | **PASS** | — | **PASS** | **PASS** | **PASS** | **PASS** |

*Note on Wi-Fi 6 throughput:* Loopback measured **471.54 MB/s** through live FUSE3 + QUIC/mTLS, confirming nearly **4× headroom** above the M5 USB 3 throughput goal (`≥ 120 MB/s`). In the `3 ms` RTT profile, throughput (`43.6–50.2 MB/s`) is conservatively lower-bounded by per-datagram userspace cloning in `UdpFaultProxy` (no kernel UDP GSO/GRO); real Wi-Fi 6 hardware with UDP GSO will perform higher.

### AC3: Abrupt Airplane-Mode Disconnect Stability (20 Consecutive Runs)

Each run mounted a fresh FUSE3 drive over `3 ms` RTT, triggered a **true bidirectional UDP blackhole** (packets silently dropped, zero `CONNECTION_CLOSE` frames), and concurrently executed both a `File::read` on the 200 MiB video and a full `read_dir` + `metadata` scan of `DCIM/Camera` (simulating active VLC + Nautilus usage).

| Metric | Measured (20 runs) | Target | Verdict |
|---|---:|---:|---|
| Error return latency (`min` / `p50` / `p95` / `max`) | 1800.3 / 1801.4 / 1801.8 / **1801.8 ms** | ≤ 3,000 ms | **PASS** |
| Freezes / hangs `> 3 s` | **0 / 20** | 0 | **PASS** |
| Runs where all active POSIX callers errored cleanly (`ENOTCONN`/`ETIMEDOUT`) | **20 / 20 (`true`)** | 20 / 20 | **PASS** |
| Clean unmount duration (`max`) | **12.9 ms** | Clean unmount | **PASS** |

---

## 3. Edge Cases & Platform Quirks Discovered

1. **CRITICAL LICENSE FINDING — `winfsp` crate (`SnowflakePowered/winfsp-rs`) is `GPL-3.0`:**
   - `cargo info winfsp` (`0.13.2+winfsp-2.1`) reports `license: GPL-3.0` with no MIT or FLOSS license exception.
   - `gbridge` is licensed under **MIT** ([LICENSE](../../LICENSE)) and enforces permissive-only dependencies in [core/deny.toml](../../core/deny.toml). Linking `winfsp-rs` directly into `gbridge-core` would violate `gbridge`'s MIT license and fail `cargo-deny`.
   - **Resolution path:** Upstream **WinFsp** itself (`winfsp/winfsp`) ships with an official **FLOSS License Exception** explicitly permitting MIT-licensed open-source applications to bind directly to `winfsp-x64.dll` (the same legal mechanism used by Rclone/`cgofuse` and Cryptomator/`jfuse`). `gbridge` should bind WinFsp via a minimal, MIT-licensed dynamic FFI crate (`gbridge-winfsp-ffi`, `LoadLibraryW` + `FSP_FILE_SYSTEM_INTERFACE`) rather than depending on the GPL-3.0 `winfsp` crate.
2. **Pure-Rust FUSE3 eliminates `libfuse3-dev` on Linux:**
   - `fuser 0.19.0` (MIT) defaults to pure-Rust `/dev/fuse` + `fusermount3` without `libfuse3-dev` at build time or `libfuse3.so` at runtime. This simplifies Linux CI, `.deb`, and AppImage packaging in M6.
3. **Batched `ReadDir` + `FUSE_DO_READDIRPLUS` is mandatory for LAN listing latency:**
   - Without returning full `FileMeta` inside `ReadDir` and hydrating both `attr_cache` and `lookup_cache` (plus enabling `InitFlags::FUSE_DO_READDIRPLUS`), a 500-photo directory listing over `3 ms` Wi-Fi 6 RTT would require ~500 sequential `GetAttr` round-trips (~1,500 ms — 10× over the 150 ms budget). With single-RPC hydration, server RPCs dropped to `ReadDir = 1, GetAttr = 0` and cold listing took **29.23 ms** (500 photos) / **34.08 ms** (1,000 photos).
4. **QUIC/TLS 1.3 1-RTT client-cert rejection timing (relevant for M1):**
   - In `quinn` + `rustls` TLS 1.3, `endpoint.connect().await` resolves on the client as soon as the client verifies the server cert and sends its `Certificate` + `Finished` flight—before the server's post-client-cert TLS alert arrives. M1's handshake must always complete a control-channel `Hello` exchange before marking a peer `Connected`.
5. **Deterministic disconnect failover requires shared cancellation broadcast:**
   - Pairing strict per-RPC timeouts (`1.8 s` metadata / `2.0 s` data) with an atomic `disconnected` flag + `tokio::sync::Notify::notify_waiters()` ensures the first timed-out RPC immediately aborts *all* concurrent in-flight FUSE worker threads (`max 1801.8 ms` across 20 blackhole runs) and lets `BackgroundSession` unmount cleanly in `<= 12.9 ms` without leaving dangling kernel mounts.

---

## 4. Recommendation for `ADR-0003`

**Verdict: GO WITH REVISION (`revise` before promoting to `accepted`)**

1. **Linux FUSE3 + QUIC/mTLS architecture (`gbridge-vfs`):** **Confirmed GO.** All Linux quantitative targets (`AC1`, `AC2`, `AC3`) passed with large margins (`6.2–29.2 ms` cold listing, `50.2–471.5 MB/s` sequential read, `8.8–125.7 ms` 200 MiB seek, `0 / 20` freezes on abrupt Airplane-Mode UDP blackhole).
2. **Required `ADR-0003` revision before `accepted`:**
   - Update `ADR-0003` to replace the GPL-3.0 `winfsp` Rust crate with a minimal MIT-licensed dynamic FFI wrapper around WinFsp's native `winfsp-x64.dll` C ABI under upstream WinFsp's official **FLOSS License Exception**.
   - Record pure-Rust `fuser` (no `libfuse3-dev` C dependency) + mandatory batched `ReadDir` / `FUSE_DO_READDIRPLUS` hydration + shared RPC cancellation broadcast as architectural invariants of `gbridge-vfs`.
3. **Remaining pre-M2 verification:**
   - Execute the matching WinFsp benchmark on a **Windows 11** machine (with Explorer browsing + VLC 200 MiB seek + 20 abrupt disconnects) using the MIT dynamic WinFsp FFI wrapper before closing Issue #2 and promoting `ADR-0003` to `accepted` in Issue #6.
