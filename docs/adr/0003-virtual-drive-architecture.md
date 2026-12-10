# ADR 0003: Real-Time Virtual Phone Drive (WinFsp on Windows, FUSE3 on Linux)

Status: **proposed — revised after Spike S1 Linux validation** (pending Windows 11 WinFsp run) · Date: 2026-11-26 · Updated: 2026-11-27

## Context

Users must see their Google Pixel as a real drive (`Google Pixel` / `P:\` in Windows File Explorer and `~/Google Pixel` in Linux file managers) and be able to open, seek, edit, save, and drag-and-drop files in real time from **any** desktop application (Office, VLC, VS Code, Photoshop, shell tools) without cables or cloud sync.

## Options Considered

1. **Windows: WinFsp + Linux: FUSE3 over `gbridge` QUIC/mTLS File RPC (Recommended):**
   - *Pros:*
     - **WinFsp** is battle-tested in Cryptomator, Rclone, and SSHFS-Win; ships a Microsoft-signed kernel driver; provides a true Win32 drive letter (`P:\`) compatible with 100% of desktop apps, previews, thumbnails, and CLI tools; upstream WinFsp provides an official **FLOSS License Exception** explicitly allowing MIT-licensed open-source applications to bind `winfsp-x64.dll` directly.
     - **FUSE3** (`fuser 0.19+`, MIT) mounts natively over `/dev/fuse` + `fusermount3` in **pure Rust** (zero `libfuse3-dev` build dependency and zero `libfuse3.so` runtime dependency) and exposes a genuine POSIX filesystem at `~/Google Pixel` that works identically in Nautilus, Dolphin, VS Code, and terminal.
     - Both adapters sit on top of **one shared Rust `gbridge-vfs` engine** (batched `ReadDir` / `FUSE_DO_READDIRPLUS` metadata hydration, LRU inode/dentry cache, push invalidation from Android `FileObserver`, 512 KiB–1 MiB aligned range reads with 4-block read-ahead, strict RPC deadlines with shared disconnect cancellation broadcast).
   - *Cons:*
     - Windows NSIS installer must bundle/invoke the signed WinFsp MSI (~2 MB, silent `/qn`) if not already installed.
     - The third-party `winfsp` crate (`SnowflakePowered/winfsp-rs`, `0.13.x`) is strictly **GPL-3.0** without a FLOSS exception and **must not** be linked into MIT-licensed `gbridge`. Instead, `gbridge-vfs-win` will use a minimal, MIT-licensed dynamic FFI crate (`LoadLibraryW` + `FSP_FILE_SYSTEM_INTERFACE`) directly against `winfsp-x64.dll` under upstream WinFsp's FLOSS License Exception (matching Rclone/`cgofuse` and Cryptomator/`jfuse`).
2. **Windows Cloud Files API (`CfApi` / CloudFilter):**
   - *Pros:* Native OneDrive-style Explorer cloud-status icons, no separate driver install.
   - *Cons:* Designed for asynchronous cloud-sync folders that hydrate full files onto local SSD rather than live random-access remote drives; complex Win32 COM registration; poor fit for streaming a 4 GB phone video without copying it to `C:\`.
3. **WebDAV / SMB Server on Phone:**
   - *Pros:* Zero desktop driver.
   - *Cons:* Microsoft **deprecated the Windows WebDAV WebClient** (Windows 11 25H2 blocks previews and throws Internet Zone warnings); SMB over unprivileged Android ports (non-445) is blocked by Windows' native SMB client without ugly loopback port-forwarding hacks; poor push-invalidation and hanging Explorer threads on disconnect.
4. **Windows Shell Namespace Extension / MTP:**
   - *Pros:* Built into Windows.
   - *Cons:* No drive letter; legacy apps, CLI tools, and editors cannot open files directly; notoriously flaky and single-threaded.

## Decision

Implement a single cross-platform **`gbridge-vfs` engine** in Rust backed by:
- **Windows:** **WinFsp** (bundled silently in `gbridge-Setup.exe`) bound via a minimal **MIT-licensed dynamic FFI crate** loading `winfsp-x64.dll` (`FSP_FILE_SYSTEM_INTERFACE`) under upstream WinFsp's official FLOSS License Exception (no GPL-3.0 `winfsp-rs` dependency), mounting a dedicated drive letter (default `P:\`, configurable) labeled with the paired device name.
- **Linux:** Pure-Rust **FUSE3** (`fuser 0.19+`, MIT, `/dev/fuse` + `fusermount3`, zero `libfuse3-dev`) with multi-threaded workers (`clone_fd = true`) and `FUSE_DO_READDIRPLUS`, mounting at `~/Google Pixel` with automatic GTK/KDE sidebar bookmark registration.
- **Shared VFS invariants:** Batched `ReadDir` responses hydrating both attribute and lookup LRU caches in a single round-trip, aligned 512 KiB–1 MiB chunked reads with 4-block sequential read-ahead, and per-RPC deadlines (`≤ 2 s` metadata) paired with an atomic disconnect flag + broadcast notifier so every in-flight OS thread aborts cleanly without hanging Explorer/Nautilus.
- **Android side:** A sandboxed, high-throughput **File Server** inside the Kotlin Companion App using `MANAGE_EXTERNAL_STORAGE` + `FileObserver`/`ContentObserver` push invalidation + `MediaScannerConnection` updates, speaking Protobuf RPC over dedicated multiplexed QUIC streams.

## Validation Criteria & Empirical Spike S1 Evidence

See [spikes/s1-vfs/REPORT.md](../../spikes/s1-vfs/REPORT.md) for full methodology and raw outputs:

- **500-file `DCIM/Camera` directory listing ≤ 150 ms (≤ 20 ms cached):** **PASS on Linux FUSE3** — `6.21 ms` cold / `1.45 ms` cached (loopback) and `29.23 ms` cold / `1.56 ms` cached (`3 ms` simulated Wi-Fi 6 RTT; `34.08 ms` for 1,000 files; `1` `ReadDir` RPC / `0` `GetAttr` RPCs).
- **Sequential Wi-Fi 6 read ≥ 40 MB/s; 200 MiB MP4 random seek < 500 ms:** **PASS on Linux FUSE3** — `471.54 MB/s` loopback (`8.80 ms` max seek) and `50.23 MB/s` at `3 ms` simulated Wi-Fi 6 RTT (`125.69 ms` max seek across 20 random 256 KiB seeks, 100% byte integrity).
- **Abrupt Airplane Mode causes 0 freezes > 3 s and unmounts cleanly (20 runs):** **PASS on Linux FUSE3** — `0 / 20` freezes across bidirectional UDP blackhole runs (`1800.3–1801.8 ms` error return latency, `≤ 12.9 ms` clean unmount).
- **Remaining before `accepted`:** Execute matching WinFsp benchmark on a Windows 11 host using the MIT dynamic FFI binding (`#2`).

## Consequences

- **Positive:** Real drive letter on Windows and real POSIX mount on Linux; identical caching, security sandboxing, and timeout logic shared across OSes; works with every desktop application on earth.
- **Negative:** Windows installation requires one-time UAC elevation if WinFsp is not yet installed on the machine (standard for Cryptomator/Rclone/Dokan apps).
