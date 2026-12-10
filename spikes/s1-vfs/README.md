# Spike S1: Real-Time Virtual Phone Drive (`ADR-0003`)

Throwaway Phase-0 validation prototype for [Issue #2](https://github.com/fischersase/gbridge/issues/2) and [ADR-0003](../../docs/adr/0003-virtual-drive-architecture.md).

## What This Prototype Validates

- **Transport:** Mutual-TLS 1.3 QUIC (`quinn` + `rustls` + ephemeral Ed25519 certs via `rcgen`), rejecting unpaired peers.
- **VFS Engine:** Shared LRU inode/dentry/dir cache hydrated in a single batched `ReadDir` RPC, 512 KiB aligned chunk cache with 4-block sequential read-ahead and in-flight coalescing, strict per-RPC deadlines (`<= 2.0 s`), and immediate disconnect cancellation.
- **Linux Adapter:** Pure-Rust FUSE3 via `fuser 0.19` (`/dev/fuse` + `fusermount3`, zero `libfuse3-dev` C dependency), multi-threaded workers (`clone_fd = true`), and `FUSE_DO_READDIRPLUS`.
- **Fault Injection:** Loopback UDP proxy (`UdpFaultProxy`) supporting FIFO Wi-Fi 6 RTT injection (`3 ms`) and true Airplane-Mode packet blackholing (silent bidirectional UDP drop with zero `CONNECTION_CLOSE` frames).

## Running Locally (Linux)

Prerequisites: `fuse3` (`fusermount3` + `/dev/fuse`, pre-installed on Ubuntu/Debian) and Rust `1.88+`.

```bash
cd spikes/s1-vfs
cargo test
cargo run --release -- benchmark
```

Optional flags:
- `--json`: emit machine-readable JSON metrics.
- `--disconnect-runs N`: override the default 20 abrupt disconnect iterations.

## Results & Windows WinFsp Notes

See [REPORT.md](REPORT.md) for measured Linux FUSE3 numbers, the critical `winfsp-rs` GPL-3.0 licensing finding, and the `ADR-0003` recommendation.
