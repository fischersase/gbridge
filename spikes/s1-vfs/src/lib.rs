//! Phase-0 Spike S1 (`ADR-0003`): QUIC/mTLS-backed Virtual Phone Drive prototype.
//!
//! Validates directory listing latency, sequential throughput, random-access 4K video seek,
//! and abrupt Airplane-Mode disconnect stability across Linux FUSE3.

pub mod benchmark;
pub mod engine;
#[cfg(target_os = "linux")]
pub mod fuse_adapter;
pub mod protocol;
pub mod server;
pub mod transport;
