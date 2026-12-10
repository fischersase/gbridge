# Phase-0 Technical Spikes

This directory holds throwaway validation prototypes for Milestone 0 (`M0: Foundation & Spikes`).
Each spike validates an open Architecture Decision Record (`ADR-0003` through `ADR-0006`) before production implementation begins in `M1`–`M5`.

| Spike | Directory | Validates | Issue | Target Exit Criteria |
|---|---|---|---|---|
| **S1** | `spikes/s1-vfs/` | [ADR-0003](../docs/adr/0003-virtual-drive-architecture.md) | #2 | 500-file listing <= 150 ms; >= 40 MB/s Wi-Fi 6; 0 Explorer/Nautilus freezes across 20 abrupt disconnects |
| **S2** | `spikes/s2-stream/` | [ADR-0004](../docs/adr/0004-per-app-streaming-engine.md) | #3 | Cold launch <= 2.0 s; 3 concurrent apps @ 60 fps + flex resize + Opus audio; `FLAG_SECURE` detection |
| **S3** | `spikes/s3-clipboard/` | [ADR-0005](../docs/adr/0005-universal-clipboard-sync.md) | #4 | <= 300 ms p95; 0 echo loops; 100% `EXTRA_IS_SENSITIVE` suppression; <= 1.5% 8 h idle battery |
| **S4** | `spikes/s4-qshare/` | [ADR-0006](../docs/adr/0006-quick-share-protocol-interop.md) | #5 | Bidirectional transfer with stock Pixel (Linux & Windows); coexistence check with official Windows Quick Share |

## Required Output per Spike

Every completed spike must commit a `REPORT.md` inside its directory containing:
1. Test environment (OS versions, Pixel model, Android version, network/USB setup).
2. Raw measured benchmarks against the ADR validation criteria.
3. Edge cases or platform quirks discovered.
4. Go / revise / no-go recommendation for the corresponding ADR.
