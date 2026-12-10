# ADR 0006: Clean-Room Rust Quick Share Protocol Interop

Status: **proposed** (validated by Phase-0 Spike S4) · Date: 2026-11-26

## Context

While the real-time Virtual Phone Drive (`ADR 0003`) replaces most manual file transfers for the user's own paired Pixel, **Quick Share** remains valuable for:
1. Sending files or links directly from Android's built-in **Share Sheet** (e.g., sharing a webpage or photo from an app straight to the laptop).
2. Receiving files from a friend's/colleague's Android phone without pairing them permanently.
3. Bringing native Quick Share to **Linux**, where Google ships no official client, while coexisting cleanly with Google's official Quick Share app on **Windows**.

## Options Considered

1. **Clean-Room MIT/Apache-2.0 Rust Quick Share Engine (`gbridge-qshare`) (Recommended):**
   - *Pros:* Implement the documented/interoperable Quick Share wire protocol (mDNS `_FC9F5ED42C8A._tcp`, optional BLE advertisement, Google's public Apache-2.0 **UKEY2** handshake specification, AES-256-GCM framing, Protobuf wire frames) directly inside `gbridge-core` under `gbridge`'s own MIT/Apache-2.0 license—avoiding GPLv3 copyleft license conflicts (unlike linking `rquickshare` directly, which is GPL-3.0). Runs identically on Linux and Windows.
   - *Cons:* Requires maintaining protocol compatibility if Google evolves Quick Share framing.
2. **Bundling `rquickshare` as a sidecar:**
   - *Pros:* Faster initial setup on Linux.
   - *Cons:* GPL-3.0 licensing constraints, extra binary & duplicate UI/tray, weak Windows support.
3. **Relying solely on Google's official Quick Share for Windows + omitting Linux:**
   - *Cons:* Leaves Linux users without Quick Share and fragments the Windows experience across two apps.

## Decision

Implement `gbridge-qshare` as a clean-room **Rust crate** inside `gbridge-core`:
- Default visibility: **`Paired Devices Only`** (safe on public Wi-Fi), with `Everyone for 10 minutes` and `Off` toggles.
- **Security Hardening:** Strict filename sanitization (basename only, strip traversal/reserved names), disk-space check before accept, and Windows Mark-of-the-Web (`Zone.Identifier`) NTFS ADS tagging on files received from non-paired devices.
- **Windows Coexistence:** Detect Google's official Windows Quick Share service at startup; if running, defer Quick Share advertisement automatically and let the user choose which client owns Quick Share in Settings (zero mDNS/port conflict).

## Validation Criteria (Phase-0 Spike S4)

- Bidirectional photo, multi-file, and URL transfer between Rust prototype and stock Google Pixel Quick Share on Linux and Windows.
- Verified coexistence detection when Google's official Quick Share for Windows is installed.

## Consequences

- **Positive:** Unified MIT/Apache-2.0 license across the entire workspace; native Quick Share on both Linux and Windows with zero extra apps.
- **Negative:** Scheduled in Milestone 5 (after Virtual Drive, Clipboard, Notifications, and Cast My Apps are rock-solid) so Quick Share protocol edge cases never delay core milestones.
