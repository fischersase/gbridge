# ADR 0005: Universal 24/7 Clipboard Sync & Sensitive-Content Protection

Status: **proposed** (validated by Phase-0 Spike S3) · Date: 2026-11-26

## Context

Users expect true zero-friction copy-paste between their Google Pixel and Windows/Linux laptop (`Ctrl+C` on one → `Ctrl+V` on the other within ≤ 300 ms for text and ≤ 800 ms for images), even when no Android app window is currently streamed.

However, Android 10–17 strictly blocks regular background apps from reading `ClipboardManager` unless they have input focus or are the active IME. At the same time, clipboard sync carries a high privacy risk if passwords copied from password managers are silently broadcast.

## Options Considered

1. **Hybrid Clipboard Bridge (Enhanced Mode Shell Observer + Base Mode Fallback) (Recommended):**
   - **PC → Phone (all modes):** Works seamlessly in both Base Mode and Enhanced Mode (Companion App / shell sets primary clip immediately over QUIC/ADB).
   - **Phone → PC (Enhanced Mode):** Lightweight shell-privileged clipboard listener running under the authenticated ADB-over-TLS session observes `IClipboard` change callbacks in real time with near-zero CPU/battery overhead, inspects `ClipDescription.EXTRA_IS_SENSITIVE`, and pushes non-sensitive text/images to `gbridge-core`.
   - **Phone → PC (Base Mode fallback):** If ADB-over-TLS is temporarily inactive (e.g., after phone reboot before re-enabling Wireless Debugging), users can push clipboard via a 1-tap Android Quick Settings Tile / Share target, and clipboard automatically syncs whenever any streamed app window is open.
2. **Custom Android IME (Keyboard) Wrapper:**
   - *Cons:* Terrible UX—replaces Gboard, breaks Pixel Voice Typing/glide typing, unacceptable for a Google-grade product.
3. **Accessibility Service Workaround:**
   - *Cons:* Invasive permission (scares privacy-focused users), restricted on sideloaded APKs in Android 13+ ("Restricted Settings"), high battery overhead, fragile.

## Decision

Adopt the **Hybrid Clipboard Bridge** with mandatory privacy and anti-loop safeguards:
- **Zero-Loop Guarantee:** Content-addressed SHA-256 + origin device ID + monotonic sequence counter suppresses OS echo callbacks deterministically.
- **Privacy by Default (Non-Negotiable):**
  - Android: Drop immediately if `ClipDescription.EXTRA_IS_SENSITIVE == true`.
  - Windows: Drop immediately if `ExcludeClipboardContentFromMonitorProcessing` or `CanIncludeInClipboardHistory == 0`.
  - Linux: Drop immediately if `x-kde-passwordManagerHint` indicates `secret`.
- **Lazy Image Fetch:** Text ≤ 64 KB pushes eagerly over QUIC; images (PNG/JPEG/WebP up to 16 MB) announce via `ClipboardOffer` and stream asynchronously so large images never block text copies.

## Validation Criteria (Phase-0 Spike S3)

- End-to-end latency ≤ 300 ms p95 on LAN across 100 alternating text copies with 0 echo loops.
- Verified 0 outbound packets when copying a password from Google Password Manager / Bitwarden (`EXTRA_IS_SENSITIVE=true`).
- 8-hour idle battery impact of the combined Companion + clipboard observer ≤ 1.5% via `dumpsys batterystats`.

## Consequences

- **Positive:** Preserves Gboard and native Pixel UX untouched, requires no root or invasive Accessibility service, and enforces password-manager privacy by default.
- **Negative:** Automatic Phone → PC background sync requires Enhanced Mode (Wireless ADB active); Base Mode degrades transparently to 1-tap tile sync.
