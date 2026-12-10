# gbridge Security & Cryptographic Architecture Whitepaper (`v6.0`)

## 1. Zero-Cloud-Content Guarantee
`gbridge` connects your Windows 11 PC and your Android smartphone **directly over your local network** using the `LanBridgeV2` end-to-end encrypted protocol:
- **0% Cloud Video / Screen Relay:** Live 60 Hz app frames travel strictly peer-to-peer between your phone and PC inside an `AES-256-GCM` tunnel.
- **0% Cloud File / Clipboard / Screenshot Storage:** Virtual drive (`P:`), bidirectional Copy & Paste, and Screenshot Sync never touch external servers.

## 2. Cryptographic Primitives (`LanBridgeV2`)
| Layer | Primitive | Guarantee |
|---|---|---|
| Long-Term Device Identity | **Ed25519** (RFC 8032) | Hardware-backed in Android Keystore (StrongBox/TEE with key-bound AES-256-GCM AAD) and Windows Credential Manager; prevents device impersonation. |
| Per-Connection Key Agreement | **Ephemeral X25519 ECDH** (RFC 7748) | Mutual Ed25519-signed `ClientHello` / `ServerHello` transcript providing **Perfect Forward Secrecy (PFS)** with automatic session re-keying (`1,000,000` frames or `60 min`). |
| Session Key Derivation | **HKDF-SHA256** (RFC 5869) | Derives distinct directional 256-bit keys (`c2s_key`, `s2c_key`) and 32-bit IV salts bound to both Ed25519 public keys. |
| Wire Transport Framing | **AES-256-GCM** (96-bit deterministic counter IV + 128-bit tag) | Monotonic 64-bit sequence counter + directional `AAD` (`direction || seq_u64 || client_ed25519_pub`) defeating replay, reflection, and packet reordering. |
| Zero-Click Same-Account Pairing | **RS256 Google OIDC `id_token` + Cryptographic Key-Binding** | `nonce = Base64UrlNoPad(SHA-256("gbridge-oidc-v2" || device_ed25519_pub))` sealed inside an ephemeral `X25519 + AES-256-GCM` envelope and verified against pinned `gbridge` OAuth Client-IDs. |

## 3. Defense-in-Depth Guardrails (`v6.0` Hardening)
1. **Pre-Authentication Memory & Socket Caps (`SEC-01`):** Unauthenticated TCP sockets on port `42421` are capped to `16 KB` frames, `3.5 s` handshake timeouts, and strict per-IP/global concurrency limits.
2. **Strict OIDC Audience Pinning (`SEC-02`) & Stateless OAuth Token Proxy (`SEC-03`):** Cross-app OIDC tokens from third-party `.apps.googleusercontent.com` clients are rejected; OAuth `client_secret` exchange is isolated server-side.
3. **Enrollment Key-Binding & Instant Revocation (`SEC-04`, `SEC-13`):** 1-Tap approval cryptographically binds the displayed Shield Code (`XX•XX`) and Ed25519 public key; revoking a PC immediately severs all active TCP sockets and zeroizes session keys in RAM.
4. **Decompression-Bomb & Confused-Deputy Protection (`SEC-05`, `SEC-11`):** Image headers and decoded pixel allocations are bounded (`<= 8192×8192`, `<= 128 MB`), and Android `ACTION_SEND` enforces `content://` + `Os.fstat` UID isolation.
5. **Android Accessibility System-UI Isolation (`SEC-06`) & Sensitive Clipboard Drop (`FR-CLIP-004`):** Remote input is strictly blocked whenever Android Settings, Permission Controller, Package Installer, or `isPassword` fields are active; `ClipDescription.EXTRA_IS_SENSITIVE` items are dropped before hashing.
6. **Elevated Installer & Driver Integrity (`SEC-09`):** Windows binaries install into ACL-protected `Program Files\gbridge` and verify the pinned SHA-256 digest of `winfsp.msi` under a read-locked handle prior to installation.

## 4. Privacy-First Opt-In Telemetry (GDPR / TTDSG)
- Telemetry is **strictly Opt-In (unchecked by default)** during first-run onboarding and revocable in 1 click at any time.
- When opted out, **0 telemetry requests** are transmitted. When opted in, only schema-validated performance/reliability metrics and UI feature counters are sent — never screen pixels, typed text, filenames, clipboard contents, or IP logs.
