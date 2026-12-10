# Security policy

`gbridge` bridges your smartphone's screen, filesystem, clipboard, and notifications to your desktop PC over local networks and USB. Security and privacy are first-class design invariants.

## Reporting a Vulnerability

Please **do not** open a public issue for security bugs. Report vulnerabilities privately via GitHub Security Advisories:

- `Security → Advisories → Report a vulnerability` on `fischersase/gbridge`

Please include steps to reproduce, affected platforms/versions, and impact. You will receive an acknowledgement within **7 days**. Confirmed fixes ship as a new version with credit in the advisory (unless you prefer anonymity).

## Supported Versions

Only the latest release receives security updates.

## High-Priority Security Scope

We are especially interested in reports involving:

- **Authentication & transport bypasses:** Connecting to `gbridge-core` or the Android Companion without completing SAS-verified pairing, or downgrading mTLS 1.3 encryption.
- **Virtual Drive / Quick Share path escapes:** Reading or writing outside `/storage/emulated/0` on Android, or writing outside the user's Downloads directory on desktop via crafted filenames or symlinks.
- **Sensitive content leaks:** Bypassing `EXTRA_IS_SENSITIVE` / Windows clipboard exclusion flags, leaking clipboard/notification contents into disk logs, or exposing private keys to the desktop WebView.
- **Local IPC privilege escalation:** Unauthorized local processes or web origins accessing the desktop daemon Named Pipe / Unix Domain Socket.
- **Supply-chain & release integrity:** Issues in installers, bundled ADB/WinFsp verification, APT repository signing, or GitHub Actions workflows.

See [docs/security/threat-model.md](docs/security/threat-model.md) and [docs/security/privacy.md](docs/security/privacy.md) for the complete security architecture.
