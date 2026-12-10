# Release & deployment architecture

Status: draft for review · Owner: maintainer · Last updated: 2026-11-26
Modeled directly on `aura`'s battle-tested release, signing, attestation, and APT-repository architecture.

---

## 1. Release Lifecycle (Automated via GitHub Actions)

1. All changes land on `main` via Pull Request (protected by `.github/rulesets/main.json`: all CI, lint, CodeQL, and `gitleaks` checks green, linear squash merge).
2. To ship a new version, bump the semantic version (`MAJOR.MINOR.PATCH` across workspace manifests via `make prod-release` / `scripts/prod-release.sh`).
3. Merging a new un-tagged version to `main` triggers `.github/workflows/release.yml`:
   - **Version Gate:** Confirms tag `v<version>` does not already exist (existing releases are **never** overwritten).
   - **Full CI Gate (`ci.yml`):** Runs Linux, Windows, UI, and Android test suites. No release builds without green tests.
   - **Draft Release Creation:** Creates draft `v<version>` with auto-generated release notes (`.github/release.yml`).
   - **Parallel Cacheless Platform Builds** *(caches disabled on release builds to eliminate cache-poisoning supply-chain risks)*:
     - **Windows (`windows-latest`):** Builds `gbridge-core` + `desktop-ui` + NSIS installer `gbridge-Setup.exe` (bundling verified WinFsp MSI + pinned `adb`). Runs silent `/S` install + `gbridge --selftest` + WinFsp mount check + UI smoke test. Generates SLSA provenance attestation (`actions/attest-build-provenance`).
     - **Linux (`ubuntu-latest`):** Builds `gbridge_amd64.deb` and `gbridge-x86_64.AppImage`. Runs minimal `debian:13` container smoke test (`apt install --no-install-recommends`, `ldd` check, `gbridge --selftest`) and `lintian --fail-on error`. Generates SLSA provenance attestations.
     - **Android (`ubuntu-latest`):** Builds signed, reproducible `gbridge-android-arm64.apk` using release keystore secret (environment-scoped). Verifies APK signature (`apksigner verify`) and generates SLSA provenance attestation.
   - **Integrity & Atomic Publish (`publish` job):**
     - Downloads all draft assets (`gbridge-Setup.exe`, `gbridge_amd64.deb`, `gbridge-x86_64.AppImage`, `gbridge-android-arm64.apk`).
     - Generates `SHA256SUMS` and attests `SHA256SUMS` itself.
     - Runs `gh attestation verify` against **every single asset** before flipping the draft release to published (`--draft=false --latest`).
   - **Signed APT Repository (`apt-repo` job, active when repo is public):**
     - Verifies `.deb` against published `SHA256SUMS` and SLSA attestation before signing.
     - Signs `Release` / `InRelease` / `Release.gpg` with dedicated Ed25519 key in the `github-pages` environment.
     - Enforces `Valid-Until` (30 days) against freeze/replay attacks; a weekly scheduled workflow (`apt-repo.yml`, Mondays) re-signs automatically.

### Stable Download Links (Always Latest)
- `releases/latest/download/gbridge-Setup.exe` (Windows 11 x64 installer)
- `releases/latest/download/gbridge-Store.msix` (Microsoft Store Windows 11 x64 MSIX package — Zero-ADB / `cfapi.dll`)
- `releases/latest/download/gbridge-play-release.aab` (Google Play Console Android App Bundle — Zero-ADB / SAF)
- `releases/latest/download/gbridge-companion.apk` (Direct-install Android Companion APK)
- `releases/latest/download/gbridge_3.0.0_amd64.deb` (Ubuntu / Debian x64 package)
- `releases/latest/download/SHA256SUMS` (Verified SHA-256 checksums)

For official **Google Play Console** and **Microsoft Partner Center** store submission steps, see [`docs/STORE_PUBLISHING_GUIDE.md`](STORE_PUBLISHING_GUIDE.md) and [`docs/PRIVACY_POLICY.md`](PRIVACY_POLICY.md).

---

## 2. Planned GitHub Workflows (Mirroring `aura`)

All GitHub Actions will be pinned to full 40-character commit SHAs and maintained by Dependabot. Workflows default to `permissions: contents: read` with elevated write/OIDC permissions scoped strictly to individual release/signing jobs.

| Workflow | Trigger | Responsibility |
|---|---|---|
| `ci.yml` | push, PR, `workflow_call` | Rust (Linux + Windows), UI (TypeScript/Tauri), Android (Kotlin/Gradle), VFS & protocol contract tests |
| `lint.yml` | push, PR | `cargo fmt`, `cargo clippy`, ESLint/Prettier, `ktlint`, `shellcheck`, `actionlint`, `zizmor`, i18n check |
| `codeql.yml` | push, PR, weekly | CodeQL security analysis (`rust`, `javascript-typescript`, `java-kotlin`, `actions`) |
| `secret-scan.yml` | push, PR | `gitleaks` secret scanning |
| `windows-build.yml` | PR / non-main push | Builds `gbridge-Setup.exe`, silent `/S` install, selftest + WinFsp check + UI smoke test |
| `installer-upgrade.yml` | PR touching packaging | Installs previous released `gbridge-Setup.exe`, upgrades silently to PR build, verifies settings/keys preserved |
| `linux-package.yml` | PR touching packaging | Builds `.deb`, container install/purge matrix (`ubuntu:22.04`, `ubuntu:24.04`, `debian:13`), `lintian --fail-on error` |
| `release.yml` | push to `main` (version bump) | Full gated release pipeline with attestations, `SHA256SUMS`, and APT repo publish |
| `apt-repo.yml` | weekly schedule / dispatch | Re-signs APT `InRelease` with fresh 30-day `Valid-Until` (active once public) |

---

## 3. Signing & Key Management Plan

- **Linux APT Signing Key:** Ed25519 key stored solely in GitHub Environment secret (`github-pages`), never on developer disks; public key shipped in `packaging/linux/gbridge-archive-keyring.asc`; dual-key rotation supported seamlessly (identical to `aura`).
- **Android APK Release Keystore:** Dedicated JKS/PKCS12 keystore stored solely in GitHub Environment secret (`android-release`), backed up offline in hardware-encrypted storage; reproducible APK signing with v2/v3 signatures.
- **Windows Code Signing:** Initial development releases are clearly marked unsigned (with verified SLSA attestation + `SHA256SUMS`); before public v1.0 GA, evaluate **Azure Trusted Signing** or **SignPath Foundation** (if open-sourced) to eliminate Windows SmartScreen warnings.
- **Private Repository Note:** While `fischersase/gbridge` is private, GitHub Pages APT hosting and free public CodeQL tiers behave differently from public repositories; all workflows are authored cleanly with `if: ${{ !github.event.repository.private }}` guards where required so switching to Public later activates the full public APT & attestation stack with zero refactoring.

---

## 4. Applying Branch Protection Ruleset

Once initial CI workflows are added in M0/M1, apply `.github/rulesets/main.json` via:

```bash
gh api -X POST repos/fischersase/gbridge/rulesets --input .github/rulesets/main.json
```
