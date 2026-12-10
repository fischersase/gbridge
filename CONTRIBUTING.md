# Contributing to `gbridge`

Thank you for contributing to `gbridge`!

## Before You Start

- **Bugs and feature ideas:** Open a GitHub issue using the provided templates first so we align on scope and requirements before writing code.
- **Security vulnerabilities:** Never open a public issue—follow [SECURITY.md](SECURITY.md).
- **Project language:** All code, comments, commit messages, ADRs, and engineering documentation are written in **English**. User-facing UI strings must provide both **English (`en`)** and **German (`de`)** translations.

## Working Agreement

Every issue and pull request follows [docs/engineering/working-agreement.md](docs/engineering/working-agreement.md):

- **Definition of Ready:** No implementation begins until the issue has a clear goal, requirement/ADR links, explicit scope & out-of-scope, numbered verifiable acceptance criteria, test plan, and zero open architecture questions.
- **Definition of Done:** Every PR proves all acceptance criteria, passes all CI checks across **Windows**, **Linux**, and **Android** (plus lint, CodeQL, `gitleaks`, and `cargo-audit`), updates docs/traceability, and uses a Conventional Commit title referencing the issue (`feat(vfs): ... (#12)`).

## Architecture Decisions

Any significant architectural or protocol choice must be documented as an ADR in [`docs/adr/`](docs/adr/README.md) with Context, Options Considered, Decision, Validation Criteria, and Consequences before merging implementation code.

## Pull Requests

- Branch from `main`, keep PRs small and focused (≤ ~400 non-test/non-generated LOC), one topic per PR.
- `main` enforces linear history (squash merge only) and required status checks via `.github/rulesets/main.json`.
- Never commit secrets, personal data, private keys, or unredacted device logs.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
