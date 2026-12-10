# Working agreement: Definition of Ready, Definition of Done

Status: accepted · Applies to every GitHub Issue in `fischersase/gbridge` and every pull request.
Modeled on Google engineering review standards and `aura`'s proven working agreement.

These rules let anyone—a human contributor or an AI coding agent—pick up an issue and finish it without guessing. An issue that is not *ready* is refined first; a pull request that is not *done* is not merged.

---

## Definition of Ready (before work starts)

An issue is ready when its description contains all of the following:

1. **Goal** — one or two sentences: what changes for the user or the project, and why.
2. **Context with evidence** — current behavior with file paths and line numbers, links to requirement IDs (`FR-*` / `NFR-*` / `N-*`), and related ADRs.
3. **Scope** — exact crates/modules expected to change, plus an explicit *out of scope* list.
4. **Acceptance criteria** — numbered, objectively checkable by an automated test, benchmark, or observable OS behavior. Never "should feel faster"; instead "500-file directory listing completes in ≤ 150 ms p95".
5. **Test approach** — which test levels prove each criterion (unit, contract, fuzz, AVD emulator, WinFsp/FUSE compliance, Pixel HIL, installer smoke) and on which platforms (Windows, Linux, Android).
6. **Decisions made** — zero open architecture questions. Any unresolved design trade-off becomes an ADR issue first.
7. **Size** — fits one focused pull request (roughly ≤ 400 changed lines excluding generated Protobuf code, lockfiles, and tests). Larger work is split into sub-issues under a milestone.
8. **Risk labels** — `security`, `privacy`, `area-vfs`, `area-stream`, `area-packaging`, or `platform-windows` / `platform-linux` / `platform-android` when relevant.

Placeholder issues carry the label `needs-refinement` until they satisfy this checklist.

---

## Definition of Done (before merge)

A pull request is done when:

1. **Acceptance criteria met** — each criterion is checked off in the PR description with concrete proof (test names, benchmark numbers, CI links).
2. **Tests & Platform Parity** — new behavior has tests at the lowest sensible level; bug fixes include a regression test that failed before the fix. All required CI checks are green across **Windows**, **Linux**, and **Android** (plus CodeQL, `gitleaks`, `cargo-audit`, and packaging smoke tests when packaging changes).
3. **No performance or battery regressions** — changes touching VFS, streaming, or the Android foreground service pass the relevant latency/throughput/memory/battery gates ([testing-strategy.md](testing-strategy.md)).
4. **Security & privacy** — zero secrets or personal data in code, fixtures, or logs; new IPC/Protobuf handlers validate input & caller identity; VFS/Quick Share path handling passes traversal tests; threat model and privacy docs updated whenever trust boundaries or data flows change.
5. **Documentation & Traceability** — user-visible changes documented in `README.md` or `docs/`; architectural decisions recorded in `docs/adr/`; requirement traceability updated.
6. **Code quality** — passes `cargo fmt --check`, `cargo clippy -- -D warnings`, ESLint/Prettier/`tsc --noEmit`, Kotlin `ktlint`/Detekt, `shellcheck`, `actionlint`, and `zizmor`. English for all code, comments, commit messages, and engineering docs; German + English (`de`, `en`) for all user-facing UI strings.
7. **Commit & PR hygiene** — Conventional Commit title referencing the GitHub issue, e.g. `feat(vfs): add WinFsp metadata LRU cache (#14)`; PR description explains *what*, *why*, and *how tested*; **squash merge** into `main` for linear history.
8. **Issue closure** — PR links `Closes #<id>`; follow-up tech debt discovered during implementation is filed as a new issue rather than silently bundled or forgotten.

---

## Merge Policy & Branch Protection

- `main` is strictly protected by `.github/rulesets/main.json`: pull request required, linear history (squash merge only), all required status checks green, CodeQL zero high/error alerts, no force pushes, no branch deletion.
- Nobody bypasses branch protection.

---

## Model Guidance for AI Agents

- Refinement to *ready*, specifications, ADRs, threat-model reviews, security-critical code (crypto, VFS sandbox, IPC auth, Quick Share parser), and cross-cutting refactors: use the most capable reasoning model available.
- Well-specified *ready* issues with crisp acceptance criteria may be implemented by faster models; the Definition of Done and CI gates remain identical.
