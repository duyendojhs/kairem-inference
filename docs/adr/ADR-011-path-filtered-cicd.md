# ADR-011: Smart Path-Filtered CI/CD & Supply-Chain Hardening

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-12`, `I-13`, `I-16`

## Context

Kairem is a polyglot monorepo (Rust, Python 3.12, Next.js, Docker, Markdown specs). Running every toolchain on every PR wastes CI budget and slows docs/governance velocity, while unpinned GitHub Actions or flaky live network tests compromise supply-chain security and merge reliability.

## Decision

1. **Smart Path Filtering (`dorny/paths-filter`):** Classify changed paths (`docs`, `rust`, `python`, `web`, `infra`, `ci`) so docs-only or isolated-module PRs skip unrelated heavy builds while always executing fast governance and invariant checks.
2. **Single Required `CI Gate` + `Security Gate`:** Aggregate conditional job outcomes into one deterministic required status check (**`CI Gate`**) so branch protection never deadlocks on skipped jobs, paired with a mandatory **`Security Gate`** (secret scanning, dependency audit, action-pinning check).
3. **40-Char Action SHA Pinning & Single-Owner Lock (`I-16`):** Pin 100% of third-party GitHub Actions to full **40-character commit SHAs** (never floating `@vN` tags) and enforce single-owner `duyendojhs` attribution across commits and repository governance.
4. **Fast Offline Rust CI (`I-12`, `I-13`):** Accelerate Rust workflows with **`Swatinem/rust-cache`** and **`cargo-nextest`**, execute 100% offline with deterministic mocks/fixtures (`I-12`), and statically forbid silent test skips (`#[ignore]`, `pytest.skip`, `xit` per `I-13`).

## Alternatives Rejected

- **Monolithic run-everything CI:** Causes 10+ minute wait times on 1-line documentation fixes.
- **Individual per-language required checks:** Deadlocks GitHub branch protection whenever path filters legitimately skip an unchanged stack.
- **Floating Action version tags (`@v4`):** Vulnerable to upstream tag-repointing supply-chain attacks.

## Consequences

- **Positive:** Fast PR feedback loops, deterministic offline green checks, and hardened GitHub Actions supply chain.
- **Trade-off:** Updating pinned Action SHAs requires Dependabot/periodic maintenance PRs; path-filter rules must stay synced with new top-level directories.

## Verification Gate

- CI guard `--self-test` proving unpinned Actions fail and 40-char SHAs pass (`I-16`), skip-detector rejecting `#[ignore]`/`pytest.skip`/`xit` (`I-13`), and docs-only PR proof that `CI Gate` succeeds without triggering Rust/Web builds (`I-12`).
