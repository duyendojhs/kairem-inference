# Contributing to Kairem Universal AI Inference Mesh

This repository (`duyendojhs/kairem-inference`) enforces strict modular engineering discipline governed by `docs/BUILD-CONTRACT.md`.

## 1. Ownership & Language Policy (`I-16`)

- **Single Owner:** All commits, tags, and governance belong exclusively to **`duyendojhs <duyendo.1603@gmail.com>`**. Commits authored under other identities fail CI.
- **English Only on GitHub:** All source code, comments, documentation, ADRs, commit messages, PR titles/descriptions, and issues must be clear, concise English.

## 2. Branching & Commit Conventions

- **No Direct Push to `main`:** Every change must arrive via Pull Request from a scoped branch.

| Rule | Convention | Example |
| :--- | :--- | :--- |
| Branch Prefix | `feat\|fix\|docs\|test\|ci\|chore/<scope>` | `docs/build-contract`, `feat/byok-vault` |
| Commit Subject | `<type>(<scope>): <imperative summary> (#<issue>)` | `docs(contract): freeze BUILD-CONTRACT v1.0 (#2)` |
| Commit Granularity | Small, atomic, logically complete commits | Separate contract freeze from policy charters |

## 3. Pull Request Size & Mandatory Merge Gates

- **PR Diff Budget (`<= 350` net lines):** Keep PRs tightly scoped and under **350 net lines** (any unavoidable exception such as lockfiles must be explicitly justified in the PR body).
- **Issue Linking:** Every PR must reference its tracking issue (`Closes #<N>` or `Refs #<N>`) and include exact local verification output.
- **Required Gates Before Merge to `main`:**
  1. **`CI Gate`** — Path-filtered lint, build, offline tests, governance, and invariant-matrix verification.
  2. **`Security Gate`** — Gitleaks secret scanning, Trivy, Bandit, and Dependency Review.
  3. **Independent Review** — Separate review validating contract compliance, edge cases, and zero silent shortcuts.

## 4. Testing, Invariants & Contract Discipline (`I-12`..`I-15`, `I-19`)

- **Offline Deterministic PR Tests (`I-12`):** PR tests must execute 100% offline with zero live calls to external provider APIs.
- **Zero Silent Skips (`I-13`):** Never add `#[ignore]`, `pytest.skip`, `xit`, or conditional bypasses in invariant or contract test suites.
- **Invariant-to-Test Bijection (`I-14`):** Updating or adding invariant coverage requires updating `docs/04-quality/invariant-matrix.json` in the same PR.
- **Test-the-Tests (`I-15`):** Every CI guard script under `scripts/ci/` must implement `--self-test` proving both positive and negative cases; critical Rust crates are mutation-tested via `cargo-mutants`.
- **No Silent Contract Hacks:** Never silently deviate from `docs/BUILD-CONTRACT.md`. Architectural or invariant changes require an accepted superseding ADR under `docs/adr/ADR-NNN.md` first.

## 5. Pre-PR Local Verification Checklist

1. Confirm commit author identity is `duyendojhs <duyendo.1603@gmail.com>`.
2. Confirm total PR diff is `<= 350` net lines (`git diff --stat main..HEAD`).
3. Run repository verification (`scripts/verify.ps1` or `scripts/verify.sh`) once present, plus `--self-test` for any touched CI scripts.
4. Confirm zero plaintext secrets, zero skipped invariant tests, and green `CI Gate` + `Security Gate` on GitHub.
