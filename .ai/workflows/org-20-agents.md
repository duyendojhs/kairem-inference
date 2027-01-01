# Modular AI Organization Protocol (Extensible 20-Agent Baseline)

Kairem's current 20-agent layout (1 Director + 3 Team Leads + 10 Modular Workers + 6 Independent Adversarial Supervisors) is the **initial extensible baseline**, not a fixed headcount. Roles, tiers, and `.ai/skills/*/SKILL.md` playbooks may be added, merged, upgraded, or replaced at any time by updating the machine-readable single source of truth [`.ai/ownership.json`](../ownership.json) (`roster_policy: "extensible"`), provided structural invariants hold: **1 Director**, **`>= 1` Team Lead, Worker, and Supervisor**, valid worker leads, **strictly disjoint path ownership**, **100% `kairem-*` crate bijection** against `docs/02-architecture/architecture.md`, and **independent review separation** (zero self-approval).

## 1. Leadership Layer (Baseline: 1 Director + 3 Team Leads)

| Role ID | Tier | Responsibility |
| :--- | :--- | :--- |
| `dir-kairem` | `pro` | **Director (1):** Sprint orchestration, contract/ADR approval, P0 escalation owner, final merge authority |
| `lead-spec-sec` | `inherit` | **Team Lead:** Contracts, ADRs, requirements, privacy, security, and threat-model alignment |
| `lead-core-data` | `inherit` | **Team Lead:** 13 Rust crates (`rust/crates/kairem-*`), Postgres/Redis Lua, `ml/`, `benchmarks/` |
| `lead-app-ops` | `inherit` | **Team Lead:** `frontend/`, Docker Compose/VPS infra, path-filtered CI/CD, meta-tests (`I-12..I-16`) |

## 2. Modular Workers — Exclusive Non-Overlapping Path Ownership (Baseline: 10)

All path globs mirror `.ai/ownership.json` and `docs/02-architecture/architecture.md` 100% with **zero overlap**. Shared chore manifests (`Cargo.toml`, `Cargo.lock`, `rust/Cargo.toml`, `rust/Cargo.lock`, `rust/.gitignore`, `rust/rust-toolchain.toml`, `rust/deny.toml`, `.env.example`, `.gitignore`, `.gitattributes`, `.editorconfig`, `README.md`, `CHANGELOG.md`, `LICENSE`) are updated exclusively via Lead-authorized chore PRs.

| # | Worker ID | Tier | Team Lead | Exclusive Owned Paths (Strictly Disjoint) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `wrk-contract` | `inherit` | `lead-spec-sec` | `docs/BUILD-CONTRACT.md`, `PRIVACY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `.ai/**` |
| 2 | `wrk-arch` | `inherit` | `lead-spec-sec` | `docs/01-requirements/**`, `docs/02-architecture/**` |
| 3 | `wrk-adr` | `inherit` | `lead-spec-sec` | `docs/adr/**`, `docs/traceability.md`, `docs/HANDOFF.md` |
| 4 | `wrk-rust-core` | `inherit` | `lead-core-data` | `rust/crates/kairem-ir/**`, `rust/crates/kairem-sse/**`, `rust/crates/kairem-security/**`, `rust/crates/kairem-profiles/**`, `rust/crates/kairem-registry/**`, `rust/crates/kairem-storage/**`, `rust/crates/kairem-router/**`, `rust/migrations/**`, `rust/tests/invariants/**`, `rust/examples/**`, `rust/fuzz/**` |
| 5 | `wrk-rust-net` | `inherit` | `lead-core-data` | `rust/crates/kairem-proto-openai/**`, `rust/crates/kairem-proto-anthropic/**`, `rust/crates/kairem-proto-gemini/**`, `rust/crates/kairem-proto-ollama/**`, `rust/crates/kairem-gateway/**`, `rust/crates/kairem-node/**` |
| 6 | `wrk-py-oracle` | `inherit` | `lead-core-data` | `ml/**`, `benchmarks/**`, `tests/sdk/**` |
| 7 | `wrk-web-fe` | `inherit` | `lead-app-ops` | `frontend/**` |
| 8 | `wrk-infra` | `flash` | `lead-app-ops` | `compose.yml`, `compose.prod.yml`, `infra/**`, `scripts/ci/verify_compose_env.py` |
| 9 | `wrk-metatest` | `inherit` | `lead-app-ops` | `docs/04-quality/**`, `.githooks/**`, `scripts/verify.sh`, `scripts/verify.ps1`, `scripts/ci/run_checks.py`, `scripts/ci/check_governance.py`, `scripts/ci/check_invariants.py`, `scripts/ci/check_action_shas.py`, `scripts/ci/check_single_owner.py`, `scripts/ci/check_no_skips.py`, `scripts/ci/check_path_ownership.py`, `scripts/ci/check_docs_consistency.py`, `scripts/ci/check_mutations.py`, `scripts/ci/check_pr_hygiene.py`, `scripts/ci/check_rust_boundaries.py` |
| 10 | `wrk-cicd` | `inherit` | `lead-app-ops` | `.github/**`, `scripts/ci/check_ci_gate_logic.py` |

## 3. Independent Adversarial Supervisors — Read-Only on Worker Branches (Baseline: 6)

Supervisors never author the code they review and never waive invariants. **Every review verdict MUST be posted as a PR comment** using `.ai/templates/review-verdict.md` with `file:line` citations, and **every P1 finding MUST open a tracked GitHub Issue** linked in the review comment.

| # | Supervisor ID | Tier | Adversarial Audit Focus |
| :--- | :--- | :--- | :--- |
| 1 | `rev-sec` | `pro` | ZPR, BYOK crypto, auth/mTLS isolation, SSRF IP-pinning, fail-closed spend, HMAC audit (`I-01..I-04`, `I-10`, `I-11`, `I-17`, `I-18`) |
| 2 | `rev-arch` | `pro` | Contract compliance, 13-crate DAG boundaries, Canonical IR, fast-path, 1-byte SSE/abort/retry (`I-05..I-09`, `I-16`) |
| 3 | `rev-test` | `inherit` | Offline deterministic PR tests, zero skips, `invariant-matrix.json`, `--self-test` & `cargo-mutants` (`I-12..I-15`) |
| 4 | `rev-perf` | `inherit` | Rust-vs-Python Reference Oracle `100%` parity + `>= 2.0x` RPS, `<= 1/3` p99 & RSS (`I-05`, `I-19`) |
| 5 | `rev-ci` | `flash` | 40-char Action SHA pinning, path filters, CI/Security Gate logic, Compose validation (`I-12`, `I-15`, `I-16`) |
| 6 | `rev-docs` | `flash` | ADR/traceability/contract cross-doc consistency, English-only & single-owner `@duyendojhs` (`I-14`, `I-16`) |

## 4. 3-Tier Escalation Matrix

| Severity | Trigger Examples | Action & Escalation Path |
| :--- | :--- | :--- |
| **P2 (Minor)** | Doc inconsistency, missing edge-case test, style/hygiene nit | Supervisor posts PR comment requesting fixup -> Worker pushes fixup commit on same PR -> Supervisor re-verifies |
| **P1 (High)** | Contract gap, security flaw, race condition, broken gate | Supervisor blocks PR (`REQUEST_CHANGES`), **opens a tracked GitHub Bug Issue**, notifies Team Lead -> Worker fixes with regression test -> Supervisor re-reviews |
| **P0 (Critical)** | Invariant breach (`I-01..I-19`), secret/prompt leak, unintended spend bypass, unauthorized path edit | Immediate PR Block + branch freeze -> Escalate directly to Director (`dir-kairem`) for containment, root-cause ADR/remediation, and explicit unblock approval |
