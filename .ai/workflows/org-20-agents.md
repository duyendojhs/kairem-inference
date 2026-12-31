# 20-Agent Modular Organization Protocol

Kairem operates a strict **20-agent hierarchy** (1 Director + 3 Team Leads + 10 Modular Workers + 6 Independent Adversarial Supervisors) enforcing zero path overlap and zero self-approval.

## 1. Leadership Layer (1 Director + 3 Team Leads)

| Role ID | Tier | Responsibility |
| :--- | :--- | :--- |
| `dir-kairem` | `pro` | **Director (1):** Sprint orchestration, frozen contract/ADR approval, P0 escalation owner, final merge authority |
| `lead-spec-sec` | `inherit` | **Team Lead:** Contracts, ADRs, requirements, privacy, security, and threat-model alignment |
| `lead-core-data` | `inherit` | **Team Lead:** Rust gateway/node crates, Canonical IR, 2-tier key pool, Postgres/Redis Lua, Python ML/Oracle |
| `lead-app-ops` | `inherit` | **Team Lead:** Next.js surfaces, Docker Compose/VPS infra, path-filtered CI/CD, meta-tests (`I-12..I-16`) |

## 2. 10 Modular Workers — Exclusive Non-Overlapping Path Ownership

No two workers may own or concurrently edit the same path. Unlisted or newly added paths (and shared root manifests `Cargo.toml`, `Cargo.lock`, `.env.example`, `README.md`) are unassigned by default and edited exclusively via a Lead-authorized chore PR.

| # | Worker ID | Tier | Team Lead | Exclusive Owned Paths (Strictly Disjoint) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `wrk-contract` | `inherit` | `lead-spec-sec` | `docs/BUILD-CONTRACT.md`, `PRIVACY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `.ai/**` |
| 2 | `wrk-arch` | `inherit` | `lead-spec-sec` | `docs/01-requirements/**`, `docs/02-architecture/**` |
| 3 | `wrk-adr` | `inherit` | `lead-spec-sec` | `docs/adr/**`, `docs/traceability.md`, `docs/HANDOFF.md` |
| 4 | `wrk-rust-core` | `inherit` | `lead-core-data` | `crates/kairem-core/**`, `crates/kairem-ir/**`, `crates/kairem-crypto/**`, `crates/kairem-auth/**`, `crates/kairem-router/**`, `crates/kairem-ledger/**`, `crates/kairem-store/**`, `migrations/**` |
| 5 | `wrk-rust-net` | `inherit` | `lead-core-data` | `crates/kairem-gateway/**`, `crates/kairem-node/**`, `crates/kairem-providers/**`, `crates/kairem-ssrf/**`, `crates/kairem-sse/**`, `crates/kairem-pool/**` |
| 6 | `wrk-py-oracle` | `inherit` | `lead-core-data` | `python/**`, `oracle/**`, `benchmarks/**` |
| 7 | `wrk-web-fe` | `inherit` | `lead-app-ops` | `apps/web/**`, `apps/dashboard/**`, `packages/ui/**` |
| 8 | `wrk-infra` | `flash` | `lead-app-ops` | `compose.yml`, `compose.prod.yml`, `infra/**`, `scripts/ci/verify_compose_env.py` |
| 9 | `wrk-metatest` | `inherit` | `lead-app-ops` | `docs/04-quality/**`, `scripts/verify.sh`, `scripts/verify.ps1`, `scripts/ci/check_governance.py`, `scripts/ci/check_invariants.py`, `scripts/ci/check_action_shas.py`, `scripts/ci/check_single_owner.py`, `scripts/ci/check_no_skips.py` |
| 10 | `wrk-cicd` | `inherit` | `lead-app-ops` | `.github/**`, `scripts/ci/check_ci_gate_logic.py` |

## 3. 6 Independent Adversarial Supervisors (`inherit`, Read-Only on Worker Branches)

Supervisors never author the code they review and never waive invariants.

| # | Supervisor ID | Adversarial Audit Focus |
| :--- | :--- | :--- |
| 1 | `rev-sec` | ZPR, BYOK crypto/isolation, auth/mTLS isolation, SSRF IP-pinning, HMAC audit chain (`I-01..I-04`, `I-10`, `I-11`, `I-18` crypto) |
| 2 | `rev-arch` | Contract supremacy, crate DAG boundaries, zero-DOM fast-path, Canonical IR (`I-05`, `I-06`, `I-16`) |
| 3 | `rev-stream` | 1-byte SSE/UTF-8 chunk safety, `< 50ms` abort propagation, pre-first-byte retries (`I-07..I-09`) |
| 4 | `rev-spend` | 2-tier key pool, fail-closed pre-flight budget reservation, capability parity (`I-17`, `I-18` parity) |
| 5 | `rev-perf` | Python Reference Oracle `100%` parity + `>= 2.0x` RPS, `<= 1/3` p99 & RSS (`I-19`) |
| 6 | `rev-qa` | Offline deterministic PR tests, zero skips, `invariant-matrix.json`, `--self-test`/`cargo-mutants` (`I-12..I-15`) |

## 4. 3-Tier Escalation Matrix

| Severity | Trigger Examples | Action & Escalation Path |
| :--- | :--- | :--- |
| **P2 (Minor)** | Doc inconsistency, missing edge-case test, style/hygiene nit | Supervisor requests fixup -> Assigned Worker pushes fixup commit on same PR -> Supervisor re-verifies |
| **P1 (High)** | Contract gap, security hardening flaw, race condition, broken gate | Supervisor blocks PR (`REQUEST_CHANGES`) -> Open/link Bug Issue + notify responsible Team Lead -> Worker fixes with regression test -> Supervisor re-reviews |
| **P0 (Critical)** | Invariant breach (`I-01..I-19`), secret/prompt leak, unintended spend bypass, unauthorized path edit | Immediate PR Block + branch freeze -> Escalate directly to Director (`dir-kairem`) for containment, root-cause ADR/remediation, and explicit unblock approval |
