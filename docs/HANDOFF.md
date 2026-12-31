# Sprint S1 Engineering Handoff Baseline

- **Repository:** `duyendojhs/kairem-inference` (Single Owner: `@duyendojhs`)
- **Contract Baseline:** [`docs/BUILD-CONTRACT.md`](BUILD-CONTRACT.md) **v1.0 (Frozen for S0–S6)**
- **Snapshot Date:** `2026-12-31`
- **Verified `main` SHA (Pre-Handoff):** `47deef2`

## 1. Completed Milestones (`S0`, `S0.1`, `S0.2`, `S1`)

### Sprint S0 / S0.1 / S0.2 — Governance, Architecture & Big-Tech CI/CD Baseline
- Frozen Build Contract (`I-01..I-19`, `D-01..D-12`, `S0–S6`), Apache-2.0 `LICENSE`, `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, 13-crate DAG architecture, `ADR-001..ADR-012`, `docs/traceability.md`, extensible `.ai/` agent ownership & 10 Big-Tech playbooks, Docker Compose dev/prod skeletons (`compose.yml`, `compose.prod.yml`), Node 24 SHA-pinned CI/Security/Nightly/Scorecard workflows, zero-dep Python AST mutation engine (`94.8%` kill score), Big-Tech Dependabot cooldown/grouping policy, and `main` branch + tag protection rulesets.

### Sprint S1 — Rust Core, Security, Storage, Audit & Benchmark Foundation (`18/18` Issues Closed)

| Area | Key Deliverables | PRs |
| :--- | :--- | :--- |
| Rust 2024 Workspace & Supply-Chain Hardening | Pinned `1.101.0`, `#![forbid(unsafe_code)]`, `check_rust_boundaries.py` (`100%` AST kill), `cargo-nextest` JUnit zero-skip, `rust/deny.toml` v2 (`bans licenses sources` + online `RustSec`), cached `sqlx-cli` | #78, #79, #87, #88, #90 |
| PostgreSQL 16 & Redis 7 Data Layer | `0001_tenants_and_credentials.sql`, `0002_rls_hardening_and_auth_lookup.sql` (`FORCE RLS`, `SECURITY DEFINER` pre-auth lookup), `kairem-storage::redis` (`ConnectionInfo`, redacted zeroing password, restart resilience) | #81, #82, #91 |
| Lossless Fast-Path & SIMD SSE Core | `kairem-ir::Route::passthrough` (4-condition ADR-002 zero-copy), `kairem-sse::FrameTap` (`memchr::memchr2` SIMD + `split_at`/`split_first`, 1-byte split & UTF-8 safe) | #92, #110 |
| Auth & Gateway Boundary (`I-03`) | `kairem-security::auth` (single-pass HMAC-SHA256 + `subtle::ConstantTimeEq` `DigestKey`), `kairem-gateway::authenticate` (`Bearer`, `x-api-key`, `x-goog-api-key`, fail-closed ambiguity & spoofed-tenant rejection) | #93, #94 |
| Zero-Prompt-Retention & Redaction (`I-01`, `I-02`) | `kairem-security::privacy` (`Private<T>`, 7-day `TracePolicy` cap, default-deny `Metrics`/`RedactingTelemetryCollector`, `LeakDetector` + positive control), `kairem-gateway::dispatch` + raw telemetry tests | #95, #98, #102 |
| SSRF & DNS-Rebinding Guard (`I-04`) | `kairem-security::ssrf` (all ADR-008 IPv4/IPv6 CIDR blocklists, `ValidatedTarget` IP pinning, redirect revalidation), `kairem-gateway::transport` (`GuardedTransport`, cross-origin credential stripping) | #96, #99, #102 |
| BYOK Envelope Vault & Storage (`ADR-005`) | `kairem-security::vault` (`HKDF-SHA256` per-secret DEK + `AES-256-GCM` `zeroize` + injective AAD + monotonic KEK rotation), `kairem-storage::byok` (ciphertext-only store, atomic upstream probe rollback) | #97, #100 |
| Idempotent Ledger & Tamper-Evident Audit (`I-10`) | `0003_usage_ledger.sql` + `kairem-storage::ledger` (`ON CONFLICT (request_id) DO NOTHING`, `i64::MAX` bounds, 16-thread retry & rollback); `0004_audit_chain.sql` (`kairem_auditor` read-only role, advisory-locked linear trigger) + `kairem-security::audit` (HMAC-SHA256 chain + separated Ed25519 Signed Head Anchors + offline snapshot verifier + GDPR pseudonymized tombstones) | #101, #103, #105 |
| Nightly Mutation Gate, B1/B3 Smoke & `I-12` Exit Gate | `benchmarks/rust-vs-python/{mutation_gate.py,smoke.py}`, `rust/examples/bench_smoke.rs`, `.github/workflows/nightly.yml` (`cargo-mutants >= 80%`), `rust/tests/invariants/i12_offline_deterministic.rs` | #104, #106, #107, #108 |

## 2. Verified Sprint S1 Exit Gate Evidence (`main` @ `47deef2`)

### Active Invariant Verifiers (`docs/04-quality/invariant-matrix.json`, Zero Skips, Zero Leaks)
- **`I-01` (Active / Full):** `rust/tests/invariants/i01_zpr.rs`, `rust/crates/kairem-gateway/tests/zpr_dispatch.rs`
- **`I-02` (Active / Full):** `rust/tests/invariants/i02_secret_redaction.rs`, `rust/tests/invariants/i01_zpr.rs`
- **`I-03` (Active / Partial — S3 Redis ACL/Lua pending):** `rust/tests/invariants/i03_tenant_isolation.rs`, `rust/crates/kairem-gateway/tests/auth_boundary.rs`, `rust/crates/kairem-storage/tests/tenant_schema.sql`, `rust/crates/kairem-storage/examples/redis_smoke.rs`
- **`I-04` (Active / Full):** `rust/tests/invariants/i04_ssrf_guard.rs`, `rust/crates/kairem-gateway/tests/ssrf_transport.rs`
- **`I-10` (Active / Full):** `rust/tests/invariants/i10_audit_chain.rs`, `rust/crates/kairem-storage/tests/tenant_schema.sql`
- **`I-12` (Active / Full):** `rust/tests/invariants/i12_offline_deterministic.rs`
- **`I-13` (Active / Partial — S5 Python/FE JUnit pending):** `scripts/ci/check_no_skips.py`, `rust/tests/invariants/i12_offline_deterministic.rs`
- **`I-14` (Active / Full):** `scripts/ci/check_invariants.py`
- **`I-15` (Active / Partial — S5 `kairem-router`/`kairem-storage` pending):** `scripts/ci/run_checks.py`, `scripts/ci/check_mutations.py`, `benchmarks/rust-vs-python/mutation_gate.py`, `scripts/verify.sh`
- **`I-16` (Active / Full):** `scripts/ci/check_action_shas.py`, `scripts/ci/check_single_owner.py`, `scripts/ci/check_path_ownership.py`, `scripts/ci/check_rust_boundaries.py`

### Live Green Workflow Runs on `main`
- **Continuous Integration (`CI Gate`):** [Run `53031457415`](https://github.com/duyendojhs/kairem-inference/actions/runs/53031457415) (`success`)
- **Security Checks (`Security Gate`):** [Run `53031457398`](https://github.com/duyendojhs/kairem-inference/actions/runs/53031457398) (`success`)
- **Nightly Verification (Mutations + B1/B3 Smoke):** [Run `53031462892`](https://github.com/duyendojhs/kairem-inference/actions/runs/53031462892) (`success`)
- **OpenSSF Scorecard:** [Run `53031457448`](https://github.com/duyendojhs/kairem-inference/actions/runs/53031457448) (`success`)

### Live Nightly `cargo-mutants` & B1/B3 Benchmark Results (Run `53031462892`)
- **Rust Mutation Kill Rates (`floor = 80%`, `timeout = 0`):**
  - `kairem-ir`: `13/13` = **`100.0%`**
  - `kairem-sse`: `9/9` = **`100.0%`**
  - `kairem-security`: `311/332` = **`93.7%`** (`354` mutants tested, `22` unviable)
- **Offline B1/B3 Rust-vs-Python Smoke (`I-19`, 100% byte-for-byte parity):**
  - **B1 (Lossless fast-path):** Rust `21,117,094 ops/s` vs Python `5,952,044 ops/s` (**`3.55x`** speedup), p99 `30 ns` vs `110 ns`, Peak RSS `2,288 KiB` vs `14,904 KiB`.
  - **B3 (SIMD `memchr2` SSE framing):** Rust `783,832 ops/s` vs Python `17,469 ops/s` (**`44.87x`** speedup), p99 `1,252 ns` vs `64,446 ns`, Peak RSS `2,296 KiB` vs `15,008 KiB`.

## 3. Live Domain & Cloudflare Edge Setup (`kairem.com`)

- **Active Surfaces (Cloudflare Proxied + SSL/TLS Full Strict + Cloudflare Tunnel):**
  - `https://kairem.com` — Public web, pricing, and docs (`Next.js`).
  - `https://app.kairem.com` — Tenant dashboard, chat workspace, BYOK vault, routing DSL, analytics (`Next.js`).
  - `https://api.kairem.com` — Multi-protocol universal inference API (`kairem-gateway`).
- **Reserved Scale Subdomains:** `tunnel.kairem.com`, `staging-api.kairem.com`, `status.kairem.com`, `docs.kairem.com`.
- **Origin Posture:** VPS runs Docker Compose (`compose.yml` for dev; standalone `compose.prod.yml` for production) behind `cloudflared`; PostgreSQL 16 and Redis 7 remain strictly internal with zero public host ports (`ADR-010`).

## 4. Next Execution Gate: Sprint S2 Kickoff Pointers

- **Milestone S2 (`Wave 1 Protocols + 2-Tier Key Pool Router`):**
  - Expand `kairem-ir` Canonical IR v1 structs (messages, roles, `tool_call_id`, opaque `RawValue` tool schemas, reasoning/thinking blocks, streaming SSE deltas, usage) per `ADR-002`.
  - Implement Wave 1 codecs (`kairem-proto-openai`, `kairem-proto-anthropic`, `kairem-proto-gemini`, `kairem-proto-ollama`) with golden parity fixtures (`I-05`, `I-06`, `I-07`).
  - Implement `kairem-profiles`, `kairem-registry`, and `kairem-router` (2-tier 85% pre-emptive key-pool router, circuit breaker, abort propagation `I-08`, `I-09`, `I-18`).
  - Add `"rust/examples/**"` to `wrk-rust-core` in `.ai/ownership.json` during the next `.ai/` chore PR.
