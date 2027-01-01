# Sprint S3 / S3.1 Engineering Handoff Baseline

- **Repository:** `duyendojhs/kairem-inference` (Single Owner: `@duyendojhs`)
- **Contract Baseline:** [`docs/BUILD-CONTRACT.md`](BUILD-CONTRACT.md) **v1.0 (Frozen for S0–S6)**
- **Snapshot Date:** `2027-01-01`
- **Verified `main` SHA (Pre-Handoff):** `91abffe`

## 1. Completed Milestones (`S0`, `S0.1`, `S0.2`, `S1`, `S2`, `S2.1`, `S3`, `S3.1`)

### Sprint S0 / S0.1 / S0.2 — Governance, Architecture & Big-Tech CI/CD Baseline
- Frozen Build Contract (`I-01..I-19`, `D-01..D-12`, `S0–S6`), Apache-2.0 `LICENSE`, `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, 13-crate DAG architecture, `ADR-001..ADR-012`, `docs/traceability.md`, extensible `.ai/` agent ownership & 10 Big-Tech playbooks, Docker Compose dev/prod skeletons (`compose.yml`, `compose.prod.yml`), Node 24 SHA-pinned CI/Security/Nightly/Scorecard workflows, zero-dep Python AST mutation engine (`94.8%` kill score), Big-Tech Dependabot policy, OpenSSF Best Practices **Passing** badge (`#19123`), and `main` branch + tag protection rulesets.

### Sprint S1 — Core Rust Workspace, Security, Storage & Audit (`18/18` Issues Closed)
- Pinned Rust `1.101.0` (`#![forbid(unsafe_code)]`, `check_rust_boundaries.py`, `cargo-nextest` JUnit zero-skip, `rust/deny.toml` `multiple-versions = "deny"`), PostgreSQL 16 RLS (`0001..0004`), Redis 7 tenant smoke, `kairem-ir::Route::passthrough`, `kairem-sse::FrameTap`, `kairem-security::{auth,privacy,ssrf,vault,audit}`, `kairem-storage::{byok,ledger,redis,audit}`, `kairem-gateway::{authenticate,dispatch,transport}`, `cargo-fuzz` targets (`sse_frame_tap`, `ssrf_url`), and `I-01..I-04`, `I-10`, `I-12..I-16`.

### Sprint S2 & S2.1 — Multi-Protocol Gateway, Canonical IR, Streaming Lifecycles, Hot-Path Perf & Kani Proofs
- Canonical IR v1 (`kairem-ir`), 1-byte UTF-8 safe `SseDecoder` (`kairem-sse`), 4 Wave 1 protocol codecs (`kairem-proto-openai`, `kairem-proto-anthropic`, `kairem-proto-gemini`, `kairem-proto-ollama`), zero-copy fast-path (`kairem-gateway::pipeline`), `< 50ms` abort propagation (`kairem-gateway::abort`), independent provider wire fixtures, native Ollama NDJSON framing, 16-pair round-trip verification, official Python `openai`/`anthropic` SDK compatibility CI (`sdk-compat`), streaming hot-path optimization (`encode_sse_event_into` + SIMD NDJSON tap, `#154`), and Kani formal verification proofs + `cargo-mutants` exclusions (`#155`, `#157`, `#159`, `#161`).

### Sprint S3 & S3.1 — 2-Tier Key Pool, Routing DSL, Budget Caps, Retries, Circuit Breaker & Hardening (`I-03` Full, `I-09`, `I-17`, `I-18`)

| Area | Key Deliverables | PRs |
| :--- | :--- | :--- |
| Routing Profiles & Model Registry (`I-09`, `I-17`, `I-18`) | Pure `#![forbid(unsafe_code)]` crates `kairem-profiles` (`SpendMode`, `HardBudgetCap`, `QuotaLimits` 85% preemption, `RetryPolicy` bounded backoff+jitter, `CircuitBreakerPolicy`, deterministic `CompiledPolicy`) and `kairem-registry` (`Capabilities`, `CostTier`, ceiling `ModelPricing`, tenant-scoped BYOK uniqueness & isolation) with 4 Kani formal proofs | #167, #176 |
| Redis 7 Per-Lease Lua `EVALSHA` & ACL Tenant Isolation (`I-03`, `I-09`, `I-17`) | Per-lease atomic Lua scripts (`lease_and_reserve.lua`, `record_outcome.lua`, `release_lease.lua`) with `budget_leases`/`probe_leases`/`settled:<lease_id>` idempotency, lazy TTL orphan reaping, over-cap detection, embedded SHA-1 `EVALSHA`/`NOSCRIPT`, mandatory tenant-prefix & ACL `NOPERM` guards, `RedisQuotaStore`, and deterministic offline `InMemoryQuotaStore` in `kairem-storage::lua` | #166, #177 |
| Deterministic Quota-Aware Router (`I-01`, `I-03`, `I-09`, `I-17`, `I-18`) | `kairem-router` (`Router` defaulting to real wall-clock + real backoff sleep, explicit `with_virtual_clock` for tests, RAII cancel-safe `LeaseGuard`, wait-free `ArcSwap` `RouterHandle`, tenant-keyed HMAC prefix affinity, fail-closed `strict-free`/`free-then-paid`/`paid-only`, 85% RPM/TPM/RPD rotation, `BudgetCapExceeded` & `KeyDisabled` alerts, `503`/`400`/`401` error taxonomy) with 4 Kani formal proofs & `88.3%+` mutation kill rate | #168, #171, #178 |
| Gateway Library Integration, Strict EOF, HTTP E2E & S3 Exit Gate (`I-03`, `I-07`, `I-09`, `I-15`, `I-17`, `I-18`) | `kairem-gateway::routing` (`GatewayRouter`, `FirstByteLatch`, redacted `GatewayRouteError`), strict OpenAI `[DONE]` / Anthropic `message_stop` EOF checks, real loopback TCP/HTTP E2E (`http_routing_e2e.rs`), offline suites `i09_retry_breaker.rs`, `i17_zero_unintended_spend.rs`, `i18_key_pool_parity.rs`, `invariant-matrix.json` promotion (`17/19` active), and Nightly `rust-mutation` + `rust-kani` (16/16 proofs across 7 crates). *(Note: `kairem-gateway` is currently at the library boundary; the deployable HTTP server binary is wired in S4/S6 per `BUILD-CONTRACT.md`.)* | #169, #176, #178 |

## 2. Verified Sprint S3 / S3.1 Exit Gate Evidence (Pre-Handoff `main` @ `91abffe`)

### Active Invariant Verifiers (`docs/04-quality/invariant-matrix.json`, `17/19` Active, Zero Skips)
- **`I-01` (Active / Full):** `rust/tests/invariants/i01_zpr.rs`, `rust/crates/kairem-gateway/tests/zpr_dispatch.rs`
- **`I-02` (Active / Full):** `rust/tests/invariants/i02_secret_redaction.rs`, `rust/tests/invariants/i01_zpr.rs`
- **`I-03` (Active / Full):** `rust/tests/invariants/i03_tenant_isolation.rs`, `rust/crates/kairem-gateway/tests/auth_boundary.rs`, `rust/crates/kairem-storage/tests/tenant_schema.sql`, `rust/crates/kairem-storage/examples/redis_smoke.rs`, `rust/crates/kairem-storage/src/lua.rs`
- **`I-04` (Active / Full):** `rust/tests/invariants/i04_ssrf_guard.rs`, `rust/crates/kairem-gateway/tests/ssrf_transport.rs`
- **`I-05` (Active / Full):** `rust/tests/invariants/i05_lossless_fast_path.rs`
- **`I-06` (Active / Full):** `rust/tests/invariants/i06_semantic_integrity.rs`, `rust/crates/kairem-gateway/tests/provider_wire.rs`, `rust/crates/kairem-proto-openai/tests/alternatives.rs`, `rust/crates/kairem-proto-gemini/tests/alternatives.rs`, `rust/crates/kairem-gateway/tests/roundtrip.rs`
- **`I-07` (Active / Full):** `rust/tests/invariants/i07_sse_utf8.rs`, `rust/crates/kairem-gateway/tests/ndjson.rs`, `tests/sdk/test_sdk_streams.py`
- **`I-08` (Active / Full):** `rust/tests/invariants/i08_abort_propagation.rs`, `rust/crates/kairem-gateway/tests/http_abort.rs`
- **`I-09` (Active / Full):** `rust/tests/invariants/i09_retry_breaker.rs`
- **`I-10` (Active / Full):** `rust/tests/invariants/i10_audit_chain.rs`, `rust/crates/kairem-storage/tests/tenant_schema.sql`
- **`I-12` (Active / Full):** `rust/tests/invariants/i12_offline_deterministic.rs`
- **`I-13` (Active / Partial — S5 Python/FE JUnit pending):** `scripts/ci/check_no_skips.py`, `rust/tests/invariants/i12_offline_deterministic.rs`
- **`I-14` (Active / Full):** `scripts/ci/check_invariants.py`
- **`I-15` (Active / Partial — S5 `kairem-storage` pending):** `scripts/ci/run_checks.py`, `scripts/ci/check_mutations.py`, `benchmarks/rust-vs-python/mutation_gate.py`, `scripts/verify.sh`
- **`I-16` (Active / Full):** `scripts/ci/check_action_shas.py`, `scripts/ci/check_single_owner.py`, `scripts/ci/check_path_ownership.py`, `scripts/ci/check_rust_boundaries.py`
- **`I-17` (Active / Full):** `rust/tests/invariants/i17_zero_unintended_spend.rs`
- **`I-18` (Active / Full):** `rust/tests/invariants/i18_key_pool_parity.rs`

### Formal Verification & Nightly Quality Gates
- **Kani Bounded Model Checking (`16/16` proofs verified across 7 crates):** `kairem-ir`, `kairem-security`, `kairem-sse`, `kairem-gateway`, `kairem-profiles`, `kairem-registry`, `kairem-router`.
- **Nightly `cargo-mutants` Coverage (`floor = 80%`):** `kairem-ir`, `kairem-sse`, `kairem-security`, `kairem-profiles`, `kairem-registry`, `kairem-router`.
- **Governance & Crate Boundaries (`I-14`, `I-16`):** `scripts/ci/run_checks.py --self-test`, `scripts/ci/run_checks.py --mode governance`, and `scripts/ci/check_rust_boundaries.py`.

## 3. Next Execution Gate: Sprint S4 Kickoff Pointers

- **Milestone S4 (`Local Node Agent & Outbound-Only Mesh` — `I-11`):**
  - Implement `kairem-node` (`#![forbid(unsafe_code)]`, strictly limited to `kairem-ir`, `kairem-sse`, `kairem-security`, `kairem-proto-openai`, `kairem-proto-ollama` per `check_rust_boundaries.py`).
  - Enforce outbound-only TLS/WebSocket control & inference tunnel from local node to gateway (zero inbound listening ports, zero elevated privileges, least-privilege local Ollama/vLLM loopback bridge).
  - Deliver offline deterministic invariant suite `rust/tests/invariants/i11_node_outbound.rs` and promote `I-11` to `active` / `full` in `docs/04-quality/invariant-matrix.json`.
