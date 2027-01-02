# Sprint S6 & v1.0 Release Readiness Engineering Handoff Baseline

- **Repository:** `duyendojhs/kairem-inference` (Single Owner: `@duyendojhs`)
- **Contract Baseline:** [`docs/BUILD-CONTRACT.md`](BUILD-CONTRACT.md) **v1.0 (Frozen for S0–S6)**
- **Snapshot Date:** `2027-01-02`
- **Verified `main` SHA (Pre-Handoff):** `9f22b24`

## 1. Completed Milestones (`S0`, `S0.1`, `S0.2`, `S1`, `S2`, `S2.1`, `S3`, `S3.1`, `S4`, `S4.1`, `S5`, `S5.1`, `S6`)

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
| Gateway Library Integration, Strict EOF, HTTP E2E & S3 Exit Gate (`I-03`, `I-07`, `I-09`, `I-15`, `I-17`, `I-18`) | `kairem-gateway::routing` (`GatewayRouter`, `FirstByteLatch`, redacted `GatewayRouteError`), strict OpenAI `[DONE]` / Anthropic `message_stop` EOF checks, real loopback TCP/HTTP E2E (`http_routing_e2e.rs`), offline suites `i09_retry_breaker.rs`, `i17_zero_unintended_spend.rs`, `i18_key_pool_parity.rs`, `invariant-matrix.json` promotion (`17/19` active), and Nightly `rust-mutation` + `rust-kani` (16/16 proofs across 7 crates). | #169, #176, #178 |

### Sprint S4 — Local Node Agent & Outbound-Only mTLS Mesh (`I-11` Full)

| Area | Key Deliverables | PRs |
| :--- | :--- | :--- |
| Tunnel Wire Protocol & mTLS Node Auth (`I-01`, `I-02`, `I-03`, `I-11`) | Versioned binary/JSON `TunnelFrame` codec (`RegisterModels`, `Ack`, `Heartbeat`, `HeartbeatAck`, `StreamOpen`, `StreamChunk`, `StreamEnd`, `StreamCancel`, `StreamError`, `Revoke`) in `kairem-ir::tunnel`, plus constant-time `NodeAuthenticator` binding SHA-256 `ClientCertFingerprint` + short-lived `node_token` digest + `NodeScope` + instant revocation (`check_node_access_policy`) in `kairem-security::node_auth` with 2 Kani formal proofs | #186 |
| Gateway mTLS WSS Tunnel Hub (`I-01`, `I-02`, `I-03`, `I-05`, `I-08`, `I-11`) | `kairem-gateway::tunnel` (`NodeTunnelHub`, `build_mtls_server_config`, `NodeStreamHandle`) enforcing mandatory mTLS client cert verification, single-bearer upgrade auth, tenant-isolated dispatch (`dispatch_http_stream`), deterministic prefix affinity across tenant nodes, zero-DOM fast-path & cross-dialect streaming translation, prioritized `< 50ms` `StreamCancel`, and instant `revoke_node` disconnection | #187 |
| Outbound-Only `kairem-node` Agent & Local Engine Bridge (`I-01`, `I-02`, `I-08`, `I-11`) | `#![forbid(unsafe_code)]` crate `kairem-node` (`config`, `local_bridge`, `tunnel_client`, CLI `main.rs`) with zero inbound listening sockets, strict `wss://` gateway validation, strict `http://` loopback-only Ollama/vLLM bridge (`127.0.0.1`/`localhost`/`::1`), redacted `Zeroizing` credentials, saturating exponential reconnect backoff (`compute_reconnect_delay_ms` Kani proof), and immediate `< 50ms` abort/revocation local GPU halt | #188 |
| Sprint S4 Exit Gate (`I-11` Full & Nightly Kani Expansion) | Real end-to-end offline mTLS + WSS + mock Ollama/vLLM invariant suite `rust/tests/invariants/i11_node_outbound.rs` (covering cross-dialect Anthropic->Ollama, OpenAI fast-path vLLM, cross-tenant & T-04 auth rejection matrix, `< 50ms` revocation & abort local GPU halts, `< 2s` transient reconnect recovery, 2-node prefix affinity, and static zero-listener guard), `invariant-matrix.json` promotion (`18/19` active), and Nightly `rust-kani` expansion (`19/19` proofs across 8 crates) | #189 |
| Sprint S4.1 Hardening — Tunnel Liveness, Storage/Router Fail-Closed & Payload Authz (`I-08`, `I-09`, `I-11`, `I-17`) | Bidirectional Hub `Heartbeat`/`HeartbeatAck`, inbound idle eviction & active credential expiry (`#194`); O(log N) ZSET lease reaping, fail-closed post-dispatch settlement (`SettlementPending`) & conservative post-first-byte paid billing, `lease_ttl_ms > max_request_timeout_ms` Kani proof (`20/20`), and Tier-1 over-cap alert suppression (`#195`); zero-DOM payload model authorization (`verify_payload_model`), local bridge & hub stream deadlines, and UTF-8 URL validation safety (`#196`); plus E2E regression expansion (`i11_node_outbound.rs`, `i17_zero_unintended_spend.rs`) & Handoff/Changelog alignment (`#197`) | #194, #195, #196, #197 |

### Sprint S5 & S5.1 — Python Reference Oracle, Differential Parity, Perf Benchmarks, Billing Integrity & Storage Mutation Gate (`I-15` Full, `I-19` Full)

| Area | Key Deliverables | PRs |
| :--- | :--- | :--- |
| Rust Oracle Harness & 4-Floor Benchmark Suite (`I-19`) | `#![forbid(unsafe_code)]` Rust binary example `rust/crates/kairem-gateway/examples/oracle_harness.rs` (`parity-ir`, `parity-stream`, `parity-router`, `parity-errors`, `bench <B1..B4>`) paired with pure-stdlib Python 3.12 `benchmarks/rust-vs-python/bench_suite.py` (`16/16` self-tests) enforcing all 4 `I-19` hard floors (`100%` parity, `>= 2.0x` RPS, `<= 1/3` p99 overhead, `<= 1/3` Linux Peak RSS) | #202 |
| Pure-Python 3.12 Reference Oracle & Differential Corpus (`I-19` Full) | Stdlib-only `ml/oracle/` (`ir_oracle.py`, `stream_oracle.py`, `router_oracle.py`, `corpus.py`, `verify_parity.py`) proving `100%` exact parity across `73/73` differential cases (`77/77` with `--with-bench`), `>= 80%` branch coverage, `15/15` fault-detecting self-tests, zero-skip JUnit XML output, and promotion of `I-19` to `active` / `full` (`19/19` active invariants) | #203, #216 |
| `kairem-storage` Mutation Gate Hardening (`I-15` Full) | Hardening of `kairem-storage` (`redis.rs`, `lua.rs`, `audit.rs`, `byok.rs`, `outbox.rs`) with RAII non-blocking `MockRedisServer`, bounded single-allocation SHA-1 padding, parallel `cargo-mutants` (`-j 2`), `Zeroizing<String>` `RedisPassword`, and multi-lease reaping coverage (`timeout == 0`) | #204, #207, #209, #215 |
| Sprint S5 Exit Gate — CI/Nightly Wiring & Matrix Promotion (`I-13`, `I-15`, `I-19`) | Path-filtered `python-oracle` CI job (ruff, `>= 80%` branch coverage, live parity + 4-floor bench + `I-13` JUnit zero-skip) wired into `CI Gate` (`check_ci_gate_logic.py`), Nightly `rust-mutation` expansion to `7` crates (`kairem-storage` added) and full `I-19` verification, promotion of `I-15` to `full`, narrowing `I-13` pending scope to S6 Frontend only, and S5 Handoff/Changelog update | #205 |
| Sprint S5.1 Hardening — Billing Integrity, Idle Wakeups & Fair/Concurrent Benchmarks (`I-02`, `I-03`, `I-10`, `I-11`, `I-17`, `I-19`) | Removed `50ms` idle session expiry wakeup cap in `NodeTunnelHub` (`#214`); preserved full idempotent settlement summary (`refunded_micro_usd` + alerts) in `record_outcome.lua` & `InMemoryQuotaStore`, enforced fail-closed post-dispatch `PricingOverflow` (including `> MAX_LUA_SAFE_INT`), added PostgreSQL `0005_settlement_outbox.sql` (`7` FORCE RLS tables, column-scoped `UPDATE (status, reconciled_at)`) + `kairem_storage::outbox::reconcile_pending_settlements` wired into `Router`, optimized Redis key builders & killed 4 actionable storage mutants (`#215`); enforced 100% symmetric `B4` measurement boundaries, added Tier-2 zero-CVE Performance Oracle (`FastAPI + uvloop + pydantic_core` + pooled `httpx`, excluding `orjson <= 3.13.0` due to unpatched Critical/High CVEs) running `B5` concurrent HTTP SSE proxy benchmarks (`c = 1, 8, 32`) in Nightly, and expanded differential corpus to `73` cases (`#216`) | #214, #215, #216 |

### Sprint S6 — Deployable Gateway Server, Next.js 16 Frontend, Hardened VPS Compose & v1.0 Exit Gate (`I-13` Full — `19/19` Active & Full)

| Area | Key Deliverables | PRs / Issue |
| :--- | :--- | :--- |
| Hardened VPS Production Compose & Non-Root Dockerfiles (`I-01`, `I-02`, `I-04`, `I-16`) | Hardened `compose.prod.yml` with read-only filesystems, dropped capabilities, loopback bindings, non-root multi-stage `infra/docker/gateway.Dockerfile` & `infra/docker/frontend.Dockerfile`, `scripts/ci/verify_compose_env.py` (`48` self-tests, `100%` AST mutation score), and `docs/05-operations/vps-production-runbook.md` | #222 |
| Next.js 16 Public Surface & Control Plane (`I-01`, `I-02`, `I-13`, `I-16`) | Standalone Next.js 16 (`output: "standalone"`) public site (`kairem.com`) & control plane (`app.kairem.com` under `/app`) with strict CSP/security headers, 0 npm CVEs, and `25` zero-skip Vitest tests emitting `frontend/junit.xml` | #223 |
| Deployable `kairem-gateway` Server Binary & Chaos Failover (`I-05`, `I-06`, `I-08`, `I-09`, `I-11`, `I-17`) | Deployable `kairem-gateway` HTTP/1.1 + mTLS WSS server binary (`--check-config`, `/healthz`, `/readyz`, 4 inference dialects, `< 50ms` abort propagation, `SettlementOutbox` background reconciler, graceful shutdown) and `12` offline chaos/failover integration tests (`server_chaos.rs`) | #224 |
| Sprint S6 Exit Gate — Frontend CI, 62-Provider Probe & `I-13` Full Promotion (`I-13` Full, `I-14`, `I-15`, `I-16`) | Path-filtered `frontend` CI job (lint, typecheck, zero-skip Vitest JUnit, standalone build) wired into `CI Gate` (`check_ci_gate_logic.py`), pure-stdlib 62-provider protocol conformance probe (`benchmarks/rust-vs-python/provider_probe.py`) + frontend zero-skip verification in Nightly, `.ai/ownership.json` `docs/05-operations/**` ownership, and promotion of `I-13` to `full` (**`19/19` Active and `19/19` Full**) | Issue #221 |

## 2. Verified Sprint S6 Exit Gate Evidence (Pre-Handoff `main` @ `9f22b24`)

### Active Invariant Verifiers (`docs/04-quality/invariant-matrix.json`, `19/19` Active, `19/19` Full, Zero Skips)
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
- **`I-11` (Active / Full):** `rust/tests/invariants/i11_node_outbound.rs`
- **`I-12` (Active / Full):** `rust/tests/invariants/i12_offline_deterministic.rs`
- **`I-13` (Active / Full):** `scripts/ci/check_no_skips.py`, `rust/tests/invariants/i12_offline_deterministic.rs`, `frontend/vitest.config.ts`
- **`I-14` (Active / Full):** `scripts/ci/check_invariants.py`
- **`I-15` (Active / Full):** `scripts/ci/run_checks.py`, `scripts/ci/check_mutations.py`, `benchmarks/rust-vs-python/mutation_gate.py`, `scripts/verify.sh`
- **`I-16` (Active / Full):** `scripts/ci/check_action_shas.py`, `scripts/ci/check_single_owner.py`, `scripts/ci/check_path_ownership.py`, `scripts/ci/check_rust_boundaries.py`
- **`I-17` (Active / Full):** `rust/tests/invariants/i17_zero_unintended_spend.rs`
- **`I-18` (Active / Full):** `rust/tests/invariants/i18_key_pool_parity.rs`
- **`I-19` (Active / Full):** `ml/oracle/verify_parity.py`

### Formal Verification & Nightly Quality Gates
- **Kani Bounded Model Checking (`20/20` proofs verified across 8 crates):** `kairem-ir`, `kairem-security`, `kairem-sse`, `kairem-gateway`, `kairem-profiles`, `kairem-registry`, `kairem-router`, `kairem-node`.
- **Nightly `cargo-mutants` Coverage (`floor = 80%`, `7` crates):** `kairem-ir`, `kairem-sse`, `kairem-security`, `kairem-profiles`, `kairem-registry`, `kairem-router`, `kairem-storage`.
- **Nightly Conformance & Frontend Verification:** `benchmarks/rust-vs-python/provider_probe.py` (62-provider offline conformance + zero-skip JUnit XML), `frontend` lint/typecheck/zero-skip Vitest JUnit/standalone build, and `benchmarks/rust-vs-python/bench_http_b5.py`.
- **Governance & Crate Boundaries (`I-14`, `I-16`):** `scripts/ci/run_checks.py --self-test`, `scripts/ci/run_checks.py --mode governance`, and `scripts/ci/check_rust_boundaries.py`.

## 3. v1.0 Production Readiness & Release Checklist

- **VPS Production Rollout:** Provision the host following [`docs/05-operations/vps-production-runbook.md`](05-operations/vps-production-runbook.md), generate production `.env` secrets, validate with `python3 scripts/ci/verify_compose_env.py` and `kairem-gateway --check-config`, and launch `compose.prod.yml` with non-root read-only containers.
- **Cloudflare DNS & Tunnel Cutover:** Bind `kairem.com` (public surface), `app.kairem.com` (control plane), and `api.kairem.com` / mTLS WSS tunnel ingress behind Cloudflare DNS/Zero Trust Tunnel with strict TLS 1.3 and origin lockdown.
- **Live PostgreSQL 16 & Redis 7 Runtime Activation:** Apply SQL migrations `0001..0005` (`FORCE ROW LEVEL SECURITY` on all 7 tenant tables), provision least-privilege Redis 7 tenant ACL prefixes, verify `/healthz` and `/readyz`, and confirm background `SettlementOutbox` reconciliation metrics.
- **Signed `v1.0.0` Release Tag:** After a green `main` CI Gate, Security Gate, and Nightly Verification run across all `19/19` Full invariants, promote `[Unreleased]` in `CHANGELOG.md` to `[1.0.0]` and cut a signed annotated tag `v1.0.0` under tag protection rulesets.
