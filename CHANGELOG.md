# Changelog

All notable changes to **Kairem Universal AI Inference Mesh** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Security Vulnerability Disclosures

Security fixes and vulnerability advisories are tracked in dedicated `### Security` entries under each release and published via [GitHub Security Advisories](https://github.com/duyendojhs/kairem-inference/security/advisories). To report a vulnerability privately, follow the coordinated disclosure policy in [`SECURITY.md`](SECURITY.md).

## [Unreleased]

### Added

- **Sprint S0 — Governance, Contracts, ADRs & CI/CD Foundation:**
  - Froze `docs/BUILD-CONTRACT.md` v1.0 defining product boundaries, 19 non-negotiable system invariants (`I-01..I-19`), decision register (`D-01..D-12`), and sprint exit gates (`S0..S6`), alongside `PRIVACY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE` (Apache-2.0), and `AGENTS.md`.
  - Authored requirements, 13-crate Rust modular monolith architecture (`docs/02-architecture/`), STRIDE threat model, test strategy, and Architecture Decision Records `ADR-001` through `ADR-012` with full traceability (`docs/traceability.md`).
  - Established extensible AI harness and path-ownership enforcement (`.ai/ownership.json`, `.ai/skills/*/SKILL.md`, `.ai/prompts/*`, `.ai/templates/review-verdict.md`).
  - Added VPS Docker Compose topology (`compose.yml`, `compose.prod.yml`) and self-tested governance, invariant-bijection, single-owner, no-skips, action-SHA, and doc-consistency CI verifiers (`scripts/ci/`).
  - Implemented smart path-filtered CI (`CI Gate`), Security Gate (Gitleaks, Trivy, Bandit, CodeQL, Dependency Review), OpenSSF Scorecard, and nightly verification workflows with 100% 40-character commit-SHA Action pinning.
- **Sprint S1 — Core Rust Workspace, Security Controls & Quality Gates:**
  - Implemented core Rust crates (`kairem-ir`, `kairem-sse`, `kairem-security`, `kairem-storage`, `kairem-gateway`) enforcing strict acyclic crate boundaries (`I-16`).
  - Delivered offline deterministic test suites enforcing Zero-Prompt-Retention (`I-01`), zero secret leakage with AES-256-GCM + HKDF-SHA256 + `zeroize` BYOK vault (`I-02`), auth and PostgreSQL RLS tenant isolation (`I-03`), SSRF private-IP blocking with connect-time IP pinning (`I-04`), and idempotent usage ledger + keyed HMAC-SHA256 audit hash chain (`I-10`).
  - Verified meta-test and supply-chain invariants (`I-12..I-16`), `I-19` benchmark smoke harness, `cargo-fuzz` fuzzing targets, 100.0% core Rust mutation kill rate in Nightly Verification (`kairem-ir` 13/13, `kairem-sse` 9/9, `kairem-security` 333/333; exceeding the `>= 80%` floor, run `53036995951`), and a zero-warning CI/OpenSSF Scorecard pipeline.
- **Sprint S2 — Multi-Protocol Gateway, Canonical IR, 1-Byte SSE & `< 50ms` Abort (`I-05..I-08`):**
  - Expanded `kairem-ir` with Canonical IR v1 (`RawJson` zero-DOM tool schemas/arguments, `Dialect`, `Role`, `ContentBlock`, `ToolDef`, `FinishReason`, `Usage`, `CanonicalRequest`, `CanonicalResponse`, `StreamEvent`, `ProtocolCodec`) and `kairem-sse` with 1-byte chunk & split multi-byte UTF-8 safe `SseDecoder` + SSE-injection-safe `encode_sse_event` (`#125`, `#130`).
  - Implemented all 4 Wave 1 protocol codec crates (`kairem-proto-openai`, `kairem-proto-anthropic`, `kairem-proto-gemini`, `kairem-proto-ollama`) with `#![forbid(unsafe_code)]`, zero DOM expansion, and 1-byte UTF-8 SSE round-trips (`#126`, `#127`).
  - Wired multi-protocol zero-copy `Cow::Borrowed` fast-path (`kairem-gateway::pipeline`) with redacted `ProtocolError` and immediate `< 50ms` upstream abort propagation (`kairem-gateway::abort`, resilient to full-channel backpressure) (`#128`).
  - Activated offline deterministic invariant suites `i05_lossless_fast_path.rs`, `i06_semantic_integrity.rs` (4x4 matrix), `i07_sse_utf8.rs`, `i08_abort_propagation.rs`, and 3rd `cargo-fuzz` harness `sse_decoder` (`#129`), verified in Nightly run `53052463188` (`kairem-ir` 100.0%, `kairem-sse` 97.5%, `kairem-security` 100.0%; B1 `4.47x`, B3 `55.80x` vs Python).
  - **Sprint S2.1 — Protocol Compatibility, Lifecycles, NDJSON & Official SDK Hardening (`#142`–`#147`, `#149`, `#150`, `#151`):**
    - Added independent literal provider wire fixtures (`provider_wire.rs`, `#142`), fail-closed multi-choice/candidate rejection (`alternatives.rs`, `#143`), sender-EOF cancellation liveness + loopback `http_abort.rs` (`#144`), and bounded `buffer.clamp(1, 64)` backpressure (`#146`).
    - Implemented stateful Anthropic `MessageStream` lifecycle (`content_block_start`/`stop`, `message_stop`), OpenAI `[DONE]` terminal sealing, cumulative usage merging across all egress dialects (`#145`), native Ollama NDJSON framing (`framing.rs`, `ndjson.rs`, `#147`), and 16-pair bidirectional round-trip tests (`GatewayRoute::response_route`, `roundtrip.rs`, `#151`).
    - Added isolated path-filtered `sdk-compat` CI job verifying official Python `openai` and `anthropic` SDKs offline against `sdk_wire` (`#149`), plus `docs/HANDOFF.md` ↔ `docs/04-quality/invariant-matrix.json` guard in `scripts/ci/check_docs_consistency.py` (`#150`), verified in Nightly run `53103303620` (`kairem-ir` 100.0%, `kairem-sse` 97.5%, `kairem-security` 100.0%; B1 `4.43x`, B3 `56.17x`).
  - **Sprint S2 Hardening — Formal Verification & Streaming Hot-Path Perf (`#154`, `#155`, `#157`, `#159`, `#161`):**
    - Optimized SSE framing (`encode_sse_event_into`) and SIMD `memchr` NDJSON wire tapping (`#154`).
    - Added Kani bounded model-checking proofs across `kairem-ir`, `kairem-security`, `kairem-sse`, and `kairem-gateway` with dedicated Nightly `rust-kani` CI job and `cargo-mutants` exclusions (`#155`, `#157`, `#159`, `#161`).
- **Sprint S3 — 2-Tier Key Pool, Routing DSL, Budget Caps, Retries & Circuit Breaker (`I-03` Full, `I-09`, `I-17`, `I-18`):**
  - Implemented Redis 7 two-phase atomic Lua `EVALSHA` scripts (`lease_and_reserve.lua`, `record_outcome.lua`) with tenant-prefix and ACL `NOPERM` isolation (`I-03` promoted to Full), `RedisQuotaStore`, and offline `InMemoryQuotaStore` in `kairem-storage::lua` (`#166`).
  - Added pure `#![forbid(unsafe_code)]` crates `kairem-profiles` (`SpendMode`, `HardBudgetCap`, `QuotaLimits`, `RetryPolicy`, `CircuitBreakerPolicy`, `CompiledPolicy`) and `kairem-registry` (`Capabilities`, `CostTier`, ceiling `ModelPricing`, BYOK-isolated `ModelRegistry`) with Kani formal proofs (`#167`).
  - Implemented `kairem-router` (`Router`, wait-free `ArcSwap` `RouterHandle`, tenant-keyed HMAC prefix affinity, fail-closed tier gating, 85% RPM/TPM/RPD pre-emptive rotation, bounded retries, circuit breaker, 401/403 key disablement) with Kani formal proofs (`#168`).
  - Integrated authenticated routing in `kairem-gateway::routing` (`GatewayRouter`, `FirstByteLatch`, redacted `GatewayRouteError`), delivered offline deterministic invariant suites `i09_retry_breaker.rs`, `i17_zero_unintended_spend.rs`, and `i18_key_pool_parity.rs`, promoted `I-03` (Full), `I-09`, `I-17`, and `I-18` (`17/19` active invariants), and expanded Nightly `rust-mutation` and `rust-kani` (16/16 proofs across 7 crates, `#169`, `#171`).
  - **Sprint S3.1 Hardening (`#176`, `#177`, `#178`):**
    - Enforced strict OpenAI (`[DONE]`) and Anthropic (`message_stop`) stream EOF terminators in `kairem-gateway::pipeline` and scoped `ModelRegistry` BYOK uniqueness & sorting by `tenant_owner` (`#176`).
    - Upgraded Redis 7 Lua settlement (`lease_and_reserve.lua`, `record_outcome.lua`, `release_lease.lua`) to per-lease idempotent `lease_id` tracking (`KEYS[8] = settled:<lease_id>`), lazy TTL orphan reaping for budget and half-open probes, and over-cap detection (`#177`).
    - Added RAII cancel-safe `LeaseGuard`, `OperatorAlert::BudgetCapExceeded`, real wall-clock + real backoff sleep defaults in `Router::new`, fixed `FreeThenPaid` error precedence and `503`/`400`/`401` error taxonomy, updated Kani proofs, and added real loopback TCP/HTTP E2E routing tests (`http_routing_e2e.rs`, `#178`).
- **Sprint S4 — Local Node Agent & Outbound-Only mTLS Mesh (`I-11` Full):**
  - Added versioned `TunnelFrame` wire protocol (`kairem-ir::tunnel`) and constant-time mTLS `ClientCertFingerprint` + short-lived `node_token` authentication with revocation (`kairem-security::node_auth`, `#186`).
  - Implemented multi-tenant mTLS WebSocket reverse-tunnel hub (`kairem-gateway::tunnel::NodeTunnelHub`) with strict tenant isolation (`I-03`), prefix affinity, fast-path & cross-dialect streaming (`I-05`, `I-06`), `< 50ms` `StreamCancel` (`I-08`), and instant `revoke_node` (`#187`).
  - Implemented outbound-only `#![forbid(unsafe_code)]` `kairem-node` agent (`config`, `local_bridge`, `tunnel_client`, CLI) with zero inbound listening sockets, strict `wss://` gateway & `http://` loopback-only Ollama/vLLM bridge, redacted `Zeroizing` credentials, and bounded reconnect backoff (`#188`).
  - Activated offline end-to-end invariant suite `rust/tests/invariants/i11_node_outbound.rs`, promoted `I-11` to `active` / `full` (`18/19` active invariants), expanded Nightly `rust-kani` to `19/19` proofs across 8 crates (`kairem-node` added), and updated `docs/HANDOFF.md` (`#189`).
  - **Sprint S4.1 Hardening (`#194`, `#195`, `#196`, `#197`):**
    - Added bidirectional Hub `Heartbeat` / Node `HeartbeatAck` liveness, Hub inbound idle eviction, and active-session credential expiry revocation (`#194`).
    - Upgraded Redis/in-memory lease reaping to bounded O(log N) ZSET indexing, enforced fail-closed post-dispatch paid settlement (`RouteError::SettlementFailed`, `OperatorAlert::SettlementPending`) and conservative post-first-byte paid billing, added Kani proof `prove_lease_ttl_strictly_exceeds_max_request_timeout` (`20/20` proofs across 8 crates), and suppressed `BudgetCapExceeded` alert spam on `Tier1Free` calls (`#195`).
    - Enforced zero-DOM payload model authorization (`verify_payload_model`) rejecting mismatched or duplicate-key smuggled models before touching local GPUs, added explicit `kairem-node` bridge and `NodeTunnelHub` stream deadlines, and hardened UTF-8 URL validation safety (`#196`).
    - Expanded `i11_node_outbound.rs` and `i17_zero_unintended_spend.rs` with S4.1 end-to-end regression coverage and aligned `docs/HANDOFF.md` and `CHANGELOG.md` (`#197`).
- **Sprint S5 — Python Reference Oracle, Differential Parity, Performance Floors & Storage Mutation Gate (`I-15` Full, `I-19` Full):**
  - Added `#![forbid(unsafe_code)]` Rust `oracle_harness` example (`kairem-gateway`) and pure-stdlib Python 3.12 `benchmarks/rust-vs-python/bench_suite.py` enforcing all 4 `I-19` hard floors (`100%` parity, `>= 2.0x` RPS, `<= 1/3` p99 latency overhead, `<= 1/3` Linux Peak RSS) (`#202`).
  - Implemented pure-stdlib Python 3.12 Reference Oracle (`ml/oracle/{ir_oracle,stream_oracle,router_oracle,corpus,verify_parity}.py`) proving `100%` differential parity across `39/39` corpus cases (`43/43` with `--with-bench`), `>= 80%` branch coverage, zero-skip JUnit XML reporting, and promoted `I-19` to `active` / `full` (`19/19` active invariants) (`#203`).
  - Hardened `kairem-storage` unit tests with RAII non-blocking `MockRedisServer`, parallel `cargo-mutants`, and bounded single-allocation SHA-1 padding (`#204`, `#207`, `#209`).
  - Wired path-filtered `python-oracle` CI job (ruff, `>= 80%` branch coverage, live parity + benchmarks + `I-13` JUnit zero-skip) into `CI Gate`, expanded Nightly `rust-mutation` to `7` crates (`kairem-storage` added) and full `I-19` verification, promoted `I-15` to `full`, narrowed `I-13` pending scope to S6 Frontend only, and updated `docs/HANDOFF.md` (`#205`).
  - **Sprint S5.1 Hardening (`#214`, `#215`, `#216`):**
    - Removed the hardcoded `50ms` idle session expiry wakeup cap in `NodeTunnelHub`, adding `NodeTunnelHubConfig` (`expiry_check_cap_ms: Option<u64>` defaulting to `None`) so production idle sessions sleep up to `heartbeat_interval_ms` (`#214`).
    - Preserved full idempotent settlement summaries (`refunded_micro_usd` + operator alerts) in `record_outcome.lua` and `InMemoryQuotaStore`, enforced fail-closed post-dispatch paid `PricingOverflow` (including `> MAX_LUA_SAFE_INT`), added PostgreSQL migration `0005_settlement_outbox.sql` (`FORCE ROW LEVEL SECURITY`, column-scoped `UPDATE (status, reconciled_at)`) and `kairem_storage::outbox::reconcile_pending_settlements` wired into `Router`, optimized Redis key prefix allocation, migrated `RedisPassword` to `zeroize::Zeroizing<String>`, and killed all 4 actionable surviving `kairem-storage` mutants (`#215`).
    - Enforced 100% symmetric `B4` measurement boundaries (single async runtime entry + in-loop JSON serialization on both sides), added Tier-2 zero-CVE Performance Oracle (`FastAPI + uvloop + pydantic_core` + pooled `httpx`, excluding `orjson <= 3.13.0` due to unpatched Critical/High CVEs) executing `B5` concurrent HTTP SSE proxy benchmarks (`c = 1, 8, 32`) in Nightly, and expanded the differential parity corpus from `39` to `73` deterministic cases (`77/77` with `--with-bench`, `#216`).
- **Sprint S6 — Deployable Gateway Server, Next.js 16 Frontend, Hardened VPS Compose & v1.0 Exit Gate (`I-13` Full — `19/19` Active & Full):**
  - Hardened production VPS `compose.prod.yml`, added non-root multi-stage `infra/docker/gateway.Dockerfile` and `infra/docker/frontend.Dockerfile`, expanded `scripts/ci/verify_compose_env.py` (`48` self-tests, `100%` AST mutation kill score), and authored `docs/05-operations/vps-production-runbook.md` (`#222`).
  - Delivered Next.js 16 (`output: "standalone"`) public site (`kairem.com`) and control plane (`app.kairem.com` under `/app`) with strict CSP/security headers, zero npm CVEs, and `25` zero-skip Vitest tests emitting `frontend/junit.xml` (`#223`).
  - Wired the deployable `kairem-gateway` HTTP/1.1 + mTLS WSS server binary (`--check-config`, `/healthz`, `/readyz`, 4 inference dialects, `< 50ms` abort propagation, `SettlementOutbox` background reconciler, graceful shutdown) and `12` offline chaos/failover integration tests (`server_chaos.rs`, `#224`).
  - Completed the Sprint S6 Exit Gate (`#221`): wired path-filtered `frontend` CI job into `CI Gate` (`check_ci_gate_logic.py`), added the pure-stdlib 62-provider protocol conformance probe (`benchmarks/rust-vs-python/provider_probe.py`) and frontend zero-skip verification to Nightly, registered `docs/05-operations/**` under `wrk-infra` in `.ai/ownership.json`, promoted `I-13` to `full` (`19/19` Active and `19/19` Full), and updated `docs/HANDOFF.md` for v1.0 release readiness.

### Security

- Enforced zero-warning static analysis (`clippy -D warnings`, `cargo-deny`, CodeQL, Trivy, Bandit, Gitleaks) and private vulnerability reporting via `SECURITY.md` and GitHub Security Advisories.

[Unreleased]: https://github.com/duyendojhs/kairem-inference/compare/main...HEAD
