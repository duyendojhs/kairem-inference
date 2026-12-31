# ADR-006: PostgreSQL 16, Redis 7 Atomic Lua & `arc-swap` Data Layer

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-03`, `I-09`, `I-10`, `I-17`, `I-19`

## Context

Each inference request must enforce tenant rate limits, check 2-tier key-pool capacity (`85%` pre-emptive threshold across `RPM/TPM/RPD`), reserve micro-USD budgets, track circuit-breaker and reactive cooldown state (`I-09`), resolve routing policies, and record idempotent billing/audit records (`I-10`)—all without incurring database round-trip stalls or race conditions under high concurrency.

## Decision

1. **PostgreSQL 16 (`sqlx`) — System of Record, Zero Hot-Path `SELECT`s (`I-10`):**
   - Authoritative store for tenants, RBAC, routing DSL policies, encrypted BYOK keys, **idempotent usage ledger (`ON CONFLICT (request_id) DO NOTHING`)**, and keyed **HMAC-SHA256 (`KAIREM_AUDIT_HMAC_SECRET`) audit hash chain** using compile-time verified `sqlx` queries.
   - **Zero hot-path `SELECT`s** during inference proxying. Usage and billing records enqueue onto a bounded async channel drained by a batched background writer (`COPY` / multi-row `INSERT` with `request_id` idempotency) and graceful shutdown flush.
   - **Bounded-Channel Overflow & Backpressure:** When the usage channel reaches high-watermark capacity, apply async backpressure (never silently drop billable usage); if sustained DB outage exceeds the buffer timeout, spill serialized metadata-only ledger batches to a local WAL fallback (zero prompt text per `I-01`) and emit critical alerts until PostgreSQL recovers.
2. **Redis 7 (`EVALSHA`) — Two-Phase Atomic Lua Scripts (`I-09`, `I-17`):**
   - **Phase 1 — Pre-Dispatch (`lease_and_reserve.lua`, 1 atomic RTT):** Scoped strictly by verified `tenant_id` (`I-03`), atomically evaluates `RPM/TPM/RPD` rate limits, checks per-upstream circuit-breaker state (`I-09`), reserves worst-case micro-USD budget (`I-17`), and selects an eligible key below the `85%` pre-emptive threshold—eliminating TOCTOU races.
   - **Phase 2 — Post-Outcome (`record_outcome.lua`, 1 atomic RTT):** Reconciles actual token/micro-USD usage (refunding unused reservation) and updates circuit-breaker / key health (`I-09`): places transient `429/5xx` keys into reactive cooldown or flags permanent `401/403` keys for immediate disablement and alerting (ADR-004).
   - **Fail-Closed Budget & Outage Policy (`I-17`):** All paid modes (`free-then-paid` paid fallback and `paid-only`) MUST **fail closed** both when **Redis is unavailable (`503`)** AND when **no hard budget cap is configured**; never allow unmetered paid dispatch.
3. **`arc-swap` Lock-Free Hot Routing Cache:**
   - Compile control-plane updates (routing DSL, tenant configs, key metadata) into immutable `Arc<RoutingSnapshot>` structures published via `arc-swap`.
   - Proxy workers perform wait-free `load()` reads with zero `RwLock` writer starvation during live config reloads.

## Alternatives Rejected

- **Synchronous Postgres reads/writes per request:** Adds multi-millisecond p99 tail latency and saturates connection pools (`I-19`).
- **Multi-command Redis `GET`/`WATCH`/`MULTI` flows:** Multiplies network RTTs and triggers retry storms on hot key pools.
- **`tokio::sync::RwLock` for routing snapshots:** Causes reader stalls under frequent control-plane writes.

## Consequences

- **Positive:** Sub-millisecond hot-path state checks, atomic quota/key accounting, and resilient decoupled billing persistence.
- **Trade-off:** Policy updates propagate asynchronously (sub-second refresh window); fail-closed Redis enforcement trades availability for strict `I-17` budget safety during cache outages.

## Verification Gate

- Proxy integration test asserting `0` PostgreSQL queries execute during inference request handling, validating `request_id` idempotent ledger deduplication & HMAC-SHA256 audit chain (`I-10`), and verifying bounded-channel backpressure/WAL spillover on DB stall.
- Concurrent Redis `EVALSHA` stress test proving `lease_and_reserve.lua` and `record_outcome.lua` maintain 1-RTT atomicity for `RPM/TPM/RPD`, circuit-breaker transitions (`I-09`), and micro-USD budgets, plus negative tests confirming fail-closed (`503` on Redis outage and hard reject on unset paid cap per `I-17`).
- `arc-swap` concurrent reload benchmark confirming lock-free read stability meeting the `I-19` throughput floor and `< 2.0 ms` p99 latency ceiling.
