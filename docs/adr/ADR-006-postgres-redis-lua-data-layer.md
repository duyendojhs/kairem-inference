# ADR-006: PostgreSQL 16, Redis 7 Atomic Lua & `arc-swap` Data Layer

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-03`, `I-19`

## Context

Each inference request must enforce tenant rate limits, check 2-tier key-pool capacity (`85%` pre-emptive threshold), respect reactive cooldowns, resolve routing policies, and record billing usage—all without incurring database round-trip stalls or race conditions under high concurrency.

## Decision

1. **PostgreSQL 16 (`sqlx`) — System of Record, Zero Hot-Path `SELECT`s:**
   - Authoritative store for tenants, RBAC, routing DSL policies, encrypted BYOK keys, usage ledger, and audit chain using compile-time verified `sqlx` queries.
   - **Zero hot-path `SELECT`s** during inference proxying. Usage and billing records enqueue onto a bounded async channel drained by a batched background writer (`COPY` / multi-row `INSERT`) with graceful shutdown flush.
2. **Redis 7 (`EVALSHA`) — Single-RTT Atomic Lua Script:**
   - Execute tenant rate limiting, 2-tier key-pool selection (`85%` threshold), and cooldown evaluation/updates inside **one atomic `EVALSHA` Lua script (1 RTT)**, eliminating TOCTOU races and multi-step lock contention.
   - Namespace every Redis key strictly under verified `tenant_id` (`I-03`).
3. **`arc-swap` Lock-Free Hot Routing Cache:**
   - Compile control-plane updates (routing DSL, tenant configs, key metadata) into immutable `Arc<RoutingSnapshot>` structures published via `arc-swap`.
   - Proxy workers perform wait-free `load()` reads with zero `RwLock` writer starvation during live config reloads.

## Alternatives Rejected

- **Synchronous Postgres reads/writes per request:** Adds multi-millisecond p99 tail latency and saturates connection pools (`I-19`).
- **Multi-command Redis `GET`/`WATCH`/`MULTI` flows:** Multiplies network RTTs and triggers retry storms on hot key pools.
- **`tokio::sync::RwLock` for routing snapshots:** Causes reader stalls under frequent control-plane writes.

## Consequences

- **Positive:** Sub-millisecond hot-path state checks, atomic quota/key accounting, and resilient decoupled billing persistence.
- **Trade-off:** Policy updates propagate asynchronously (sub-second refresh window); Redis outage requires explicit fail-closed or degraded-policy handling.

## Verification Gate

- Proxy integration test asserting `0` PostgreSQL queries execute during inference request handling.
- Concurrent Redis `EVALSHA` stress test proving 1-RTT atomicity with zero quota overshoot or cooldown bypass under parallel load.
- `arc-swap` concurrent reload benchmark confirming lock-free read stability within `I-19` latency bounds.
