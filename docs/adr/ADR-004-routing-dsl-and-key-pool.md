# ADR-004: Declarative Routing DSL, 2-Tier Key Pool & Cross-Provider Failover

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-01`, `I-03`, `I-09`, `I-17`, `I-18`

## Context

Multi-provider inference traffic suffers from rate limits (`429`), regional outages, surprise billing spikes during fallback, and cold KV caches on multi-turn prompts. Ad-hoc imperative routing code makes failover nondeterministic and prone to silent cost or capability regressions.

## Decision

1. **Declarative Routing DSL (YAML/JSON):** Tenants define routing rules in a validated YAML/JSON DSL compiled into immutable policy trees. Selection applies **deterministic tie-breaking** (rule priority → tier order → deterministic weight/hash → lexicographical `(provider_id, key_id)`) so identical states produce identical routes.
2. **2-Tier Key Pool Rotation:**
   - **Tier 1 (Pre-emptive):** Shift traffic away from any provider key reaching **`85%`** of its configured **`RPM/TPM/RPD`** quota windows (required for daily-capped free tiers such as ModelScope) before hitting upstream `429` limits.
   - **Tier 2 (Reactive, Circuit Breaker & Retry Guardrails, `I-09`):** Enforce bounded retries with exponential backoff + jitter and per-upstream circuit breakers. **Silent retry/failover is permitted ONLY before the first response byte/SSE token is emitted**, and **never retries `4xx` except `408` and `429`**. Isolate keys returning transient `429`/`5xx` into bounded cooldown with half-open probe recovery; treat permanent auth errors (`401`/`403`) distinctly by immediately **disabling the key** and emitting an operator/tenant alert.
3. **Cross-Provider Canonical Model Failover:**
   - **Spend Modes & Cost-Tier Guardrail (`I-17`):** Support exactly three spend policies: `strict-free` (Tier 1 free/promo keys only; MUST fail deterministically rather than spilling onto paid tiers), `free-then-paid` (Tier 1 first, then Tier 2 paid failover **only with a configured hard cap + atomic pre-flight budget reservation**), and `paid-only` (Tier 2 paid keys **only with a configured hard cap + atomic pre-flight budget reservation**). Both paid fallback and `paid-only` **fail closed** if the hard cap is unset or the budget store is unreachable.
   - **Capability Parity (`I-18`):** Failover candidates MUST match all capabilities required by the request (`tools`, `vision`, `context_window`, structured JSON output); incompatible targets are skipped/hard-rejected deterministically.
4. **Prefix / KV-Cache Affinity (`I-01`, `I-03`):** Compute a **tenant-keyed `HMAC-SHA256` / `BLAKE3`** prefix fingerprint over normalized system/prefix turns (retaining zero raw prompt text per ADR-003 and preventing cross-tenant prefix correlation) and apply consistent hashing to route repeated prefixes to warm upstream KV-cache endpoints while healthy.

## Alternatives Rejected

- **Embedded JS/Lua user scripts on hot path:** Introduces sandboxing vulnerabilities and unbounded latency.
- **Reactive-only `429` retry loops:** Amplifies p99 latency spikes under burst load.
- **Unconstrained fallback chains:** Silently escalates free traffic to paid models (`I-17`) or drops tool calls (`I-18`).

## Consequences

- **Positive:** Predictable cost ceilings, higher effective throughput via pre-emptive rotation, and improved TTFT via prefix affinity.
- **Trade-off:** DSL compilation and capability metadata must be validated before hot-swap publication.

## Verification Gate

- Property tests proving deterministic DSL tie-breaking across shuffled input lists.
- Simulation tests verifying `85%` pre-emptive rotation across `RPM/TPM/RPD`, pre-first-byte-only retry and no retry on `4xx` except `408`/`429` (`I-09`), transient `429/5xx` cooldown recovery, and immediate `401/403` key disablement + alert.
- Negative failover tests proving `strict-free` blocks paid spillover, `free-then-paid`/`paid-only` fail closed without a configured hard cap (`I-17`), capability mismatch rejects targets (`I-18`), and tenant-keyed prefix hashes isolate tenants (`I-01`, `I-03`).
