# ADR-004: Declarative Routing DSL, 2-Tier Key Pool & Cross-Provider Failover

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-01`, `I-03`, `I-17`, `I-18`

## Context

Multi-provider inference traffic suffers from rate limits (`429`), regional outages, surprise billing spikes during fallback, and cold KV caches on multi-turn prompts. Ad-hoc imperative routing code makes failover nondeterministic and prone to silent cost or capability regressions.

## Decision

1. **Declarative Routing DSL (YAML/JSON):** Tenants define routing rules in a validated YAML/JSON DSL compiled into immutable policy trees. Selection applies **deterministic tie-breaking** (rule priority → tier order → deterministic weight/hash → lexicographical `(provider_id, key_id)`) so identical states produce identical routes.
2. **2-Tier Key Pool Rotation:**
   - **Tier 1 (Pre-emptive):** Shift traffic away from any provider key reaching **`85%`** of its configured **`RPM/TPM/RPD`** quota windows (required for daily-capped free tiers such as ModelScope) before hitting upstream `429` limits.
   - **Tier 2 (Reactive & Permanent Fault Separation):** Isolate keys returning transient `429`/`5xx` errors into bounded exponential cooldown with jitter, recovering via half-open probes. Treat permanent auth errors (`401`/`403`) distinctly: immediately **disable the key** and emit an operator/tenant alert rather than retrying on cooldown.
3. **Cross-Provider Canonical Model Failover:**
   - **Cost-Tier Guardrail (`I-17`):** Policies declare `strict-free` (MUST fail deterministically rather than spilling onto paid tiers) or `free-then-paid` (permits paid failover only after free pools exhaust).
   - **Capability Parity (`I-18`):** Failover candidates MUST match all capabilities required by the request (tool calling, vision, structured JSON output, context window); incompatible targets are hard-rejected.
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
- Simulation tests verifying `85%` pre-emptive rotation across `RPM/TPM/RPD`, transient `429/5xx` cooldown recovery, and immediate `401/403` key disablement + alert.
- Negative failover tests proving `strict-free` blocks paid spillover (`I-17`), capability mismatch rejects targets (`I-18`), and tenant-keyed prefix hashes isolate tenants (`I-01`, `I-03`).
