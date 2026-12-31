# ADR-012: Test-the-Tests & Rust-vs-Python Reference Oracle

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-13`, `I-14`, `I-15`, `I-19`

## Context

High line-coverage metrics frequently mask tautological tests, silent skips, or broken CI guard scripts. Furthermore, choosing Rust over Python for the proxy data plane (ADR-001) must be continuously justified by reproducible functional parity and objective performance benchmarks.

## Decision

1. **Invariant-to-Test Bijection (`I-14`) & Zero Silent Skips (`I-13`):** Maintain `docs/04-quality/invariant-matrix.json` mapping every system invariant (`I-01..I-19`) 1-to-1 to executable test IDs. CI fails on any unmapped invariant, dangling test ID, or skipped contract test (`#[ignore]`, `pytest.skip`, `xit`).
2. **Test-the-Tests (`I-15`):**
   - Every CI guard/verification script MUST expose a **`--self-test`** mode verifying both positive (compliant) and negative (deliberate fault) fixtures.
   - Run Rust mutation testing (**`cargo-mutants`**) in Nightly/release gates on core security, IR, and routing crates with a **`>= 80%`** mutation-kill floor.
3. **Rust-vs-Python Reference Oracle (`I-19`):** Maintain a clean, idiomatic Python 3.12 (**FastAPI + `uvloop` + `orjson`**) Reference Oracle under `benchmarks/rust-vs-python/` executing identical offline mock upstreams and corpora against `kairem-gateway`:
   - **Parity:** **`100%`** exact functional and semantic output parity (Canonical IR, SSE framing, routing decisions, error mapping).
   - **Performance Floor:** Rust **`>= 2.0x` sustained RPS** (target **`>= 3.0x–4.0x`**), **`<= 1/3` p99 proxy latency overhead** (target `<= 1/4`), and **`<= 1/3` peak RSS RAM** (target `<= 1/4`).

## Alternatives Rejected

- **Line coverage thresholds alone:** Pass even when assertions are deleted or guard scripts silently exit `0`.
- **Self-contained Rust micro-benchmarks without an oracle:** Cannot detect specification drift or quantify the real-world advantage over an optimized Python gateway.

## Consequences

- **Positive:** Eliminates silent CI regressions, guarantees test assertion rigor, and provides auditable proof of Rust's performance and parity value.
- **Trade-off:** Requires keeping the lightweight Python Reference Oracle synchronized with Canonical IR and routing contract changes.

## Verification Gate

- PR meta-tests enforcing `invariant-matrix.json` bijection (`I-14`), zero skips (`I-13`), and `--self-test` execution on all CI scripts (`I-15`).
- Nightly/release gate verifying `cargo-mutants >= 80%` on core crates and `I-19` differential parity (`100%`) + throughput/latency/RSS floors.
