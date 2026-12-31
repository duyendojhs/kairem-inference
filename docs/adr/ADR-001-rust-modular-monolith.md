# ADR-001: Rust Modular Monolith & Polyglot Boundaries

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-05`, `I-16`, `I-19`

## Context

Kairem proxies high-concurrency streaming AI inference across heterogeneous providers while enforcing strict tenant isolation, cryptographic key handling, and `< 2.0 ms` p99 total gateway overhead. The system also requires ML scoring, local engine integration (vLLM/SGLang), offline evaluations, a reference oracle, and a web control plane.

## Decision

1. **Rust Modular Monolith:** Build the core control and data plane as a 13-crate Cargo workspace on `tokio` + `axum` with a strict acyclic crate DAG (`I-16`; canonical DAG defined in [`docs/02-architecture/architecture.md`](../02-architecture/architecture.md)). Both `kairem-gateway` and `kairem-node` share compile-time contracts via `kairem-ir` and `kairem-security`.
2. **Strict Polyglot Boundaries:**
   - **Rust:** All synchronous inference proxying, routing, auth, crypto, rate limiting, and node transport.
   - **Python 3.12:** Strictly confined to ML scoring, vLLM/SGLang orchestration, offline eval harnesses, pricing sync, and the Reference Oracle—never on the synchronous proxy hot path.
   - **Next.js:** Control plane (`app.kairem.com`) and public web (`kairem.com`) only.
3. **Mandatory Runtime Tuning & Banned Anti-Patterns:**
   - **No `serde_json::Value` DOM** allocation or traversal on the proxy hot path (`I-05`); use typed zero-copy deserialization, raw `bytes::Bytes` streaming, or **`Box<serde_json::value::RawValue>`** exclusively for opaque JSON Schema pass-through fields (e.g., `ToolDef.input_schema`).
   - **No blocking calls** (sync I/O, heavy crypto/compression loops) on Tokio worker threads.
   - **No per-request `reqwest::Client`** instantiation (`Client::new` or `Client::builder()...build()`); share pooled keep-alive HTTP clients.
   - **Allocator:** Enable `tikv-jemallocator` (Unix) or `mimalloc` (Windows) globally to prevent heap fragmentation under long-lived SSE streams.
   - **Release Builds:** Compile production binaries with `--release`, LTO enabled, and `codegen-units = 1`.

## Alternatives Rejected

- **Python/FastAPI gateway:** Fails `I-19` tail-latency and memory ceilings under high-concurrency SSE streaming.
- **Go gateway:** GC stop-the-world pauses degrade p99 latency under large concurrent byte buffers.
- **Distributed microservices per provider:** Adds internal serialization hops, network jitter, and operational sprawl before scale justifies separation.

## Consequences

- **Positive:** Single-binary deployment, shared type safety across gateway and node, deterministic low-latency streaming.
- **Trade-off:** Longer Rust clean-build times (mitigated by 13-crate workspace caching and path-filtered CI).

## Verification Gate

- `cargo check --workspace` and `cargo clippy --workspace -- -D warnings`.
- CI static check verifying the acyclic crate DAG (`I-16`), banning `reqwest::Client::new` and `reqwest::Client::builder()...build()` in request handlers, and banning `serde_json::Value` in hot-path proxy crates (`I-05`; allowing `Box<serde_json::value::RawValue>` only for opaque schemas).
- `I-19` Rust-vs-Python benchmark suite proving `< 2.0 ms` p99 total gateway overhead, throughput at or above the `>= 2.0x` contract floor, and `<= 1/3` p99 overhead & peak RSS vs the Python Reference Oracle.
