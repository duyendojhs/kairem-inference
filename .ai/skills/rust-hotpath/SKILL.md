---
name: rust-hotpath
description: "Systems-grade Rust hot-path rules: zero-DOM streaming, non-blocking Tokio, pooled TLS, EVALSHA, zeroize, and I-19 perf floor."
---

# Rust Hot-Path Engineering (`I-05`, `I-08`, `I-19`)

`kairem-gateway` is a low-latency proxy. Treat every allocation, lock, and RTT on the request path as a bug candidate.

## 1. Zero-DOM & Allocation Discipline
1. **Ban `serde_json::Value`** on lossless fast-paths (`I-05`) and streaming SSE loops; use `Box<serde_json::value::RawValue>` or zero-copy `bytes::Bytes` / reused `bytes::BytesMut`.
2. Target `<= 2` heap allocations per SSE chunk; avoid `.clone()` on payloads and pre-compile all regexes/headers (`OnceLock`).
3. Configure `tikv-jemallocator` (Linux/macOS) or `mimalloc` (Windows) as global allocator to hold peak RSS `<= 1/3` Python Oracle (`I-19`).

## 2. Tokio Runtime & Connection Pooling
1. **Ban blocking work on Tokio workers:** No synchronous file/DNS/network I/O, heavy sync crypto, or `std::sync::Mutex` held across `.await`; keep poll times `< 1ms`.
2. Build **one shared `reqwest::Client`** per process using `rustls` + `aws-lc-rs`, HTTP/2 multiplexing, pooled keep-alive, and a connect-time IP-pinned resolver (`I-04`).
3. Propagate client disconnects via cancellation tokens/stream drop so upstream requests abort within `< 50ms` (`I-08`).

## 3. Atomic State & Secret Hygiene
1. Execute Redis token-bucket quotas, pre-flight spend reservations, and circuit breakers in **1-RTT atomic Lua `EVALSHA`** (`I-09`, `I-17`).
2. Wrap decrypted BYOK keys and tokens in `zeroize::Zeroizing` and never format secrets into logs, errors, or panic hooks (`I-02`).
3. Respect the acyclic crate DAG (`I-16`)—no reverse dependencies from core crates to gateway binaries.

## 4. Mandatory Verification Gate
- Run `cargo clippy --all-targets -- -D warnings` (zero warnings) and `cargo test --offline`.
- Benchmark against the Python Reference Oracle (`I-19`): prove `100%` output parity, `>= 2.0x` RPS (target `3.0x–4.0x`), `<= 1/3` p99 overhead, and `<= 1/3` peak RSS; on any miss, execute `.ai/workflows/rust-perf-audit.md`.
