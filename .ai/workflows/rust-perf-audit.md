# Rust vs Python Reference Oracle Perf Audit (`rust-perf-audit.md`)

Mandatory diagnostic playbook whenever `kairem-gateway` misses any `I-19` hard floor against the Python 3.12 Reference Oracle under identical offline mock-upstream benchmarks.

## 1. Trigger Thresholds (`I-19`)

Run this full audit if **any** condition fails:
- Functional / semantic parity `< 100%` against the Python Reference Oracle.
- Sustained RPS `< 2.0x` Python Oracle hard floor (engineering target: `>= 3.0x–4.0x`).
- Gateway `p99` proxy overhead `> 1/3` Python Oracle.
- Peak RSS RAM `> 1/3` Python Oracle under sustained streaming concurrency.

## 2. Mandatory 6-Step Diagnostic Protocol

1. **Release Build & LTO Check:** Confirm benchmarks run `--release` with `opt-level = 3`, `lto = "thin"` (or `"fat"`), `codegen-units = 1`, and zero debug assertions or `TRACE`/`DEBUG` log formatting on the hot path.
2. **Criterion Micro-Benchmarks:** Run `cargo bench` isolating Canonical IR translation, 1-byte SSE framing (`I-07`), and lossless fast-path forwarding (`I-05`) to expose per-function regressions before macro load tests.
3. **CPU Flamegraph (`cargo flamegraph`):** Capture production-like load profiles; eliminate hot `Mutex`/`RwLock` contention, redundant `.clone()`, dynamic header/regex recompilation, and unnecessary serialization.
4. **Tokio Async Runtime Audit (`tokio-console`):** Detect executor stalls (any poll `> 1ms`), synchronous I/O or CPU-heavy crypto on async worker threads, channel backpressure stalls, and leaked upstream tasks (`I-08`).
5. **Heap & Allocation Profiling (`dhat-rs`):** Measure allocations on the streaming hot path and enforce **`<= 2` heap allocations per SSE chunk**; reuse `bytes::BytesMut` buffers and slice zero-copy `bytes::Bytes`.
6. **Hard Hot-Path Bans (Immediate Reject on Sight):**
   - **BAN `serde_json::Value` DOM parsing/re-serialization** on the lossless fast-path (`I-05`) and streaming SSE loops.
   - **BAN per-request `reqwest::Client` (or TLS connector) creation** — reuse shared pooled clients with keep-alive, HTTP/2 multiplexing, and connect-time IP-pinned resolvers (`I-04`).

## 3. Audit Exit Gate

Re-run the offline differential + load benchmark suite and attach exact before/after **Parity %**, **RPS ratio**, **p99 overhead ratio**, **peak RSS ratio**, and **`dhat-rs` allocs/chunk** to the PR before requesting `rev-perf` re-review.
