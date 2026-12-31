# 100x Systems Engineering Bar (`aim-100x.md`)

Design every data-plane component to eliminate redundant allocations, network round-trips, and quadratic glue.

## 1. Architecture & Hot-Path Checklist

| Dimension | 100x Engineering Standard | Anti-Pattern Rejected |
| :--- | :--- | :--- |
| **Protocol Translation (`I-06`)** | **Hub-and-Spoke $O(N)$ Canonical IR** — `2N` adapters around 1 strongly-typed IR preserving `tool_call_id`, `roles`, `finish_reason`, and `thinking`/`reasoning` | $O(N^2)$ pairwise protocol converters |
| **Lossless Fast-Path (`I-05`)** | **Zero-Copy `bytes::Bytes` Forwarding** — when ingress == egress without body transform, stream `bytes::Bytes` slices directly with `0` DOM JSON parse | Parsing/re-serializing JSON into `serde_json::Value` on passthrough |
| **Quota & Spend State (`I-09`, `I-17`)** | **Single-RTT Redis `EVALSHA` Lua** — atomically check rate limit, reserve pre-flight budget, and inspect circuit-breaker state in 1 round-trip | Multi-RTT `GET`/`INCR`/`SET` sequences vulnerable to races and tail latency |
| **Cache & Locality** | **Prefix / KV-Cache Affinity Routing** — consistent-hash routing on stable prompt prefixes toward warm vLLM/SGLang or provider KV caches to cut TTFT | Random/round-robin dispatch that destroys prompt-cache hit rates |
| **Gateway Overhead (`I-19`)** | **`< 2ms` p99 Gateway Overhead** — pooled HTTP/2 keep-alive clients, pre-compiled routes/headers, bounded backpressure channels, `< 50ms` abort propagation (`I-08`) | Per-request TCP/TLS handshakes, unbounded queues, blocking calls on Tokio workers |

## 2. Design Review Gate

Before merging any core PR, verify:
1. Does the hot path avoid unnecessary copies, clones, locks, and extra network RTTs?
2. Does failure degrade **fail-closed** for security/spend (`I-04`, `I-17`) without cascading retry storms (`I-09`)?
3. Is every complexity claim backed by an offline deterministic benchmark or micro-test?
