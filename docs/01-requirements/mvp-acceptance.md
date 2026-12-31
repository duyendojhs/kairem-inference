# MVP Acceptance Criteria (S0–S3)

## 1. Quantified Launch Gates

| Dimension | Metric | Target Threshold | Verification Method |
| :--- | :--- | :--- | :--- |
| **Gateway Latency** | Added routing + IR/SSE overhead (p99) | `< 2.0 ms` (non-stream & TTFT overhead) | Load harness against local mock upstream (`benchmarks/rust-vs-python/`) |
| **Failover Reliability** | Client-visible errors on single-key 429 or single-upstream 5xx (pre-first-byte) | `0` errors (`100%` transparent failover within policy) | Fault-injection integration tests (ModelScope 5-key pool + `deepseek/v4.1-flash`) |
| **Rust vs Python Performance** | Sustained RPS & p99 latency ratio vs Python oracle | Rust `>= 2x–4x` RPS; `<= 0.5x` p99 overhead | Differential benchmark suite with identical mocked upstream delay |
| **Protocol Fidelity** | Golden-fixture parity (text, tool calls, reasoning, usage, errors) | `100%` semantic pass across Wave 1–2 protocols | Differential corpus replay (OpenAI Chat/Responses, Anthropic, Ollama) |
| **Secret Hygiene** | Raw API keys, tokens, or KEK/DEK material in logs, errors, traces, or git | `0` leaked secrets | Automated secret scanner + redaction unit/integration assertions |
| **Budget Determinism** | Hard cap enforcement under concurrent requests | Never exceeds cap beyond active in-flight reservation | Concurrent Redis Lua stress test + Postgres ledger reconciliation |
| **Local Node Traversal** | End-to-end streaming from `kairem-node` behind strict NAT | `100%` outbound-only WSS; reconnect `< 5 s` | Simulated NAT container test serving Claude Code / OpenCode fixture |

## 2. Sprint Exit Gates

| Sprint | Milestone Scope | Mandatory Exit Evidence |
| :--- | :--- | :--- |
| **S0** | Specs, ADRs, Build Contract, Compose skeleton, Smart CI | All S0 PRs merged; CI validates formatting, links, and compose config |
| **S1** | Core crates (`ir`, `sse`, `security`, `storage`, `router`, `gateway`) + OpenAI fast-path + Redis Lua key pool | `< 2 ms` p99 overhead; UC-02 5-key rotation passes with `0` client 429s |
| **S2** | Multi-protocol codecs (Anthropic, OpenAI Responses, Ollama), `kairem-profiles`, cross-provider failover, `kairem-node` WSS | UC-01, UC-03 (`strict-free` & `free-then-paid`), and UC-04 pass E2E |
| **S3** | Control plane (`app.kairem.com`), BYOK AES-256-GCM vault, hard budget caps, Python differential benchmark | UC-05 & UC-06 green; `>= 2x–4x` speedup verified; `0` secret leaks |
