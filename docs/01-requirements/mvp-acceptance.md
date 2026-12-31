# MVP Acceptance Criteria (S0–S3)

## 1. Quantified Launch Gates

| Dimension | Invariants | Metric | Target Threshold | Verification Method |
| :--- | :--- | :--- | :--- | :--- |
| **Gateway Latency** | `I-08` | Added routing + IR/SSE overhead (p99) | `< 2.0 ms` (non-stream & TTFT) | Load harness vs local mock upstream (`benchmarks/rust-vs-python/`) |
| **Failover Reliability** | `I-18` | Client errors on single-key `429` or `5xx` (pre-first-byte) | `0` errors (`100%` transparent within policy & capability parity) | Fault-injection E2E (ModelScope 5-key `85%` pool + `deepseek/v4.1-flash`) |
| **Rust vs Python Perf** | `I-08` | Sustained RPS & p99 latency vs Python oracle | `>= 2.0x` hard floor (`>= 3.0x–4.0x` target) RPS; `<= 0.5x` p99 | Differential benchmark suite with identical mocked upstream delay |
| **Protocol Fidelity** | `I-18` | Golden-fixture parity (text, tools, reasoning, usage, errors) | `100%` semantic pass across Wave 1–2 protocols | Differential corpus replay (OpenAI Chat/Responses, Anthropic, Ollama) |
| **Secret & Prompt Hygiene** | `I-01`, `I-03` | Raw keys, prompts, or KEK/salt material in logs/errors/git | `0` leaked secrets; zero prompt retention; `zeroize` RAM | Secret scanner + redaction tests + ADR-005 `AES-256-GCM` tests |
| **Budget Determinism** | `I-17` | Fail-closed hard cap enforcement under concurrency | Never exceeds cap; `402` on overrun; exact refund on `record_outcome.lua` | Concurrent Redis `EVALSHA` stress test + `kairem-storage` ledger audit |
| **Local Node Traversal** | `I-03`, `I-11` | E2E streaming from `kairem-node` behind strict NAT | `100%` outbound WSS; strict `tenant_id` match; reconnect `< 5 s` | Simulated NAT test serving Claude Code / OpenCode via Ollama & vLLM |

## 2. Sprint Exit Gates

| Sprint | Milestone Scope | Mandatory Exit Evidence |
| :--- | :--- | :--- |
| **S0** | Specs, ADRs (`ADR-001..006`), Build Contract, Compose skeleton, Smart CI | All S0 PRs merged; CI validates formatting, links, and compose config |
| **S1** | L0/L1 core crates (`kairem-ir`, `kairem-sse`, `kairem-security`) + Python oracle `B1/B3` fixtures & harnesses | Zero network/DB deps in `ir`/`sse`; `Box<RawValue>` IR tests; ADR-005 crypto + `zeroize` + `B1/B3` baseline green |
| **S2** | `kairem-proto-{openai,anthropic}`, `kairem-profiles`, `kairem-registry`, `kairem-router`, `kairem-storage`, `kairem-gateway` | `< 2.0 ms` p99 fast-path; UC-01/02/03 pass with `0` client `429`s, `I-17` fail-closed `402`, and `I-18` parity |
| **S3** | `kairem-proto-ollama`, `kairem-node` (WSS), Control Plane (`app.kairem.com` → `kairem-gateway`), BYOK vault, full differential audit | UC-04/05/06 green; `>= 2.0x` hard floor (`>= 3.0x–4.0x` target) verified; `0` secret/prompt leaks (`I-01`) |
