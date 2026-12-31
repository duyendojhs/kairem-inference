# Core Use Cases

| ID | Use Case | Primary Actor | Ingress → Egress | Key Invariants |
| :--- | :--- | :--- | :--- | :--- |
| **UC-01** | Multi-Protocol Coding Agent | Developer using OpenCode / Claude Code | Anthropic Messages or OpenAI Responses → any Tier 1–4 provider | Lossless tool-call, reasoning-block, and SSE fidelity via Canonical IR v1 |
| **UC-02** | 5-Key ModelScope Pre-emptive Pool Rotation | Free-tier power user | OpenAI Chat → ModelScope 5-key pool | Redis Lua rotates keys pre-emptively before RPM/RPD exhaustion; 429 triggers atomic cooldown |
| **UC-03** | Cross-Provider Model Failover (`deepseek/v4.1-flash`) | Cost-sensitive API tenant | Any ingress → Free Pool → Paid Pool | Honors `strict-free` (never bills; returns structured `429`/`503`) vs `free-then-paid` (spills to paid within cap) |
| **UC-04** | Personal Local Node Behind Home NAT | Individual with local GPU | Claude Code / OpenCode → `api.kairem.com` → WSS → `kairem-node` | Outbound-only TLS/WSS tunnel; zero port forwarding; local Ollama/vLLM served remotely |
| **UC-05** | BYOK Encrypted Key & Hard Budget Cap | Team / Enterprise admin | Tenant BYOK key → Cloud provider | Keys stored AES-256-GCM encrypted; atomic pre-flight reservation prevents cap overrun |
| **UC-06** | Rust vs Python Differential Benchmark Audit | Core platform engineer | Deterministic corpus → Rust gateway & Python oracle | Identical IR/SSE semantics while proving `>= 2x–4x` Rust throughput and lower p99 latency |

## Detailed Execution Flows

- **UC-01 (Multi-Protocol Coding Agent):** Client points `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL` to `api.kairem.com`. `kairem-profiles` detects client quirks (e.g., Claude Code thinking blocks, OpenCode strict tool schemas), decodes into `KairemRequest`, routes to the optimal provider, and streams back native client SSE events.
- **UC-02 (5-Key ModelScope Pool):** Tenant registers 5 ModelScope API keys in a single pool. Before each dispatch, a Redis Lua script evaluates remaining RPM/RPD windows and leases the healthiest key (`soft_limit = 90%`). If an upstream still returns HTTP 429, the key enters exponential cooldown and the router retries another healthy key before the first byte is flushed.
- **UC-03 (Cross-Provider Failover for `deepseek/v4.1-flash`):** Logical model `deepseek/v4.1-flash` maps to ranked provider bindings (Tier 1 free providers first, Tier 1 paid providers second). Under `strict-free`, exhausting all free keys/providers fails closed with `KairemError::PoolExhausted`. Under `free-then-paid`, the router automatically promotes to the lowest-cost healthy paid provider if tenant budget allows.
- **UC-04 (Personal Local Node):** `kairem-node` establishes an authenticated outbound WSS connection from behind home NAT to `api.kairem.com` and advertises local models. Remote requests from Claude Code or OpenCode are translated to Ollama/OpenAI format, multiplexed over WSS, and streamed back chunk-by-chunk.
- **UC-05 (BYOK & Hard Budget Cap):** Admin uploads a provider key via `app.kairem.com`; `kairem-security` encrypts it with a per-tenant DEK wrapped by the master KEK. Every request reserves worst-case micro-USD in Redis, rejects immediately on `budget_exceeded` (`402`/`429`), and reconciles actual token usage to PostgreSQL post-stream.
- **UC-06 (Differential Benchmark Audit):** CI and release gates replay golden request/stream fixtures against `kairem-gateway` (Rust) and `benchmarks/rust-vs-python/` (Python oracle), verifying zero semantic drift and publishing throughput/p99 speedup reports.
