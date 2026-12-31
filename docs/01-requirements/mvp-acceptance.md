# MVP Acceptance Criteria (S0–S6)

## 1. Quantified Launch Gates (`BUILD-CONTRACT v1.0`)

| Dimension | Invariants | Metric | Target Threshold | Verification Method |
| :--- | :--- | :--- | :--- | :--- |
| **Gateway Latency** | `I-05`, `I-19` | Added fast-path routing + SSE overhead (p99) | `< 2.0 ms` absolute; `<= 1/3` Python Oracle (`<= 1/4` target) | Offline load harness vs mock upstream (`I-12`) |
| **Failover Reliability** | `I-09`, `I-18` | Client errors on pre-first-byte `429`/`5xx` | `0` errors (`100%` transparent within policy & capability parity) | Fault-injection E2E (ModelScope 5-key `85%` pool + `deepseek/v4.1-flash`) |
| **Rust vs Python Floor** | `I-19` | Sustained RPS, p99 overhead, peak RSS RAM | `>= 2.0x` RPS (`>= 3.0x–4.0x` target); `<= 1/3` p99; `<= 1/3` RSS (`<= 1/4` target) | Differential benchmark suite (`benchmarks/rust-vs-python/`) |
| **Protocol Fidelity** | `I-06`, `I-07` | Golden-fixture parity & 1-byte SSE/UTF-8 safety | `100%` exact parity (OpenAI Chat/Responses, Anthropic, Ollama) | Differential corpus + 1-byte chunk fuzz tests |
| **Secret & Prompt Hygiene** | `I-01`, `I-02`, `I-03` | Zero-Prompt-Retention (`I-01`); zero leaked secrets (`I-02`) | `0` persisted prompts; `0` secret leaks; `zeroize` RAM; strict `tenant_id` | Redaction tests, ADR-005 `AES-256-GCM` tests, secret scan |
| **Budget & Ledger** | `I-10`, `I-17` | Fail-closed cap (`strict-free`, `free-then-paid`, `paid-only`) | `0` unintended spend; `402` on overrun/unset/outage; idempotent ledger | Concurrent Redis `EVALSHA` stress test + HMAC-SHA256 audit verify |
| **Local Node Traversal** | `I-03`, `I-08`, `I-11` | Outbound-only **mTLS + revocable node token** behind NAT | `100%` outbound WSS; `< 50ms` abort propagation; reconnect `< 5 s` | Simulated NAT container test (Ollama & vLLM) + token revocation |

## 2. Sprint Exit Gates (`S0–S6`, Aligned with `BUILD-CONTRACT.md` §4)

| Sprint | Primary Scope | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **S0** | Specs, ADRs (`001..012`), Compose skeleton, Smart CI/CD & Meta-Tests | Frozen `BUILD-CONTRACT v1.0`, `invariant-matrix.json` seeded; `I-12..I-16` enforced |
| **S1** | Core Rust workspace (`ir`, `sse`, `security`, `storage`), Postgres/Redis migrations, Auth/Tenant isolation, BYOK vault | `I-01`, `I-02`, `I-03`, `I-04`, `I-10` green offline; `0` secret leaks in integration logs |
| **S2** | Multi-protocol gateway (`proto-openai` Chat + Responses, `proto-anthropic`, `profiles`), Canonical IR, Fast-Path, 1-byte SSE, Abort | `I-05`, `I-06`, `I-07`, `I-08` green with 1-byte chunk fuzzing & `< 50ms` abort proof |
| **S3** | 2-Tier Key Pool (`85%` `RPM/TPM/RPD`), Routing DSL, Budget Caps (`strict-free`, `free-then-paid`, `paid-only`), Retries & CB | `I-09`, `I-17`, `I-18` green; zero-spend & capability parity proofs passing |
| **S4** | `kairem-node` Outbound mTLS Tunnel, `proto-ollama`, vLLM/SGLang bridge, Local Node Control Plane | `I-11` green; outbound-only mTLS handshake, token revocation & abort verified |
| **S5** | Python Reference Oracle, Differential Parity, Perf Benchmarks & `cargo-mutants` | `I-15`, `I-19` green: `100%` parity, `>= 2.0x` RPS, `<= 1/3` p99, `<= 1/3` peak RSS |
| **S6** | Next.js (`kairem.com` & `app.kairem.com` via `kairem-gateway`), VPS Prod Compose, Chaos & Release Hardening | All `I-01..I-19` green (`0` skips), security audit pass, VPS runbook verified |
