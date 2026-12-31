# Kairem Universal AI Inference Mesh — Build Contract

- **Version:** `1.0`
- **Status:** `Frozen for S0–S6`
- **Owner:** `@duyendojhs` (`duyendojhs/kairem-inference`)
- **Scope:** Authoritative engineering contract governing product boundaries, invariants (`I-01..I-19`), 2-tier key pool policy, `I-19` performance floor, decision register (`D-01..D-12`), and sprint exit gates (`S0–S6`).

---

## 1. Product Boundary & Runtime Stack

**Kairem Universal AI Inference Mesh** provides unified multi-protocol AI routing, deterministic cost accounting, 2-tier key-pool orchestration, and cryptographic auditability across cloud providers and self-hosted local inference nodes.

### Domains & Surfaces

| Surface | Domain | Responsibility |
| :--- | :--- | :--- |
| Public & Docs | `kairem.com` | Public landing site, pricing, and developer documentation |
| Chat & Dashboard | `app.kairem.com` | Interactive chat workspace, tenant console, BYOK vault, routing policies, analytics |
| Multi-Protocol API | `api.kairem.com` | High-throughput inference gateway (OpenAI, Anthropic, Gemini, Responses, Embeddings) |
| Reserved Scale Subdomains | `tunnel.kairem.com`, `staging-api.kairem.com`, `status.kairem.com`, `docs.kairem.com` | Reserved for outbound local-node tunnels, staging API, public status, and standalone docs |

### Core Technology Stack & Deployment Posture

- **Data Plane & Control Plane:** Rust Modular Monolith comprising `kairem-gateway` (Axum/Tokio multi-protocol proxy, Canonical IR translator, router, 2-tier key pool, ledger writer) and `kairem-node` (outbound-only local inference bridge). Crate dependencies form a strict acyclic DAG (`I-16`).
- **Primary Store:** PostgreSQL 16 (tenant config, encrypted BYOK vault, routing DSL policies, idempotent usage ledger, keyed HMAC-SHA256 audit chain).
- **Hot State & Quotas:** Redis 7 with atomic Lua scripts (token-bucket rate limits, atomic spend/budget caps, circuit-breaker state, ephemeral route health).
- **ML, Local Inference & Reference Oracle:** Python 3.12 (routing/quality scoring ML, vLLM/SGLang workers, and the deterministic Python Reference Oracle validating `I-19`).
- **Frontend:** Next.js (`kairem.com` and `app.kairem.com`).
- **Deployment Topology:** VPS Docker Compose first (`compose.yml` + `compose.prod.yml` behind edge TLS/tunnel). Kubernetes is deferred until fleet scale reaches `>= 3–5` dedicated GPU nodes.

### 2-Tier Key Pool & Spend Policy (`I-17`, `I-18`)

| Policy Mode | Pool Eligibility | Failover & Budget Rule |
| :--- | :--- | :--- |
| `strict-free` | Tier 1 (Free / Promo keys) only | Never fails over to Tier 2 paid keys under any error or rate-limit condition; zero unintended spend |
| `free-then-paid` | Tier 1 first, then Tier 2 (Tenant BYOK / Paid) | Paid failover requires a configured cap + **atomic pre-flight budget reservation/debit**; **fail-closed** if budget store is unreachable or cap is unset |
| `paid-only` | Tier 2 (Tenant BYOK / Paid) only | Requires a configured cap + **atomic pre-flight budget reservation/debit** before dispatch; **fail-closed** if budget store is unreachable or cap is unset |

- **Capability Parity (`I-18`):** Failover candidates must satisfy every requested model capability (`tools`, `vision`, `context_window`) before dispatch; incompatible candidates are skipped deterministically.

### Rust vs Python Reference Oracle Floor (`I-19`)

| Benchmark Dimension | Hard Gate Floor | Engineering Target | Scope |
| :--- | :--- | :--- | :--- |
| Functional & Semantic Output | `100%` exact parity | `100%` exact parity | Canonical IR, SSE framing, routing decisions, error mapping |
| Sustained Throughput (RPS) | `>= 2.0x` Python Oracle | `>= 3.0x–4.0x` Python Oracle | Identical offline mock upstream & hardware profile |
| Proxy Latency Overhead (`p99`) | `<= 1/3` Python Oracle | `<= 1/4` Python Oracle | Gateway-added overhead excluding mock upstream wait |
| Peak Memory Footprint (RSS) | `<= 1/3` Python Oracle | `<= 1/4` Python Oracle | Measured under sustained streaming concurrency |

---

## 2. Non-Negotiable System Invariants (`I-01`..`I-19`)

Every invariant below is mandatory across `S0–S6` and mapped bijectively (`I-14`) in `docs/04-quality/invariant-matrix.json`.

| ID | Invariant | Mandatory Contract & Enforcement |
| :--- | :--- | :--- |
| **I-01** | Zero-Prompt-Retention by default | Prompts, completions, tool payloads, and embeddings stay in volatile memory only; zero persistence to DB, logs, or telemetry unless the tenant explicitly opts into encrypted trace storage. |
| **I-02** | Zero Secret Leakage | Never log, trace, return, or persist plaintext `Authorization`, `x-api-key`, `sk-*`, BYOK provider keys, or node tokens; scrub sensitive memory (`zeroize`) and redact at every boundary. |
| **I-03** | Strict Tenant Isolation | `tenant_id` is resolved strictly from a verified authentication token or mTLS client identity—never from request body, query params, or untrusted headers; every DB and Redis key/query is tenant-scoped. |
| **I-04** | SSRF & Private-IP Blocking | Enforce HTTPS/port allowlist, **connect-time validated IP pinning** (no DNS-rebinding TOCTOU), and re-validation on every HTTP redirect hop; block `0.0.0.0/8`, `::`, `::ffff:0:0/96`, loopback, RFC1918, link-local/metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT, IPv6 ULA, and multicast/reserved (`224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `ff00::/8`). |
| **I-05** | Lossless Fast-Path | Achieve `0` full DOM JSON parse/re-serialization on the hot path whenever ingress protocol equals egress protocol and no body transformation is required. |
| **I-06** | Cross-Protocol Semantic Integrity | Preserve `tool_call_id`, message `roles`, `finish_reason`, and `thinking`/`reasoning` blocks losslessly across OpenAI, Anthropic, Gemini, and Canonical IR translations. |
| **I-07** | 1-Byte SSE Chunk & UTF-8 Safety | Streaming SSE parsers and framers must handle arbitrary 1-byte chunk boundaries and split multi-byte UTF-8 sequences without corruption, truncation, or panic. |
| **I-08** | Immediate Abort Propagation | Client disconnect or request cancellation must cancel the in-flight upstream HTTP/SSE stream within `< 50ms` to halt token burn and free sockets immediately. |
| **I-09** | Bounded Retry & Circuit Breaker | Enforce bounded retries with exponential backoff + jitter and per-upstream circuit breakers; silent retry/failover is permitted **only before the first response byte/SSE token is emitted**; never retry `4xx` except `408` and `429`. |
| **I-10** | Idempotent & Tamper-Evident Usage/Audit Hash Chain | Usage ledger writes are idempotent per `request_id`; security and billing audit records form a keyed **HMAC-SHA256** (`KAIREM_AUDIT_HMAC_SECRET`) chain with a signed head anchor verifiable offline. |
| **I-11** | Local Node Outbound-Only & Least Privilege | `kairem-node` connects strictly outbound over mutually authenticated TLS (no inbound listening ports required) using least-privilege, revocable node credentials. |
| **I-12** | Offline Deterministic PR Tests | All PR CI test suites execute 100% offline with deterministic mocks/fixtures; zero live network calls to external providers are permitted in PR CI. |
| **I-13** | Zero Silent Skips | Zero `#[ignore]`, `pytest.skip`, `xit`, or conditional test bypasses are allowed in invariant or contract test suites; enforced statically in CI. |
| **I-14** | Invariant-to-Test Bijection | Every invariant `I-01..I-19` maps bijectively to executable test IDs in `docs/04-quality/invariant-matrix.json`; unmapped invariants or dangling test IDs fail CI. |
| **I-15** | Test-the-Tests | Verify test effectiveness via Rust mutation testing (`cargo-mutants`) on critical crates and mandatory `--self-test` modes (proving positive + negative cases) on all CI guard scripts. |
| **I-16** | Boundary, 40-char Action SHA Pin & Single-Owner `duyendojhs` Lock | Enforce crate DAG boundaries, 100% 40-char commit SHA pinning for third-party GitHub Actions, and single-owner repository/commit attribution (`duyendojhs`). |
| **I-17** | Zero Unintended Spend | `strict-free` never fails over to paid tiers; `free-then-paid` (paid fallback) and `paid-only` enforce **atomic pre-flight budget reservation/debit** (race-free under concurrency) and **fail-closed** if the budget store is unreachable or no hard cap is configured. |
| **I-18** | Tenant Key Pool Isolation & Capability Parity | Tenant BYOK pools are cryptographically and logically isolated per tenant; candidate failover models must match requested capabilities (`tools`, `vision`, `context_window`). |
| **I-19** | Rust vs Python Reference Oracle Differential & Performance Floor | `kairem-gateway` achieves `100%` output parity against the Python Reference Oracle plus hard floor `>= 2.0x` RPS (target `>= 3.0x–4.0x`), `<= 1/3` p99 overhead, and `<= 1/3` peak RSS RAM. |

---

## 3. Compact Decision Register (`D-01`..`D-12`)

Authoritative rationale and trade-offs live under `docs/adr/` (`ADR-001` through `ADR-012`).

| Decision | Summary | ADR | Linked Invariants |
| :--- | :--- | :--- | :--- |
| **D-01** | Rust Modular Monolith (`kairem-gateway` + `kairem-node`) with acyclic crate DAG | `ADR-001` | `I-05`, `I-16`, `I-19` |
| **D-02** | Canonical IR v1 with zero-DOM lossless fast-path and 1-byte SSE framing | `ADR-002` | `I-05`, `I-06`, `I-07` |
| **D-03** | Zero-Prompt-Retention (ZPR) default with opt-in encrypted trace storage | `ADR-003` | `I-01`, `I-02` |
| **D-04** | Declarative Routing DSL, 2-tier Key Pool (`strict-free`, `free-then-paid`, `paid-only` fail-closed pre-flight reserve), capability parity | `ADR-004` | `I-09`, `I-17`, `I-18` |
| **D-05** | Multi-Tenant isolation & BYOK vault (AES-256-GCM + HKDF-SHA256 + `zeroize`) | `ADR-005` | `I-02`, `I-03`, `I-18` |
| **D-06** | PostgreSQL 16 relational core + Redis 7 Lua atomic quota/budget/breaker scripts | `ADR-006` | `I-09`, `I-10`, `I-17` |
| **D-07** | Outbound-only mTLS tunnel & least-privilege tokens for `kairem-node` | `ADR-007` | `I-08`, `I-11` |
| **D-08** | Defense-in-depth SSRF & private-IP guard (allowlist, post-DNS, connect-time IP pinning, redirects) | `ADR-008` | `I-04` |
| **D-09** | Idempotent usage ledger & keyed HMAC-SHA256 (`KAIREM_AUDIT_HMAC_SECRET`) audit chain with signed head anchor | `ADR-009` | `I-10` |
| **D-10** | Edge + VPS Docker Compose topology; defer Kubernetes until `>= 3–5` GPU nodes | `ADR-010` | `I-04`, `I-11` |
| **D-11** | Path-filtered CI/CD, 40-char Action SHA pinning, single-owner `duyendojhs` lock | `ADR-011` | `I-12`, `I-13`, `I-16` |
| **D-12** | Test-the-Tests (`cargo-mutants`, `--self-test`) & Rust-vs-Python Reference Oracle | `ADR-012` | `I-14`, `I-15`, `I-19` |

---

## 4. Sprint Gates (`S0`..`S6`)

| Sprint | Primary Scope | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **S0** | Specs, ADRs (`001..012`), Compose skeleton, Smart CI/CD & Meta-Tests | Frozen `BUILD-CONTRACT v1.0`, `invariant-matrix.json` seeded, `I-12`, `I-13`, `I-14`, `I-15`, `I-16` enforced, `CI Gate` + `Security Gate` green on `main` |
| **S1** | Core Rust workspace, Postgres/Redis migrations, Auth/Tenant isolation, BYOK vault | `I-01`, `I-02`, `I-03`, `I-04`, `I-10` green offline; zero secret leaks in integration logs |
| **S2** | Multi-protocol gateway, Canonical IR, Lossless Fast-Path, 1-byte SSE, Abort propagation | `I-05`, `I-06`, `I-07`, `I-08` green with fuzz/1-byte chunk tests and `< 50ms` abort proof |
| **S3** | 2-Tier Key Pool, Routing DSL, Budget Caps, Retries & Circuit Breaker | `I-09`, `I-17`, `I-18` green; `strict-free` zero-spend proof and capability parity matrix passing |
| **S4** | `kairem-node` Outbound Tunnel, vLLM/SGLang bridge, Local Node Control Plane | `I-11` green; outbound-only mTLS handshake, revocation, and abort propagation verified |
| **S5** | Python Reference Oracle, Differential Parity, Perf Benchmarks & `cargo-mutants` | `I-15`, `I-19` green: `100%` oracle parity, `>= 2.0x` RPS, `<= 1/3` p99 overhead, `<= 1/3` RSS |
| **S6** | Next.js `kairem.com` & `app.kairem.com`, VPS Prod Compose, Chaos & Release Hardening | All `I-01..I-19` green (`0` skips), full security audit pass, VPS production runbook verified |

---

## 5. Amendment & Conflict Resolution Rule

1. **Contract Supremacy:** During `S0–S6`, `docs/BUILD-CONTRACT.md` v1.0 is frozen. All code, tests, infrastructure, and CI workflows must conform to `I-01..I-19`.
2. **ADR Supersession:** Modifying any invariant, stack boundary, or frozen decision requires a new accepted ADR (`docs/adr/ADR-NNN.md`) explicitly declaring `Supersedes: ADR-XXX` (or the exact clause in `BUILD-CONTRACT.md`), followed by a versioned contract PR (`v1.x`) updating `docs/04-quality/invariant-matrix.json`.
3. **No Silent Hacks:** Silently weakening assertions, introducing test skips (`I-13`), relaxing CI gates, or hacking around frozen invariants in code is strictly prohibited and constitutes a release-blocking defect.
