# Kairem System Architecture

## 1. Rust 13-Crate Modular Monolith DAG

Kairem's data and control plane runs as a single Rust workspace (Tokio + Axum) split into 13 strictly layered crates.

```mermaid
flowchart TD
    IR[kairem-ir]
    SSE[kairem-sse]
    SEC[kairem-security]

    PO[kairem-proto-openai] --> IR & SSE
    PA[kairem-proto-anthropic] --> IR & SSE
    PG[kairem-proto-gemini] --> IR & SSE
    PL[kairem-proto-ollama] --> IR & SSE

    PROF[kairem-profiles] --> IR
    REG[kairem-registry] --> IR
    STOR[kairem-storage] --> IR & SEC

    RTR[kairem-router] --> IR & REG & STOR & PROF
    GW[kairem-gateway] --> RTR & PO & PA & PG & PL & PROF & REG & STOR & SEC & SSE
    NODE[kairem-node] --> IR & SSE & SEC & PL
```

### Crate Responsibilities & Boundary Rules

| Layer | Crates | Responsibility | Strict Dependency Invariant |
| :--- | :--- | :--- | :--- |
| **L0 — Pure Core** | `kairem-ir`, `kairem-sse` | Canonical IR v1 types, error taxonomy, zero-copy SSE parser/encoder | **ZERO** network (`reqwest`, `hyper`, `axum`) and **ZERO** DB/cache (`sqlx`, `redis`) deps |
| **L1 — Security** | `kairem-security` | AES-256-GCM BYOK envelope crypto, HMAC/API-key auth, log redaction | Pure crypto/bytes; no DB or HTTP server deps |
| **L2 — Protocol Codecs** | `kairem-proto-{openai,anthropic,gemini,ollama}` | Stateless ingress/egress codecs between wire formats and `kairem-ir` | Depend **only** on `kairem-ir` and `kairem-sse`; never on each other or `kairem-storage` |
| **L3 — Domain & State** | `kairem-profiles`, `kairem-registry`, `kairem-storage` | Client quirk normalizers, 62+ provider/model catalog, Postgres 16 + Redis 7 adapters | Non-circular; only `kairem-storage` owns SQL/Redis drivers and Lua scripts |
| **L4 — Routing Engine** | `kairem-router` | 2-tier key pool leasing, failover (`strict-free` / `free-then-paid`), fast-path detector | Protocol-agnostic; operates exclusively on IR + registry + storage traits |
| **L5 — Binaries** | `kairem-gateway`, `kairem-node` | Axum HTTP/SSE/WSS gateway server; standalone outbound-WSS local node daemon | `kairem-node` never pulls `kairem-storage`, Postgres, or Redis |

> **Cycle Guard:** CI enforces acyclic dependencies via `cargo metadata` / `cargo tree` and verifies `kairem-ir` and `kairem-sse` remain free of network/DB crates.

## 2. Deployment Topology

```mermaid
flowchart LR
    Client["Clients (OpenCode / Claude Code / SDKs)"] -->|HTTPS / SSE| Edge["Cloudflare Edge (TLS / WAF)"]
    Edge --> GW["VPS: kairem-gateway (api.kairem.com)"]
    Edge --> Web["VPS: Next.js (kairem.com & app.kairem.com)"]
    GW --> PG["PostgreSQL 16 (Ledger, BYOK, Tenants)"]
    GW --> RD["Redis 7 (Lua Key Pool, Caps, CB)"]
    GW -->|HTTPS / SSE| T13["Tier 1-3 Upstreams (62+ Cloud, vLLM/SGLang, kairem-1)"]
    Node["Tier 4: kairem-node (Behind Home NAT)"] -->|Outbound WSS| GW
    Node --> Local["Local Ollama / vLLM / llama.cpp"]
    Web --> PG
```

## 3. Python Sidecar & Verification Role

Python is intentionally kept **out of the hot inference path** and serves two specialized roles:

- **`ml/` (Offline Intelligence & Pricing Sync):** Periodic provider pricing synchronization, latency/quality scoring models, and routing weight recommendations written back to `kairem-registry` / PostgreSQL 16.
- **`benchmarks/rust-vs-python/` (Differential Oracle & Benchmark Suite):** Reference Python implementation and deterministic load/replay harness that verifies 100% IR/SSE equivalence and audits Rust's `>= 2x–4x` throughput advantage over Python.
