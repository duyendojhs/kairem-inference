# Kairem System Architecture

## 1. Rust 13-Crate Modular Monolith DAG

Kairem's data and control plane runs as a single Rust workspace (Tokio + Axum) split into 13 strictly layered crates (`I-16`).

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
    NODE[kairem-node] --> IR & SSE & SEC & PL & PO
```

### Crate Responsibilities & Boundary Rules

| Layer | Crates | Responsibility | Strict Dependency Invariant |
| :--- | :--- | :--- | :--- |
| **L0 — Pure Core** | `kairem-ir`, `kairem-sse` | Canonical IR v1 (`Box<RawValue>`, `I-05`/`I-06`), zero-copy 1-byte SSE & Ollama NDJSON line framing (`I-07`) | **ZERO** network (`reqwest`, `hyper`, `axum`) and **ZERO** DB/cache (`sqlx`, `redis`) deps |
| **L1 — Security** | `kairem-security` | `AES-256-GCM` (`HKDF-SHA256` + AAD + `zeroize`) BYOK crypto, auth/mTLS/HMAC, log redaction (`I-02`, `I-03`) | Pure crypto/bytes; no DB or HTTP server deps |
| **L2 — Protocol Codecs** | `kairem-proto-{openai,anthropic,gemini,ollama}` | Stateless ingress/egress codecs (OpenAI Chat & Responses, Anthropic, Gemini, Ollama) ↔ `kairem-ir` | Depend **only** on `kairem-ir` and `kairem-sse`; never on each other or `kairem-storage` |
| **L3a — Profiles & Catalog** | `kairem-profiles`, `kairem-registry` | Client quirk normalizers (OpenCode, Claude Code, Cursor, Cline, ModelScope, AgentRouter); 62+ provider catalog (`arc-swap`) | Depend only on `kairem-ir`; zero SQL/Redis or network deps |
| **L3b — Storage** | `kairem-storage` | PostgreSQL 16 bounded async idempotent writer (`I-10`), HMAC audit chain, Redis 7 `EVALSHA` Lua scripts | Only crate owning SQL/Redis drivers and Lua scripts |
| **L4 — Routing Engine** | `kairem-router` | 2-tier key pool (`85%` `RPM/TPM/RPD`), `strict-free`/`free-then-paid`/`paid-only` (`I-17`), capability parity (`I-18`), fast-path | Protocol-agnostic; operates exclusively on IR + registry + profiles + storage traits |
| **L5 — Binaries** | `kairem-gateway`, `kairem-node` | Axum Inference + Control API + mTLS WSS hub; standalone outbound-WSS local node daemon (Ollama + OpenAI/vLLM, `I-11`) | `kairem-node` never pulls `kairem-storage`, Postgres, or Redis |

> **Cycle Guard (`I-16`):** CI enforces acyclic dependencies via `cargo metadata` / `cargo tree` and verifies `kairem-ir` and `kairem-sse` remain free of network/DB crates.

## 2. Deployment Topology

```mermaid
flowchart LR
    Client["Clients (OpenCode / Claude Code / SDKs)"] -->|HTTPS / SSE| Edge["Cloudflare Edge (TLS / WAF)"]
    Edge --> GW["VPS: kairem-gateway (Inference + Control API)"]
    Edge --> Web["VPS: Next.js (kairem.com & app.kairem.com)"]
    Web -->|Control API| GW
    GW --> PG["PostgreSQL 16 (Ledger, BYOK, Tenants)"]
    GW --> RD["Redis 7 (EVALSHA Lua Pool, Caps, CB)"]
    GW -->|HTTPS / SSE| T13["Tier 1-3 Upstreams (62+ Cloud, vLLM/SGLang, kairem-1)"]
    Node["Tier 4: kairem-node (Behind Home NAT)"] -->|Outbound mTLS WSS| GW
    Node --> Local["Local Ollama / vLLM / llama.cpp"]
```

> **Control Plane Boundary:** Next.js (`app.kairem.com`) never connects directly to PostgreSQL; all auth, BYOK `AES-256-GCM` writes (`I-02`), budget updates, and `arc-swap` hot reloads flow through the Rust Control API inside `kairem-gateway`.

## 3. Python Sidecar & Verification Role

Python 3.12 stays **out of the hot inference path** and serves two specialized roles:

- **`ml/` (Offline Intelligence & Pricing Sync):** Provider pricing sync, latency/quality scoring, and routing weights written via the Control API / PostgreSQL 16.
- **`benchmarks/rust-vs-python/` (Differential Oracle, `I-19`):** Reference Python oracle verifying `100%` IR/SSE parity plus hard floor `>= 2.0x` RPS (target `>= 3.0x–4.0x`), `<= 1/3` p99 overhead, and `<= 1/3` peak RSS RAM (`<= 1/4` target).
