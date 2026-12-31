# Kairem Product Brief

## 1. Vision & Surfaces

Kairem is a universal AI inference mesh that unifies cloud APIs, free-tier pools, self-hosted GPUs, and personal local machines behind one deterministic, multi-protocol gateway.

| Surface | Domain | Responsibility |
| :--- | :--- | :--- |
| Public Web | `https://kairem.com` | Documentation, model catalog, latency/cost benchmarks, and pricing |
| Control Plane | `https://app.kairem.com` | Tenant management, BYOK vaults, key pools, routing policies, and cost ledger |
| Inference API | `https://api.kairem.com` | Multi-protocol inference gateway (OpenAI, Anthropic, Gemini, Ollama) and WSS node hub |

## 2. Four-Tier Compute Mesh

| Tier | Compute Pool | Routing & Execution Role |
| :--- | :--- | :--- |
| **Tier 1 — Cloud & Free (62+ Providers)** | Public commercial & free-tier endpoints (e.g., ModelScope, OpenRouter, DeepSeek, Groq, Google, Anthropic) | 2-tier Redis Lua key-pool rotation and automatic cross-provider failover |
| **Tier 2 — Self-Hosted GPU** | Dedicated `vLLM` / `SGLang` inference clusters | Predictable throughput for high-volume or privacy-sensitive enterprise workloads |
| **Tier 3 — Kairem Native** | First-party hosted `kairem-1` model family | Low-latency baseline and fallback tier managed directly by Kairem |
| **Tier 4 — Personal Local Nodes** | User hardware running `kairem-node` behind home/office NAT | Zero-cost local inference (Ollama/llama.cpp/vLLM) exposed securely via outbound WSS |

## 3. Core Capabilities

- **Hub-and-Spoke Protocol Translation:** Speak any major coding-agent protocol at ingress and dispatch to any backend via Canonical IR v1 with a lossless fast-path when protocols match.
- **Deterministic Financial & Quota Control:** Atomic pre-flight quota/key leasing in Redis 7 and append-only micro-USD settlement in PostgreSQL 16.
- **BYOK Zero-Trust Security:** Per-tenant `AES-256-GCM` encryption (`HKDF-SHA256` derived keys + `zeroize` RAM, `I-02`), zero-prompt-retention default (`I-01`), and fail-closed hard budget caps (`I-17`).
- **Verifiable Performance:** Rust modular monolith hot path continuously audited against a Python differential oracle.

## 4. Explicit Anti-Goals (MVP)

- **No model training or fine-tuning platform:** Kairem routes inference; it does not orchestrate GPU training jobs.
- **No GPU cloud hypervisor:** Kairem connects to existing `vLLM`/`SGLang` endpoints rather than provisioning bare-metal VMs.
- **No proprietary client SDK lock-in:** Clients use standard OpenAI, Anthropic, Gemini, or Ollama endpoints unchanged.
- **No stateful agent runtime or IDE fork:** Kairem serves OpenCode, Claude Code, Cursor, and Cline as a stateless inference mesh.
- **No plaintext key storage or best-effort billing:** Unencrypted upstream secrets and post-hoc soft-only spending limits are out of spec.
