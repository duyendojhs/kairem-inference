# ADR-007: Outbound Local Node Tunnel Architecture

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-03`, `I-08`, `I-11`

## Context

Developers and teams run local inference engines (Ollama, LM Studio, `llama.cpp`, vLLM, SGLang) on GPU workstations behind home or corporate NAT firewalls. Exposing inbound ports breaks zero-trust security, fails behind CGNAT, and creates unauthorized cross-tenant exposure risks.

## Decision

1. **Outbound-Only mTLS WSS Tunnel (`I-11`):** `kairem-node` initiates an outbound-only WebSocket-over-TLS (`wss://`) connection to `kairem-gateway` (`api.kairem.com` / reserved `tunnel.kairem.com`) using **mutually authenticated TLS (mTLS)** plus a **revocable short-lived `node_token`**. Zero inbound listening ports are opened on the user's host.
2. **Strict Tenant Binding (`I-03`):** The gateway derives `tenant_id` strictly from the verified mTLS client identity and `node_token`, registering local model endpoints exclusively under that tenant's routing scope—preventing cross-tenant dispatch.
3. **Least Privilege & Immediate Revocation (`I-11`):** Node credentials are scoped strictly to inference dispatch for declared local models and carry short lifetimes with instant revocation that drops the active WSS session.
4. **Immediate Abort Propagation (`I-08`):** Client disconnect or cancellation emits a high-priority cancel control frame over the WSS tunnel, instructing `kairem-node` to abort the local Ollama/LM Studio/`llama.cpp`/vLLM/SGLang HTTP/SSE stream within **`< 50ms`** to halt GPU token burn.

## Alternatives Rejected

- **Inbound port forwarding / public VPS reverse proxy per user:** Fails behind NAT/CGNAT and violates `I-11`.
- **Long-lived static bearer keys without mTLS:** Expands blast radius if a workstation secret leaks.
- **HTTP long-polling job queues:** Adds high TTFT latency and breaks token-by-token SSE streaming and `< 50ms` cancellation.

## Consequences

- **Positive:** Seamless zero-port-forwarding local GPU attachment with cryptographic tenant isolation and fast cancellation.
- **Trade-off:** Gateway must track active WSS tunnel heartbeats, backpressure, and graceful reconnect draining.

## Verification Gate

- Offline integration test with a mock `kairem-node` verifying outbound-only mTLS + `node_token` handshake, instant revocation disconnect (`I-11`), cross-tenant routing rejection (`I-03`), and `< 50ms` end-to-end abort propagation (`I-08`).
