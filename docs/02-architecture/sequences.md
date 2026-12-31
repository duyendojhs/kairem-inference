# Core Execution Sequences

## 1. Two-Tier Key Pool (Redis Lua) & Cross-Provider Failover

Demonstrates UC-02 (pre-emptive 5-key pool rotation) and UC-03 (`deepseek/v4.1-flash` failover honoring `strict-free` vs `free-then-paid`).

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant GW as kairem-gateway
    participant R as kairem-router
    participant RD as Redis 7 (Lua Pool)
    participant P1 as Tier-1 Free (ModelScope)
    participant P2 as Tier-1 Backup / Paid
    participant PG as PostgreSQL 16

    C->>GW: POST /v1/chat/completions (model=deepseek/v4.1-flash, policy)
    GW->>R: Decode IR + reserve tenant budget cap
    R->>RD: EVAL lease_key.lua (pool=modelscope, soft_limit=90%)
    RD-->>R: Lease key_1 (remaining RPM/RPD ok)
    R->>P1: Dispatch upstream request (key_1)
    P1-->>R: HTTP 429 Rate Limit (pre-first-byte)
    R->>RD: EVAL cooldown_and_rotate.lua (key_1 -> cooldown, pick next)
    alt Healthy key_2 available in Free Pool
        RD-->>R: Lease key_2
        R->>P1: Transparent retry (key_2)
        P1-->>GW: 200 OK + SSE stream
        GW-->>C: Stream native SSE chunks (0 client errors)
        GW--)PG: Async settle KairemUsage (0 micro_usd free tier)
    else Free Pool exhausted
        RD-->>R: POOL_EXHAUSTED
        alt policy == strict-free
            R-->>GW: KairemError::PoolExhausted (429/503)
            GW-->>C: Structured error (0 USD billed)
        else policy == free-then-paid (within budget cap)
            R->>P2: Failover to ranked paid provider (IR re-encoded if needed)
            P2-->>GW: 200 OK + SSE stream
            GW-->>C: Stream native SSE chunks (0 client errors)
            GW--)PG: Async settle KairemUsage (micro_usd ledger)
        end
    end
```

## 2. Outbound-Only Personal Local Node (`kairem-node`) Behind NAT

Demonstrates UC-04: zero inbound ports on home/office firewall while serving Claude Code or OpenCode remotely.

```mermaid
sequenceDiagram
    autonumber
    participant LN as kairem-node (Home NAT)
    participant OLL as Local Ollama / vLLM
    participant GW as kairem-gateway (api.kairem.com)
    participant CC as Claude Code / OpenCode

    Note over LN,GW: Boot & Tunnel Registration (Outbound TLS/WSS Only)
    LN->>GW: WSS Connect /v1/nodes/tunnel (Bearer node_token)
    GW-->>LN: 101 Switching Protocols + Session ID
    LN->>GW: Frame::RegisterModels([qwen3-coder:32b, deepseek-r1:14b])
    GW-->>LN: Frame::Ack (heartbeat 15s)

    Note over CC,OLL: Remote Inference Request Over Multiplexed WSS
    CC->>GW: POST /v1/messages (Anthropic SSE, model=local/qwen3-coder:32b)
    GW->>GW: Decode Anthropic -> Canonical IR -> Encode Ollama payload
    GW->>LN: Frame::StreamOpen(req_id, ollama_payload)
    LN->>OLL: POST http://127.0.0.1:11434/api/chat (stream=true)
    loop Every token chunk
        OLL-->>LN: NDJSON chunk
        LN-->>GW: Frame::StreamChunk(req_id, chunk)
        GW-->>CC: Anthropic SSE event (content_block_delta)
    end
    OLL-->>LN: Done + token counts
    LN-->>GW: Frame::StreamEnd(req_id, usage)
    GW-->>CC: message_delta + message_stop
```
