# Core Execution Sequences

## 1. Two-Tier Key Pool (`EVALSHA` Lua) & Cross-Provider Failover

Demonstrates UC-02 (`85%` `RPM/TPM/RPD` pre-emptive 5-key rotation, `I-09`) and UC-03 (`deepseek/v4.1-flash` failover across `strict-free`, `free-then-paid`, and `paid-only` with `I-17` fail-closed spend cap).

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant GW as kairem-gateway
    participant R as kairem-router
    participant RD as Redis 7 (EVALSHA)
    participant P1 as Tier-1 Free (ModelScope)
    participant P2 as Tier-2 Paid / BYOK
    participant ST as kairem-storage (Async Writer)
    participant PG as PostgreSQL 16

    C->>GW: POST /v1/chat/completions (Bearer key, model=deepseek/v4.1-flash, policy)
    GW->>GW: Verify tenant_id (I-03); Fast-Path check (decode IR only if cross-protocol, I-05)
    GW->>R: Route plan (tenant_id, policy, required_capabilities I-18)
    Note over R,RD: paid-only skips Tier-1 and reserves Tier-2 cap directly (402 fail-closed if unset/exceeded/Redis down, I-17)
    R->>RD: EVALSHA lease_and_reserve.lua (tenant_id, pool=modelscope, soft=85% RPM/TPM/RPD, reserve_micro_usd)
    RD-->>R: OK (key_1 leased + reservation_id)
    R->>P1: Dispatch upstream (key_1)
    P1-->>R: HTTP 429 (pre-first-byte, I-09)
    R->>RD: EVALSHA record_outcome.lua (key_1 -> 429 cooldown)
    R->>RD: EVALSHA lease_and_reserve.lua (tenant_id, retry free pool, reuse reservation_id — no double-debit)
    alt Healthy key_2 available in Free Pool
        RD-->>R: Lease key_2
        R->>P1: Transparent retry (key_2)
        P1-->>GW: 200 OK + SSE stream
        GW-->>C: Stream SSE (0 client errors)
        GW->>RD: EVALSHA record_outcome.lua (reconcile/refund reservation_id)
        GW--)ST: Enqueue bounded idempotent usage (0 micro_usd, I-01/I-10)
        ST--)PG: Batch insert ledger + HMAC audit
    else Free Pool exhausted
        RD-->>R: POOL_EXHAUSTED
        alt policy == strict-free
            R->>RD: EVALSHA record_outcome.lua (release reservation_id)
            R-->>GW: KairemError::PoolExhausted (429)
            GW-->>C: 429 PoolExhausted (0 USD billed, I-17)
        else policy == free-then-paid (or paid-only entry)
            R->>RD: EVALSHA lease_and_reserve.lua (tenant_id, paid pool, worst_case_micro_usd)
            alt Cap unset, exceeded, or Redis unreachable (I-17)
                RD-->>R: BUDGET_EXCEEDED / FAIL_CLOSED
                R-->>GW: KairemError::BudgetExceeded (402)
                GW-->>C: 402 BudgetExceeded (fail-closed)
            else Paid budget reserved
                RD-->>R: OK (paid key leased + reservation_id)
                GW->>GW: Decode IR + encode P2 protocol (only if cross-protocol, I-05/I-06)
                R->>P2: Failover dispatch
                P2-->>GW: 200 OK + SSE stream
                GW-->>C: Stream SSE (0 client errors)
                GW->>RD: EVALSHA record_outcome.lua (reconcile actual vs reserved micro_usd)
                GW--)ST: Enqueue bounded idempotent usage (I-01/I-02/I-10)
                ST--)PG: Batch insert ledger + HMAC audit
            end
        end
    end
```

## 2. Outbound-Only Personal Local Node (`kairem-node`) Behind NAT

Demonstrates UC-04 (`I-03` tenant isolation, `I-08` `< 50ms` abort, `I-11` outbound-only **mTLS + revocable node token**) serving local Ollama (`kairem-proto-ollama`) or local vLLM/`llama.cpp` (`kairem-proto-openai`).

```mermaid
sequenceDiagram
    autonumber
    participant LN as kairem-node (Home NAT)
    participant LOC as Local Ollama / vLLM (127.0.0.1)
    participant GW as kairem-gateway (api.kairem.com)
    participant CC as Claude Code / OpenCode

    Note over LN,GW: Boot & Authenticated Tunnel (Outbound mTLS + Revocable Node Token, I-11)
    LN->>GW: mTLS WSS Connect /v1/nodes/tunnel (client cert + Bearer revocable node_token)
    GW->>GW: Verify mTLS cert + revocable node_token -> bind session to tenant_id (I-03, I-11)
    GW-->>LN: 101 Switching Protocols + Session ID
    LN->>GW: Frame::RegisterModels([ollama:qwen3-coder:32b, openai:vllm-deepseek])
    GW-->>LN: Frame::Ack (heartbeat 15s)

    Note over CC,LOC: Remote Inference Over Multiplexed WSS (Tenant-Scoped)
    CC->>GW: POST /v1/messages (Bearer api_key, model=local/qwen3-coder:32b)
    GW->>GW: Auth api_key -> assert tenant_id == node.tenant_id (I-03, I-11)
    GW->>GW: Decode Anthropic -> IR -> Encode Ollama (proto-ollama) or OpenAI (proto-openai)
    GW->>LN: Frame::StreamOpen(req_id, target_proto, payload)
    LN->>LOC: POST /api/chat (Ollama NDJSON) or /v1/chat/completions (vLLM SSE)
    loop Every token frame (kairem-sse, I-07; client cancel aborts < 50ms, I-08)
        LOC-->>LN: NDJSON / SSE chunk
        LN-->>GW: Frame::StreamChunk(req_id, chunk)
        GW-->>CC: Anthropic SSE (content_block_delta)
    end
    LOC-->>LN: Done + token counts
    LN-->>GW: Frame::StreamEnd(req_id, usage)
    GW-->>CC: message_delta + message_stop
```
