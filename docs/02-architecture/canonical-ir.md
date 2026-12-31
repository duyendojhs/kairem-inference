# Canonical IR v1 & Lossless Fast-Path

## 1. Hub-and-Spoke Translation Model

Instead of maintaining $O(N^2)$ pairwise translators across 5+ protocols, `kairem-gateway` invokes ingress codecs into `kairem-ir` (skipped on Fast-Path) and egress codecs from `kairem-ir` ($O(2N)$ adapters).

```mermaid
flowchart LR
    I1[OpenAI Chat/Resp] --> IR((Canonical IR v1))
    I2[Anthropic Messages] --> IR
    I3[Gemini / Ollama] --> IR
    IR --> E1[Tier 1 Cloud/Free]
    IR --> E2[Tier 2-3 vLLM / kairem-1]
    IR --> E3[Tier 4 kairem-node]
```

## 2. Canonical IR v1 Core Schema (`kairem-ir`)

> **Zero-DOM Rule:** `kairem-ir` forbids `serde_json::Value` on the hot path; untyped JSON payloads use `Box<RawValue>` (`serde_json::value::RawValue`) to eliminate heap-tree allocation overhead.

| Type | Key Fields | Purpose & Normalization Rules |
| :--- | :--- | :--- |
| `KairemRequest` | `id`, `model`, `system: Vec<ContentBlock>`, `messages: Vec<KairemMessage>`, `tools: Vec<ToolDef>`, `tool_choice`, `required_capabilities: CapabilityFlags`, `params`, `stream: bool`, `routing_policy`, `client_profile`, `raw_body: Option<Bytes>` | Unified request envelope; hoists all system prompts into `system` in deterministic order; `required_capabilities` enforces `I-18` provider/model parity |
| `KairemMessage` | `role: System \| User \| Assistant \| Tool`, `content: Vec<ContentBlock>`, `name: Option<String>` | Ordered multi-part conversation turn; ingress codecs hoist `System` turns into `KairemRequest.system` |
| `ContentBlock` | `Text(String)`, `Image { source, media_type }`, `ToolUse(ToolCall)`, `ToolResult { call_id, content, is_error }`, `Reasoning(ReasoningBlock)`, `Opaque { vendor, payload: Box<RawValue> }` | Typed union preventing loss of multimodal, tool, or vendor-specific blocks without `serde_json::Value` |
| `ToolDef` | `name`, `description`, `input_schema: Box<RawValue>`, `strict: bool` | Raw-JSON-preserving tool schema normalized across OpenAI/Anthropic/Gemini |
| `ToolCall` | `id`, `name`, `arguments_json: String` | Deterministic tool invocation ID and JSON arguments payload |
| `ReasoningBlock` | `thinking_text`, `summary: Option<String>`, `signature: Option<String>`, `budget_tokens: Option<u32>` | Preserves extended thinking text and cryptographic signatures (e.g., Anthropic/Claude Code) |
| `KairemStreamEvent` | `MessageStart`, `TextDelta`, `ReasoningDelta`, `ToolCallDelta`, `Usage(KairemUsage)`, `MessageStop { reason }`, `Error(KairemError)` | Provider-neutral incremental stream event emitted by `kairem-sse` (SSE + Ollama NDJSON) |
| `KairemUsage` | `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `reasoning_tokens`, `cost_micro_usd` | Exact integer accounting unit (`1 USD = 1_000_000 micro_usd`) for `I-17` ledger settlement |
| `KairemError` | `code`, `http_status`, `retryable: bool`, `provider_code`, `message`, `failover_hint` | Normalized taxonomy (`RateLimited`, `PoolExhausted`, `BudgetExceeded`, `Upstream5xx`, `InvalidRequest`); upstream `message` is scrubbed of secrets/prompts (`I-01`) before emission or logging |

## 3. Lossless Fast-Path Conditions

When protocol translation is unnecessary, `kairem-gateway` + `kairem-router` activate the **Lossless Fast-Path** (skipping full IR decode/re-encode) to maintain `< 2.0 ms` p99 overhead.

All **four** conditions must hold simultaneously:
1. **Protocol Identity:** `ingress_protocol == egress_protocol` (e.g., OpenAI Chat → OpenAI Chat, Anthropic → Anthropic).
2. **Zero Profile Mutation:** `kairem-profiles` requires no schema rewrite, thinking-block adaptation, or system-message hoisting beyond target model ID substitution.
3. **Zero Content Middleware:** No system-prompt injection, response filter, or cross-protocol tool-ID remapping is enabled on the route.
4. **Streaming Tap Only:** Upstream SSE/NDJSON frames forward directly through `kairem-sse`'s zero-copy usage tap (extracting `KairemUsage` without full JSON DOM parsing).

> **Failover Guarantee:** Pre-first-byte errors (`429`, `5xx`, timeout) cleanly abort fast-path dispatch and re-enter `kairem-router` failover—invoking full IR decode in `kairem-gateway` only if the backup upstream uses a different protocol.
