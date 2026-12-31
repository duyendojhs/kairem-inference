---
name: protocol-adapter
description: "Multi-protocol translation playbook for OpenAI, Anthropic, Gemini, Ollama, and client/provider profiles with I-05..I-07 guarantees."
---

# Multi-Protocol Adapter Playbook (`I-05`, `I-06`, `I-07`)

Governs translation across OpenAI Chat/Responses, Anthropic Messages, Gemini, Ollama, and client/provider profiles (OpenCode, Claude Code, Cursor, ModelScope, AgentRouter).

## 1. Check Lossless Fast-Path First (`I-05`)
1. Compare normalized ingress protocol + profile against selected upstream egress protocol.
2. When ingress equals egress and no field mutation, tool rewrite, or header-to-body injection is required, bypass Canonical IR completely.
3. Forward raw `bytes::Bytes` frames with `0` full DOM JSON parse/re-serialization; only inspect minimal routing metadata (`model`, `stream`) via streaming/raw slicing.

## 2. Canonical IR Semantic Integrity (`I-06`)
When cross-protocol translation is required, map strictly through Canonical IR v1:
- **Tool calls:** Preserve exact `tool_call_id`, function name, JSON argument string, and multi-turn tool result correlation.
- **Roles & blocks:** Preserve system/developer/user/assistant/tool roles and multimodal parts without silent drops.
- **Reasoning & finish:** Preserve `thinking`/`reasoning` blocks (and signatures if present) and map `finish_reason` (`stop`, `length`, `tool_calls`, `content_filter`) deterministically.
- **Profile quirks:** Isolate client/provider-specific headers, usage shapes, or endpoint paths in dedicated profile adapters—never pollute core IR.

## 3. Streaming & Retry Boundaries (`I-07`, `I-08`, `I-09`)
1. Feed SSE parsers arbitrary **1-byte chunks** and split multi-byte UTF-8 sequences; buffer incomplete UTF-8/lines cleanly without corruption or panic.
2. Emit upstream abort within `< 50ms` on client drop (`I-08`).
3. Allow silent failover/retry **only before the first response byte/SSE token** is written (`I-09`).

## 4. Golden Fixtures & Differential Gate (`I-12`, `I-19`)
- Add offline golden request, non-stream response, 1-byte SSE stream, and error-mapping fixtures for every protocol/profile.
- Run differential parity tests against the Python Reference Oracle and require `100%` exact semantic match.
