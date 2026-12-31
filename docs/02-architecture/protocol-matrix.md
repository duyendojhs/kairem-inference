# Protocol Compatibility & Client Profile Matrix

## 1. Ingress & Egress Protocol Matrix (Waves 1–3)

| Protocol | Wire Endpoint(s) | Ingress | Egress | Streaming | Tools | Reasoning | Vision | Prompt Cache | Fast-Path | Wave |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **OpenAI Chat** | `/v1/chat/completions` | Yes | Yes | SSE | Yes | Delta/Field | Yes | Usage field | Yes | **W1** |
| **Anthropic Messages** | `/v1/messages` | Yes | Yes | SSE (typed) | Yes | `thinking` + sig | Yes | `cache_control` | Yes | **W2** |
| **OpenAI Responses** | `/v1/responses` | Yes | Yes | SSE (events) | Yes | `reasoning` items | Yes | Usage field | Yes | **W2** |
| **Ollama Native** | `/api/chat`, `/api/generate` | Yes | Yes | NDJSON | Yes | `<think>` / field | Yes | N/A | Yes | **W2** |
| **Gemini Native** | `/v1beta/models/*:generateContent`, `:streamGenerateContent` | Yes | Yes | SSE | Yes | `thought` parts | Yes | CachedContent | Yes | **W3** |

### Cross-Protocol Translation Guarantees

- **Wave 1 (S2):** OpenAI Chat ingress ↔ OpenAI Chat egress (Cloud, Free Key Pools, vLLM/SGLang, `kairem-1`) with lossless fast-path, `I-18` capability checks, and deterministic usage extraction.
- **Wave 2 (S2–S3):** Full cross-translation between OpenAI Chat, OpenAI Responses, Anthropic Messages, and Ollama Native (including `kairem-node` local Ollama & OpenAI/vLLM models) with tool-call ID normalization and reasoning-block preservation.
- **Wave 3 (S3+):** Gemini Native ingress/egress parity, multimodal image/PDF pass-through, and provider-specific prompt-cache hint mapping.

## 2. Client Profiles (`kairem-profiles`)

| Client Profile | Detection Signal | Default Ingress | Key Quirks Normalized | Target Wave |
| :--- | :--- | :--- | :--- | :---: |
| **OpenCode** | `User-Agent` / header | OpenAI Chat / Responses / Anthropic | Strict tool JSON schema sanitization; SSE keepalive under long reasoning | **W2** |
| **Claude Code** | `anthropic-version` + UA | Anthropic Messages | Preserves `thinking` signatures, `cache_control` breakpoints, and `tool_result` ordering | **W2** |
| **Cursor** | `User-Agent` / model tag | OpenAI Chat | Normalizes `stream_options.include_usage` and parallel tool-call index deltas | **W1** |
| **Cline** | `HTTP-Referer` / UA | OpenAI Chat / Anthropic | Maps OpenRouter-style model slugs and ensures non-empty final usage chunk | **W1** |
| **ModelScope** | Egress provider binding | OpenAI Chat (Egress) | Strips unsupported params (`strict`, `store`), enforces 5-key pool pre-emptive rotation & 429 cooldown | **W1** |
| **AgentRouter** | `X-Kairem-Profile` / UA | OpenAI Responses / Chat | Injects `strict-free` / `free-then-paid` routing headers and normalizes error retry hints | **W2** |
