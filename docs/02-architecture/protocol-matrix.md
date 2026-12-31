# Protocol Compatibility & Client Profile Matrix

## 1. Ingress & Egress Protocol Matrix (Waves 1–3, `S2–S6`)

| Protocol | Wire Endpoint(s) | Ingress | Egress | Streaming | Tools | Reasoning | Vision | Prompt Cache | Fast-Path | Wave / Sprint |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **OpenAI Chat** | `/v1/chat/completions` | Yes | Yes | SSE | Yes | Delta/Field | Yes | Usage field | Yes | **W1 (`S2`)** |
| **OpenAI Responses** | `/v1/responses` | Yes | Yes | SSE (events) | Yes | `reasoning` items | Yes | Usage field | Yes | **W1 (`S2`)** |
| **Anthropic Messages** | `/v1/messages` | Yes | Yes | SSE (typed) | Yes | `thinking` + sig | Yes | `cache_control` | Yes | **W1 (`S2`)** |
| **Ollama Native** | `/api/chat`, `/api/generate` | Yes | Yes | NDJSON | Yes | `<think>` / field | Yes | N/A | Yes | **W2 (`S4`)** |
| **Gemini Native** | `/v1beta/models/*:generateContent`, `:streamGenerateContent` | Yes | Yes | SSE | Yes | `thought` parts | Yes | CachedContent | Yes | **W3 (`S5+`)** |

### Cross-Protocol Translation Guarantees (`I-05`, `I-06`, `I-07`, `I-18`)

- **Wave 1 (`S2` Multi-Protocol Gateway):** OpenAI Chat, OpenAI Responses, and Anthropic Messages ingress/egress with Canonical IR v1 cross-translation, Lossless Fast-Path (`I-05`), 1-byte SSE safety (`I-07`), and `< 50ms` abort propagation (`I-08`); 2-tier key pools & capability parity (`I-17`, `I-18`) added in `S3`.
- **Wave 2 (`S4` Local Node & Self-Hosted):** Ollama Native NDJSON + OpenAI/vLLM egress over `kairem-node` outbound mTLS WSS (`I-11`) with tool-call ID normalization and reasoning-block fidelity (`I-06`).
- **Wave 3 (`S5+` Full Mesh):** Gemini Native ingress/egress parity, multimodal image/PDF pass-through, and provider-specific prompt-cache hint mapping.

## 2. Client Profiles (`kairem-profiles`)

| Client Profile | Detection Signal | Default Ingress | Key Quirks Normalized | Wave / Sprint |
| :--- | :--- | :--- | :--- | :---: |
| **OpenCode** | `User-Agent` / header | OpenAI Chat / Responses / Anthropic | Strict tool JSON schema sanitization; SSE keepalive under long reasoning | **W1 (`S2`)** |
| **Claude Code** | `anthropic-version` + UA | Anthropic Messages | Preserves `thinking` signatures, `cache_control` breakpoints, and `tool_result` ordering | **W1 (`S2`)** |
| **Cursor** | `User-Agent` / model tag | OpenAI Chat | Normalizes `stream_options.include_usage` and parallel tool-call index deltas | **W1 (`S2`)** |
| **Cline** | `HTTP-Referer` / UA | OpenAI Chat / Anthropic | Maps OpenRouter-style model slugs and ensures non-empty final usage chunk | **W1 (`S2`)** |
| **ModelScope** | Egress provider binding | OpenAI Chat (Egress) | Strips unsupported params (`strict`, `store`), enforces 5-key `85%` pool rotation & `429` cooldown (`S3`) | **W1 (`S3`)** |
| **AgentRouter** | `X-Kairem-Profile` / UA | OpenAI Responses / Chat | Maps `strict-free` / `free-then-paid` / `paid-only` routing policies and error retry hints | **W1 (`S3`)** |
