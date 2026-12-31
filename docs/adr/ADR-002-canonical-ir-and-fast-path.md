# ADR-002: Hub-and-Spoke Canonical IR v1 & Lossless Fast-Path

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-01`, `I-19`

## Context

Kairem exposes unified inference endpoints while routing to diverse upstream dialects (OpenAI, Anthropic, Gemini, local vLLM/SGLang). Pairwise protocol adapters grow quadratically ($O(N^2)$), while forcing full JSON decode/re-encode on identical dialects wastes CPU and strips vendor-specific fields (e.g., prompt-caching metadata, reasoning tokens).

## Decision

1. **Hub-and-Spoke Canonical IR v1 (`kairem-ir`):** Define a strongly typed Canonical Intermediate Representation covering chat/responses messages, system instructions, tool schemas/calls (retaining opaque JSON Schemas such as `ToolDef.input_schema` as `Box<serde_json::value::RawValue>` / `bytes::Bytes` without DOM expansion), streaming SSE delta events, usage accounting, and stop reasons. Each **protocol dialect** implements one ingress decoder and one egress encoder ($O(N)$ complexity).
2. **Zero-Copy Lossless Fast-Path:** When `ingress_dialect == egress_dialect` and no active routing policy requires payload transformation:
   - Bypass Canonical IR decoding and re-encoding completely.
   - Forward framed `bytes::Bytes` chunks directly between client and upstream sockets (both unary and SSE streams).
   - Tap only minimal framing metadata (model ID, HTTP status, terminal usage chunk) in a zero-retention streaming observer (`I-01`) without buffering full request/response bodies.
3. **Explicit Fallback to IR:** Cross-dialect requests, capability normalization, or policy-driven field rewrites automatically enter the Canonical IR pipeline.

## Alternatives Rejected

- **$O(N^2)$ pairwise translators:** Unmaintainable test matrix as providers and API versions proliferate.
- **Always round-trip through IR:** Violates lossless preservation of provider extensions and adds avoidable serialization latency (`I-19`).
- **In-place `serde_json::Value` mutation:** Allocates heap-heavy dynamic DOM trees on the hot path (banned by ADR-001).

## Consequences

- **Positive:** Adding a new protocol dialect requires only two adapters; same-dialect calls run at near-wire-speed with 100% vendor feature fidelity.
- **Trade-off:** Fast-path stream observers must remain strictly resilient to fragmented SSE frames and missing usage blocks.

## Verification Gate

- Golden fixture parity tests in `kairem-proto-*` codec crates verifying $O(N)$ ingress/egress round-trips across all supported protocol dialects.
- Byte-for-byte identity test asserting `ingress == egress` fast-path preserves unknown vendor fields without IR allocation.
- `I-19` micro-benchmark validating zero-copy fast-path meets the contract throughput floor and stays below the p99 latency ceiling.
