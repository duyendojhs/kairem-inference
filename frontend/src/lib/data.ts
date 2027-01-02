/**
 * Verified Kairem Universal AI Inference Mesh reference data:
 * - B1..B5 Rust-vs-Python I-19 benchmark metrics
 * - I-01..I-19 Frozen Build Contract invariants
 * - Initial offline-deterministic console fixtures (key pool, candidates, local GPU nodes)
 */

import type { Dialect, ModelCandidate } from "./routing";

export interface BenchmarkRow {
  id: string;
  workload: string;
  baseline: string;
  rpsSpeedup: string;
  p99Reduction: string;
  rssReduction: string;
  parity: string;
}

export const VERIFIED_BENCHMARKS: readonly BenchmarkRow[] = [
  {
    id: "B1",
    workload: "Zero-DOM Lossless Fast-Path (I-05)",
    baseline: "Python 3.12 Stdlib Reference Oracle",
    rpsSpeedup: "4.47x RPS (>= 3.0x floor)",
    p99Reduction: "<= 1/3 p99 CI floor",
    rssReduction: "<= 1/3 RSS CI floor",
    parity: "100% exact",
  },
  {
    id: "B2",
    workload: "Cross-Protocol 1-Byte UTF-8 SSE Translation (I-06/I-07)",
    baseline: "Python 3.12 Stdlib Reference Oracle",
    rpsSpeedup: ">= 3.0x CI floor",
    p99Reduction: "<= 1/3 p99 CI floor",
    rssReduction: "<= 1/3 RSS CI floor",
    parity: "100% exact",
  },
  {
    id: "B3",
    workload: "HMAC Audit Chain & Secret Redaction Pipeline (I-02/I-10)",
    baseline: "Python 3.12 Stdlib Reference Oracle",
    rpsSpeedup: "56.17x RPS (>= 4.0x floor)",
    p99Reduction: "<= 1/3 p99 CI floor",
    rssReduction: "<= 1/3 RSS CI floor",
    parity: "100% exact",
  },
  {
    id: "B4",
    workload: "2-Tier Quota Lease & Capability Parity Router (I-17/I-18)",
    baseline: "Python 3.12 Symmetric Async Oracle (S5.1)",
    rpsSpeedup: "7.75x RPS (>= 3.0x floor)",
    p99Reduction: "5.78x lower p99",
    rssReduction: "7.10x lower RSS",
    parity: "100% exact (77/77 corpus)",
  },
  {
    id: "B5",
    workload: "Concurrent HTTP SSE Proxy (c = 1, 8, 32)",
    baseline: "FastAPI + uvloop + pydantic_core + pooled httpx",
    rpsSpeedup: "11.13x–18.85x RPS",
    p99Reduction: "11.73x–30.77x lower p99",
    rssReduction: "13.02x lower RSS",
    parity: "100% exact (120/120)",
  },
];

export interface InvariantSummary {
  id: string;
  name: string;
  category: "Security" | "Data Plane" | "Cost & Routing" | "Verification";
  summary: string;
}

export const SYSTEM_INVARIANTS: readonly InvariantSummary[] = [
  {
    id: "I-01",
    name: "Zero-Prompt-Retention",
    category: "Security",
    summary: "Prompts, completions, and tool payloads stay in volatile memory only by default.",
  },
  {
    id: "I-02",
    name: "Zero Secret Leakage",
    category: "Security",
    summary: "Authorization, x-api-key, sk-*, BYOK keys, and node tokens are zeroized and redacted at every boundary.",
  },
  {
    id: "I-03",
    name: "Strict Tenant Isolation",
    category: "Security",
    summary: "tenant_id is derived solely from verified auth or mTLS identity with PostgreSQL FORCE RLS and Redis ACL prefixing.",
  },
  {
    id: "I-04",
    name: "SSRF & Private-IP Blocking",
    category: "Security",
    summary: "Connect-time validated IP pinning and redirect re-validation block loopback, RFC1918, metadata, and ULA ranges.",
  },
  {
    id: "I-05",
    name: "Lossless Fast-Path",
    category: "Data Plane",
    summary: "Zero full DOM JSON parse/re-serialization on the hot path when ingress equals egress dialect.",
  },
  {
    id: "I-06",
    name: "Cross-Protocol Integrity",
    category: "Data Plane",
    summary: "Preserves tool_call_id, roles, finish_reason, and thinking blocks across OpenAI, Anthropic, Gemini, and Ollama.",
  },
  {
    id: "I-07",
    name: "1-Byte SSE & UTF-8 Safety",
    category: "Data Plane",
    summary: "Handles arbitrary 1-byte network splits and multi-byte UTF-8 sequences without corruption or panic.",
  },
  {
    id: "I-08",
    name: "< 50ms Abort Propagation",
    category: "Data Plane",
    summary: "Client disconnect cancels upstream HTTP/SSE and local GPU generation within 50ms to halt token burn.",
  },
  {
    id: "I-09",
    name: "Bounded Retry & Breaker",
    category: "Cost & Routing",
    summary: "Exponential backoff + jitter pre-first-byte only; never retries 4xx except 408 and 429.",
  },
  {
    id: "I-10",
    name: "HMAC-SHA256 Audit Chain",
    category: "Security",
    summary: "Idempotent usage ledger and keyed HMAC-SHA256 hash chain verifiable offline.",
  },
  {
    id: "I-11",
    name: "Outbound-Only Local Nodes",
    category: "Security",
    summary: "kairem-node opens zero inbound ports, connecting strictly outbound over mTLS + revocable node tokens.",
  },
  {
    id: "I-12",
    name: "Offline Deterministic PR CI",
    category: "Verification",
    summary: "100% offline reproducible PR test suites with zero live external provider dependencies.",
  },
  {
    id: "I-13",
    name: "Zero Silent Skips",
    category: "Verification",
    summary: "Zero silent test skips or focused runs across Rust and Python CI, with Next.js JUnit zero-skip enforcement wired in Sprint S6.",
  },
  {
    id: "I-14",
    name: "Invariant-to-Test Bijection",
    category: "Verification",
    summary: "Every invariant I-01..I-19 maps bijectively to executable test IDs in invariant-matrix.json.",
  },
  {
    id: "I-15",
    name: "Test-the-Tests",
    category: "Verification",
    summary: "Rust cargo-mutants >= 80% kill rate across 7 crates plus --self-test CI verifiers.",
  },
  {
    id: "I-16",
    name: "DAG & 40-Char SHA Pinning",
    category: "Verification",
    summary: "Acyclic 13-crate Rust DAG, 100% 40-char Action SHA pinning, and single-owner lock.",
  },
  {
    id: "I-17",
    name: "Zero Unintended Spend",
    category: "Cost & Routing",
    summary: "strict-free never touches paid keys; paid failover fails closed without atomic budget reservation + hard cap.",
  },
  {
    id: "I-18",
    name: "Pool Isolation & Parity",
    category: "Cost & Routing",
    summary: "BYOK pools are isolated per tenant; failover strictly enforces tools, vision, JSON, and context parity.",
  },
  {
    id: "I-19",
    name: "Rust-vs-Python Oracle Floor",
    category: "Verification",
    summary: "100% differential parity (77/77 B1–B4 + corpus, 120/120 B5 concurrent HTTP), >= 2x RPS, <= 1/3 p99 latency, and <= 1/3 peak RSS.",
  },
];

export interface ProtocolSnippet {
  id: Dialect;
  label: string;
  endpoint: string;
  wireFormat: string;
  curl: string;
  sdk: string;
}

export const PROTOCOL_SNIPPETS: readonly ProtocolSnippet[] = [
  {
    id: "openai",
    label: "OpenAI",
    endpoint: "POST https://api.kairem.com/v1/chat/completions",
    wireFormat: "SSE (data: {...} / [DONE])",
    curl: `curl -N https://api.kairem.com/v1/chat/completions \\
  -H "Authorization: Bearer $KAIREM_API_KEY" \\
  -H "X-Kairem-ZPR: strict" \\
  -H "X-Kairem-Spend-Mode: strict-free" \\
  -H "Content-Type: application/json" \\
  -d '{
    "model": "gpt-4.1-mini",
    "stream": true,
    "messages": [{"role": "user", "content": "Explain zero-DOM fast-path routing."}]
  }'`,
    sdk: `import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "https://api.kairem.com/v1",
  apiKey: process.env.KAIREM_API_KEY,
  defaultHeaders: { "X-Kairem-ZPR": "strict" },
});`,
  },
  {
    id: "anthropic",
    label: "Anthropic",
    endpoint: "POST https://api.kairem.com/v1/messages",
    wireFormat: "SSE (content_block_delta / message_stop)",
    curl: `curl -N https://api.kairem.com/v1/messages \\
  -H "x-api-key: $KAIREM_API_KEY" \\
  -H "anthropic-version: 2023-06-01" \\
  -H "X-Kairem-ZPR: strict" \\
  -H "Content-Type: application/json" \\
  -d '{
    "model": "claude-sonnet-4",
    "max_tokens": 1024,
    "stream": true,
    "messages": [{"role": "user", "content": "Summarize our routing policy."}]
  }'`,
    sdk: `import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic({
  baseURL: "https://api.kairem.com",
  apiKey: process.env.KAIREM_API_KEY,
  defaultHeaders: { "X-Kairem-ZPR": "strict" },
});`,
  },
  {
    id: "gemini",
    label: "Gemini",
    endpoint: "POST https://api.kairem.com/v1beta/models/{model}:streamGenerateContent?alt=sse",
    wireFormat: "SSE (candidates[].content.parts)",
    curl: `curl -N "https://api.kairem.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" \\
  -H "x-goog-api-key: $KAIREM_API_KEY" \\
  -H "X-Kairem-ZPR: strict" \\
  -H "Content-Type: application/json" \\
  -d '{
    "contents": [{"role": "user", "parts": [{"text": "Verify capability parity."}]}]
  }'`,
    sdk: `// Any Gemini REST or official GenAI client pointed at api.kairem.com
const res = await fetch(
  "https://api.kairem.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
  { method: "POST", headers: { "x-goog-api-key": apiKey, "X-Kairem-ZPR": "strict" } }
);`,
  },
  {
    id: "ollama",
    label: "Ollama",
    endpoint: "POST https://api.kairem.com/api/chat",
    wireFormat: "NDJSON ({ message, done })",
    curl: `curl -N https://api.kairem.com/api/chat \\
  -H "Authorization: Bearer $KAIREM_API_KEY" \\
  -H "X-Kairem-ZPR: strict" \\
  -H "Content-Type: application/json" \\
  -d '{
    "model": "qwen2.5-coder:32b",
    "stream": true,
    "messages": [{"role": "user", "content": "Route to local GPU node."}]
  }'`,
    sdk: `// Seamless outbound-only mTLS dispatch to local Ollama/vLLM via kairem-node
const res = await fetch("https://api.kairem.com/api/chat", {
  method: "POST",
  headers: { Authorization: \`Bearer \${apiKey}\`, "X-Kairem-ZPR": "strict" },
  body: JSON.stringify({ model: "qwen2.5-coder:32b", stream: true, messages }),
});`,
  },
];

export interface VaultKeyRecord {
  id: string;
  label: string;
  provider: "OpenAI" | "Anthropic" | "Google Gemini" | "Groq" | "OpenRouter";
  tier: "tier1-free" | "tier2-paid";
  maskedKey: string;
  fingerprint: string;
  quotaUsedPct: number;
  status: "active" | "rotating" | "revoked";
  addedAt: string;
}

export const INITIAL_VAULT_KEYS: readonly VaultKeyRecord[] = [
  {
    id: "key_t1_gemini_01",
    label: "Gemini Free Pool #1",
    provider: "Google Gemini",
    tier: "tier1-free",
    maskedKey: "••••••••9a4e",
    fingerprint: "fp_7b21c4e91a03",
    quotaUsedPct: 62,
    status: "active",
    addedAt: "2027-01-01",
  },
  {
    id: "key_t1_groq_02",
    label: "Groq Promo Pool #2",
    provider: "Groq",
    tier: "tier1-free",
    maskedKey: "••••••••3d1b",
    fingerprint: "fp_31a8f0c7d912",
    quotaUsedPct: 87,
    status: "rotating",
    addedAt: "2027-01-01",
  },
  {
    id: "key_t2_anthropic_01",
    label: "Anthropic Prod BYOK",
    provider: "Anthropic",
    tier: "tier2-paid",
    maskedKey: "••••••••7f2c",
    fingerprint: "fp_c904e2b84a11",
    quotaUsedPct: 24,
    status: "active",
    addedAt: "2027-01-01",
  },
  {
    id: "key_t2_openai_01",
    label: "OpenAI Prod BYOK",
    provider: "OpenAI",
    tier: "tier2-paid",
    maskedKey: "••••••••5e8a",
    fingerprint: "fp_e410d7a2b506",
    quotaUsedPct: 19,
    status: "active",
    addedAt: "2027-01-01",
  },
];

export const INITIAL_MODEL_CANDIDATES: readonly ModelCandidate[] = [
  {
    id: "local-qwen-32b",
    provider: "kairem-node (vLLM)",
    model: "qwen2.5-coder:32b",
    costTier: "tier1-free",
    capabilities: { tools: true, vision: false, structuredJson: true, maxContextTokens: 65_536 },
    quotaUsagePct: 31,
    latencyMs: 18,
    localNodeId: "node-gpu-rtx4090-01",
  },
  {
    id: "t1-gemini-flash",
    provider: "Google Gemini",
    model: "gemini-2.5-flash",
    costTier: "tier1-free",
    capabilities: { tools: true, vision: true, structuredJson: true, maxContextTokens: 1_000_000 },
    quotaUsagePct: 62,
    latencyMs: 44,
  },
  {
    id: "t1-groq-llama",
    provider: "Groq",
    model: "llama-3.3-70b-versatile",
    costTier: "tier1-free",
    capabilities: { tools: true, vision: false, structuredJson: true, maxContextTokens: 128_000 },
    quotaUsagePct: 87,
    latencyMs: 29,
  },
  {
    id: "t2-claude-sonnet",
    provider: "Anthropic",
    model: "claude-sonnet-4",
    costTier: "tier2-paid",
    capabilities: { tools: true, vision: true, structuredJson: true, maxContextTokens: 200_000 },
    quotaUsagePct: 24,
    latencyMs: 52,
  },
  {
    id: "t2-gpt-41",
    provider: "OpenAI",
    model: "gpt-4.1",
    costTier: "tier2-paid",
    capabilities: { tools: true, vision: true, structuredJson: true, maxContextTokens: 1_000_000 },
    quotaUsagePct: 19,
    latencyMs: 49,
  },
];

export interface LocalGpuNode {
  id: string;
  hostname: string;
  engine: "vLLM" | "Ollama" | "SGLang";
  gpu: string;
  certFingerprint: string;
  allowedModels: string[];
  rttMs: number;
  lastHeartbeatSecAgo: number;
  status: "connected" | "revoked";
}

export const INITIAL_LOCAL_NODES: readonly LocalGpuNode[] = [
  {
    id: "node-gpu-rtx4090-01",
    hostname: "workstation-hcm-01",
    engine: "vLLM",
    gpu: "NVIDIA RTX 4090 24GB",
    certFingerprint: "sha256:9f4b…c218",
    allowedModels: ["qwen2.5-coder:32b", "deepseek-r1:14b"],
    rttMs: 14,
    lastHeartbeatSecAgo: 3,
    status: "connected",
  },
  {
    id: "node-gpu-a100-02",
    hostname: "lab-rack-02",
    engine: "Ollama",
    gpu: "NVIDIA A100 80GB",
    certFingerprint: "sha256:4a7c…88e1",
    allowedModels: ["llama3.3:70b", "qwen2.5-coder:32b", "llava:34b"],
    rttMs: 22,
    lastHeartbeatSecAgo: 5,
    status: "connected",
  },
];
