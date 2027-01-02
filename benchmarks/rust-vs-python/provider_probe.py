#!/usr/bin/env python3
"""Deterministic 62-provider Kairem protocol conformance & optional live probe.

Validates offline conformance invariants across 62 AI inference provider profiles
spanning all 4 canonical Kairem dialects (`openai`, `anthropic`, `gemini`, `ollama`):
  - Catalog completeness (`>= 62` unique providers, all 4 dialects & 3 cost tiers)
  - `I-04` SSRF hygiene (remote profiles strictly `https://` + public host; local
    engine profiles strictly `local_loopback=True` + loopback host)
  - `I-01` ZPR hygiene (explicit zero-prompt-retention opt-out or local-only isolation)
  - `I-18` Capability & cost-tier parity (`tier1_free`, `tier2_paid`, `local_node` +
    strict boolean `streaming`, `tools`, `vision`, `structured_json` flags)
  - Canonical dialect endpoint path conformance

Default execution is 100% offline (`I-12`) and emits optional zero-skip JUnit XML
validated by `scripts/ci/check_no_skips.py`. Explicit `--live` enables opt-in
HTTPS health probing (never used in PR CI).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import http.client
import ipaddress
from pathlib import Path
import re
import socket
import ssl
import sys
import tempfile
import time
from typing import Any
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

MIN_PROVIDER_COUNT = 62
SUITE_NAME = "provider-conformance-probe"
VALID_DIALECTS = frozenset({"openai", "anthropic", "gemini", "ollama"})
VALID_COST_TIERS = frozenset({"tier1_free", "tier2_paid", "local_node"})
REMOTE_ZPR_MODES = frozenset({"api_opt_out", "enterprise_zero_retention"})
LOCAL_ZPR_MODE = "local_loopback_only"
REQUIRED_CAPABILITIES = ("streaming", "tools", "vision", "structured_json")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_REMOTE_TLDS = (".local", ".localhost", ".internal", ".lan", ".home", ".arpa")
PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
XML_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

DIALECT_ENDPOINT_SUFFIXES: dict[str, tuple[str, ...]] = {
    "openai": ("/chat/completions",),
    "anthropic": ("/v1/messages",),
    "gemini": (":generateContent", ":streamGenerateContent"),
    "ollama": ("/api/chat",),
}


@dataclass(frozen=True, slots=True)
class ProviderProfile:
    provider_id: str
    display_name: str
    category: str
    dialect: str
    base_url: str
    endpoint_path: str
    cost_tier: str
    local_loopback: bool
    zpr_opt_out_supported: bool
    zpr_isolation_mode: str
    zpr_policy_ref: str
    capabilities: dict[str, Any]


def _caps(
    *,
    streaming: bool = True,
    tools: bool = True,
    vision: bool = True,
    structured_json: bool = True,
) -> dict[str, bool]:
    return {
        "streaming": streaming,
        "tools": tools,
        "vision": vision,
        "structured_json": structured_json,
    }


def _profile(
    provider_id: str,
    display_name: str,
    category: str,
    dialect: str,
    base_url: str,
    endpoint_path: str,
    cost_tier: str,
    *,
    local_loopback: bool = False,
    zpr_opt_out_supported: bool = True,
    zpr_isolation_mode: str = "api_opt_out",
    zpr_policy_ref: str = "provider-api-zero-retention",
    capabilities: dict[str, bool] | None = None,
) -> ProviderProfile:
    return ProviderProfile(
        provider_id=provider_id,
        display_name=display_name,
        category=category,
        dialect=dialect,
        base_url=base_url,
        endpoint_path=endpoint_path,
        cost_tier=cost_tier,
        local_loopback=local_loopback,
        zpr_opt_out_supported=zpr_opt_out_supported,
        zpr_isolation_mode=zpr_isolation_mode,
        zpr_policy_ref=zpr_policy_ref,
        capabilities=capabilities if capabilities is not None else _caps(),
    )


def build_provider_catalog() -> tuple[ProviderProfile, ...]:
    """Return the deterministic catalog of 62 AI inference provider profiles."""
    return (
        # --- Group 1: Tier-1 Free Pools (12) ---
        _profile(
            "gemini-ai-studio-free",
            "Google AI Studio (Free Pool)",
            "tier1_free_pool",
            "gemini",
            "https://generativelanguage.googleapis.com",
            "/v1beta/models/{model}:generateContent",
            "tier1_free",
            zpr_opt_out_supported=False,
            zpr_isolation_mode="api_opt_out",
            zpr_policy_ref="google-ai-studio-free-zpr-warning",
        ),
        _profile(
            "groq-free",
            "Groq Cloud (Free Pool)",
            "tier1_free_pool",
            "openai",
            "https://api.groq.com",
            "/openai/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="groq-zdr-account-toggle",
        ),
        _profile(
            "cerebras-free",
            "Cerebras Inference (Free Pool)",
            "tier1_free_pool",
            "openai",
            "https://api.cerebras.ai",
            "/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="cerebras-zero-training-api",
            capabilities=_caps(vision=False),
        ),
        _profile(
            "sambanova-free",
            "SambaNova Cloud (Free Pool)",
            "tier1_free_pool",
            "openai",
            "https://api.sambanova.ai",
            "/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="sambanova-api-zpr",
        ),
        _profile(
            "github-models-free",
            "GitHub Models (Free Pool)",
            "tier1_free_pool",
            "openai",
            "https://models.inference.ai.azure.com",
            "/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="github-models-azure-privacy",
        ),
        _profile(
            "openrouter-free",
            "OpenRouter Free Routes",
            "tier1_free_pool",
            "openai",
            "https://openrouter.ai",
            "/api/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="openrouter-zdr-provider-filter",
        ),
        _profile(
            "cloudflare-workers-ai-free",
            "Cloudflare Workers AI (Free Allocation)",
            "tier1_free_pool",
            "openai",
            "https://api.cloudflare.com",
            "/client/v4/accounts/{account_id}/ai/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="cloudflare-workers-ai-no-train",
        ),
        _profile(
            "huggingface-inference-free",
            "Hugging Face Inference Router (Free)",
            "tier1_free_pool",
            "openai",
            "https://router.huggingface.co",
            "/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="hf-router-no-logging-header",
        ),
        _profile(
            "mistral-experiment-free",
            "Mistral La Plateforme (Experiment Free)",
            "tier1_free_pool",
            "openai",
            "https://api.mistral.ai",
            "/v1/chat/completions",
            "tier1_free",
            zpr_opt_out_supported=False,
            zpr_isolation_mode="api_opt_out",
            zpr_policy_ref="mistral-experiment-tier-zpr-warning",
        ),
        _profile(
            "cohere-trial-free",
            "Cohere Trial API (Free)",
            "tier1_free_pool",
            "openai",
            "https://api.cohere.com",
            "/compatibility/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="cohere-trial-zpr-opt-out",
            capabilities=_caps(vision=False),
        ),
        _profile(
            "nvidia-nim-free",
            "NVIDIA NIM Build (Free Credits)",
            "tier1_free_pool",
            "openai",
            "https://integrate.api.nvidia.com",
            "/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="nvidia-nim-no-training",
        ),
        _profile(
            "chutes-free",
            "Chutes Serverless (Free Pool)",
            "tier1_free_pool",
            "openai",
            "https://llm.chutes.ai",
            "/v1/chat/completions",
            "tier1_free",
            zpr_policy_ref="chutes-ephemeral-inference",
            capabilities=_caps(vision=False),
        ),
        # --- Group 2: Tier-2 Frontier & Direct Cloud Providers (14) ---
        _profile(
            "openai-direct",
            "OpenAI API",
            "tier2_frontier_cloud",
            "openai",
            "https://api.openai.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="openai-api-zdr-no-train",
        ),
        _profile(
            "anthropic-direct",
            "Anthropic Messages API",
            "tier2_frontier_cloud",
            "anthropic",
            "https://api.anthropic.com",
            "/v1/messages",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="anthropic-commercial-zdr",
        ),
        _profile(
            "google-gemini-paid",
            "Google Gemini Developer API (Paid)",
            "tier2_frontier_cloud",
            "gemini",
            "https://generativelanguage.googleapis.com",
            "/v1beta/models/{model}:generateContent",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="google-gemini-paid-no-train",
        ),
        _profile(
            "google-vertex-gemini",
            "Google Cloud Vertex AI (Gemini)",
            "tier2_frontier_cloud",
            "gemini",
            "https://us-central1-aiplatform.googleapis.com",
            "/v1/projects/{project}/locations/us-central1/publishers/google/models/{model}:generateContent",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="gcp-vertex-zero-data-retention",
        ),
        _profile(
            "google-vertex-anthropic",
            "Google Cloud Vertex AI (Anthropic)",
            "tier2_frontier_cloud",
            "anthropic",
            "https://us-east5-aiplatform.googleapis.com",
            "/v1/messages",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="gcp-vertex-anthropic-zdr",
        ),
        _profile(
            "aws-bedrock-anthropic",
            "AWS Bedrock (Anthropic Messages)",
            "tier2_frontier_cloud",
            "anthropic",
            "https://bedrock-runtime.us-east-1.amazonaws.com",
            "/v1/messages",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="aws-bedrock-zero-retention",
        ),
        _profile(
            "azure-openai",
            "Azure OpenAI Service",
            "tier2_frontier_cloud",
            "openai",
            "https://openai-gateway.openai.azure.com",
            "/openai/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="azure-openai-abuse-monitoring-opt-out",
        ),
        _profile(
            "azure-ai-foundry-anthropic",
            "Azure AI Foundry (Anthropic)",
            "tier2_frontier_cloud",
            "anthropic",
            "https://models.services.ai.azure.com",
            "/v1/messages",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="azure-foundry-zdr",
        ),
        _profile(
            "xai-grok",
            "xAI Grok API",
            "tier2_frontier_cloud",
            "openai",
            "https://api.x.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="xai-enterprise-zdr",
        ),
        _profile(
            "deepseek-direct",
            "DeepSeek API",
            "tier2_frontier_cloud",
            "openai",
            "https://api.deepseek.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="deepseek-api-privacy-policy",
            capabilities=_caps(vision=False),
        ),
        _profile(
            "mistral-la-plateforme",
            "Mistral La Plateforme (Paid)",
            "tier2_frontier_cloud",
            "openai",
            "https://api.mistral.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="mistral-paid-zdr",
        ),
        _profile(
            "cohere-production",
            "Cohere Production API",
            "tier2_frontier_cloud",
            "openai",
            "https://api.cohere.com",
            "/compatibility/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="cohere-production-zdr",
        ),
        _profile(
            "perplexity-sonar",
            "Perplexity Sonar API",
            "tier2_frontier_cloud",
            "openai",
            "https://api.perplexity.ai",
            "/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="perplexity-api-zero-retention",
            capabilities=_caps(tools=False),
        ),
        _profile(
            "ai21-studio",
            "AI21 Studio Jamba API",
            "tier2_frontier_cloud",
            "openai",
            "https://api.ai21.com",
            "/studio/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="ai21-enterprise-zdr",
            capabilities=_caps(vision=False),
        ),
        # --- Group 3: OpenAI-Compatible Inference Clouds (20) ---
        _profile(
            "together-ai",
            "Together AI",
            "openai_compat_cloud",
            "openai",
            "https://api.together.xyz",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="together-zdr-endpoint",
        ),
        _profile(
            "fireworks-ai",
            "Fireworks AI",
            "openai_compat_cloud",
            "openai",
            "https://api.fireworks.ai",
            "/inference/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="fireworks-zero-retention",
        ),
        _profile(
            "deepinfra",
            "DeepInfra",
            "openai_compat_cloud",
            "openai",
            "https://api.deepinfra.com",
            "/v1/openai/chat/completions",
            "tier2_paid",
            zpr_policy_ref="deepinfra-no-prompt-storage",
        ),
        _profile(
            "openrouter-paid",
            "OpenRouter (Paid ZDR)",
            "openai_compat_cloud",
            "openai",
            "https://openrouter.ai",
            "/api/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="openrouter-zdr-enforce",
        ),
        _profile(
            "groq-paid",
            "Groq Cloud (Paid)",
            "openai_compat_cloud",
            "openai",
            "https://api.groq.com",
            "/openai/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="groq-enterprise-zdr",
        ),
        _profile(
            "cerebras-paid",
            "Cerebras Inference (Paid)",
            "openai_compat_cloud",
            "openai",
            "https://api.cerebras.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="cerebras-enterprise-zdr",
            capabilities=_caps(vision=False),
        ),
        _profile(
            "sambanova-paid",
            "SambaNova Cloud (Paid)",
            "openai_compat_cloud",
            "openai",
            "https://api.sambanova.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="sambanova-enterprise-zdr",
        ),
        _profile(
            "replicate-openai",
            "Replicate Inference",
            "openai_compat_cloud",
            "openai",
            "https://api.replicate.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="replicate-private-deployment-zpr",
        ),
        _profile(
            "baseten-inference",
            "Baseten Model APIs",
            "openai_compat_cloud",
            "openai",
            "https://inference.baseten.co",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="baseten-hipaa-zdr",
        ),
        _profile(
            "novita-ai",
            "Novita AI",
            "openai_compat_cloud",
            "openai",
            "https://api.novita.ai",
            "/v3/openai/chat/completions",
            "tier2_paid",
            zpr_policy_ref="novita-no-training-api",
        ),
        _profile(
            "hyperbolic-labs",
            "Hyperbolic Inference",
            "openai_compat_cloud",
            "openai",
            "https://api.hyperbolic.xyz",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="hyperbolic-stateless-api",
        ),
        _profile(
            "nebius-studio",
            "Nebius AI Studio",
            "openai_compat_cloud",
            "openai",
            "https://api.studio.nebius.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="nebius-eu-zdr",
        ),
        _profile(
            "lambda-inference",
            "Lambda Inference API",
            "openai_compat_cloud",
            "openai",
            "https://api.lambda.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="lambda-zero-retention",
        ),
        _profile(
            "parasail-ai",
            "Parasail Serverless",
            "openai_compat_cloud",
            "openai",
            "https://api.parasail.io",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="parasail-stateless-zpr",
        ),
        _profile(
            "featherless-ai",
            "Featherless AI",
            "openai_compat_cloud",
            "openai",
            "https://api.featherless.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="featherless-no-logging",
            capabilities=_caps(vision=False),
        ),
        _profile(
            "kluster-ai",
            "Kluster AI",
            "openai_compat_cloud",
            "openai",
            "https://api.kluster.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="kluster-zero-retention",
        ),
        _profile(
            "friendli-ai",
            "FriendliAI Serverless",
            "openai_compat_cloud",
            "openai",
            "https://api.friendli.ai",
            "/serverless/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="friendli-enterprise-zdr",
        ),
        _profile(
            "lepton-ai",
            "Lepton AI",
            "openai_compat_cloud",
            "openai",
            "https://api.lepton.ai",
            "/api/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="lepton-api-zpr",
        ),
        _profile(
            "inference-net",
            "Inference.net",
            "openai_compat_cloud",
            "openai",
            "https://api.inference.net",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="inference-net-zpr",
        ),
        _profile(
            "venice-ai",
            "Venice AI Private API",
            "openai_compat_cloud",
            "openai",
            "https://api.venice.ai",
            "/api/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="venice-zero-retention",
        ),
        # --- Group 4: Regional & Sovereign Gateways (10) ---
        _profile(
            "scaleway-eu",
            "Scaleway Generative APIs (EU)",
            "regional_sovereign",
            "openai",
            "https://api.scaleway.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="scaleway-eu-gdpr-zdr",
        ),
        _profile(
            "ovhcloud-eu",
            "OVHcloud AI Endpoints (EU)",
            "regional_sovereign",
            "openai",
            "https://oai.endpoints.kepler.ai.cloud.ovh.net",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="ovhcloud-secnumcloud-zdr",
        ),
        _profile(
            "ionos-de",
            "IONOS AI Model Hub (DE)",
            "regional_sovereign",
            "openai",
            "https://openai.inference.de-txl.ionos.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="ionos-germany-gdpr-zdr",
        ),
        _profile(
            "aleph-alpha-eu",
            "Aleph Alpha Pharia (EU)",
            "regional_sovereign",
            "openai",
            "https://api.aleph-alpha.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_isolation_mode="enterprise_zero_retention",
            zpr_policy_ref="aleph-alpha-sovereign-zdr",
            capabilities=_caps(vision=False),
        ),
        _profile(
            "alibaba-dashscope-intl",
            "Alibaba Cloud Model Studio (Intl)",
            "regional_sovereign",
            "openai",
            "https://dashscope-intl.aliyuncs.com",
            "/compatible-mode/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="dashscope-intl-api-no-train",
        ),
        _profile(
            "moonshot-kimi",
            "Moonshot AI Kimi",
            "regional_sovereign",
            "openai",
            "https://api.moonshot.ai",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="moonshot-api-zpr",
        ),
        _profile(
            "zhipu-glm",
            "Zhipu AI GLM",
            "regional_sovereign",
            "openai",
            "https://open.bigmodel.cn",
            "/api/paas/v4/chat/completions",
            "tier2_paid",
            zpr_policy_ref="zhipu-api-opt-out",
        ),
        _profile(
            "minimax-global",
            "MiniMax Global API",
            "regional_sovereign",
            "openai",
            "https://api.minimax.io",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="minimax-api-no-train",
        ),
        _profile(
            "stepfun-ai",
            "StepFun API",
            "regional_sovereign",
            "openai",
            "https://api.stepfun.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="stepfun-api-opt-out",
        ),
        _profile(
            "siliconflow-global",
            "SiliconFlow Global",
            "regional_sovereign",
            "openai",
            "https://api.siliconflow.com",
            "/v1/chat/completions",
            "tier2_paid",
            zpr_policy_ref="siliconflow-api-opt-out",
        ),
        # --- Group 5: Local Loopback Engines via Outbound mTLS Node (6) ---
        _profile(
            "ollama",
            "Ollama Local Engine",
            "local_loopback_engine",
            "ollama",
            "http://127.0.0.1:11434",
            "/api/chat",
            "local_node",
            local_loopback=True,
            zpr_opt_out_supported=True,
            zpr_isolation_mode=LOCAL_ZPR_MODE,
            zpr_policy_ref="local-loopback-zero-egress",
        ),
        _profile(
            "vllm",
            "vLLM Local Server",
            "local_loopback_engine",
            "openai",
            "http://127.0.0.1:8000",
            "/v1/chat/completions",
            "local_node",
            local_loopback=True,
            zpr_opt_out_supported=True,
            zpr_isolation_mode=LOCAL_ZPR_MODE,
            zpr_policy_ref="local-loopback-zero-egress",
        ),
        _profile(
            "lmstudio",
            "LM Studio Local Server",
            "local_loopback_engine",
            "openai",
            "http://127.0.0.1:1234",
            "/v1/chat/completions",
            "local_node",
            local_loopback=True,
            zpr_opt_out_supported=True,
            zpr_isolation_mode=LOCAL_ZPR_MODE,
            zpr_policy_ref="local-loopback-zero-egress",
        ),
        _profile(
            "llamacpp",
            "llama.cpp Server",
            "local_loopback_engine",
            "openai",
            "http://127.0.0.1:8080",
            "/v1/chat/completions",
            "local_node",
            local_loopback=True,
            zpr_opt_out_supported=True,
            zpr_isolation_mode=LOCAL_ZPR_MODE,
            zpr_policy_ref="local-loopback-zero-egress",
        ),
        _profile(
            "sglang",
            "SGLang Local Runtime",
            "local_loopback_engine",
            "openai",
            "http://127.0.0.1:30000",
            "/v1/chat/completions",
            "local_node",
            local_loopback=True,
            zpr_opt_out_supported=True,
            zpr_isolation_mode=LOCAL_ZPR_MODE,
            zpr_policy_ref="local-loopback-zero-egress",
        ),
        _profile(
            "mlx",
            "MLX LM Local Server",
            "local_loopback_engine",
            "openai",
            "http://127.0.0.1:8081",
            "/v1/chat/completions",
            "local_node",
            local_loopback=True,
            zpr_opt_out_supported=True,
            zpr_isolation_mode=LOCAL_ZPR_MODE,
            zpr_policy_ref="local-loopback-zero-egress",
        ),
    )


def _is_forbidden_remote_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET)
    )


def validate_profile(profile: ProviderProfile) -> list[str]:
    """Validate a single provider profile against I-01, I-04, I-18, and dialect contracts."""
    errs: list[str] = []
    pid = profile.provider_id
    if not isinstance(pid, str) or not PROVIDER_ID_RE.match(pid):
        errs.append(f"invalid provider_id {pid!r}")
    if not isinstance(profile.display_name, str) or not profile.display_name.strip():
        errs.append(f"{pid}: empty display_name")
    if profile.dialect not in VALID_DIALECTS:
        errs.append(f"{pid}: unknown dialect {profile.dialect!r}")
    if profile.cost_tier not in VALID_COST_TIERS:
        errs.append(f"{pid}: invalid cost_tier {profile.cost_tier!r}")
    if type(profile.local_loopback) is not bool:
        errs.append(f"{pid}: local_loopback must be bool")

    # I-04 SSRF & URL hygiene
    parsed = urlsplit(profile.base_url)
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
        errs.append(f"{pid}: malformed base_url {profile.base_url!r}")
    elif profile.local_loopback:
        if parsed.scheme not in {"http", "https"}:
            errs.append(f"{pid}: local loopback must use http/https (got {parsed.scheme!r})")
        if host not in LOOPBACK_HOSTS:
            errs.append(f"{pid}: local_loopback profile must use loopback host (got {host!r})")
        if profile.cost_tier != "local_node":
            errs.append(f"{pid}: local_loopback profile must use cost_tier='local_node'")
    else:
        if parsed.scheme != "https":
            errs.append(f"{pid}: remote provider must strictly use https:// (got {parsed.scheme!r})")
        if host in LOOPBACK_HOSTS or any(host.endswith(suf) for suf in FORBIDDEN_REMOTE_TLDS):
            errs.append(f"{pid}: I-04 SSRF violation: forbidden local/internal hostname {host!r}")
        elif _is_forbidden_remote_ip(host):
            errs.append(f"{pid}: I-04 SSRF violation: forbidden private/reserved IP {host!r}")
        elif "." not in host:
            errs.append(f"{pid}: remote provider host must be a public FQDN (got {host!r})")
        if profile.cost_tier == "local_node":
            errs.append(f"{pid}: remote provider cannot use cost_tier='local_node'")

    # I-01 ZPR hygiene
    if type(profile.zpr_opt_out_supported) is not bool:
        errs.append(f"{pid}: zpr_opt_out_supported must be bool")
    if not isinstance(profile.zpr_policy_ref, str) or not profile.zpr_policy_ref.strip():
        errs.append(f"{pid}: empty zpr_policy_ref")
    if profile.local_loopback:
        if profile.zpr_isolation_mode != LOCAL_ZPR_MODE or profile.zpr_opt_out_supported is not True:
            errs.append(f"{pid}: local loopback profile must declare local_loopback_only ZPR isolation")
    elif profile.zpr_isolation_mode not in REMOTE_ZPR_MODES:
        errs.append(f"{pid}: remote profile has invalid zpr_isolation_mode {profile.zpr_isolation_mode!r}")

    # I-18 Capability parity
    if not isinstance(profile.capabilities, dict):
        errs.append(f"{pid}: capabilities must be a mapping")
    else:
        for cap in REQUIRED_CAPABILITIES:
            if cap not in profile.capabilities:
                errs.append(f"{pid}: missing required capability field {cap!r}")
            elif type(profile.capabilities[cap]) is not bool:
                errs.append(f"{pid}: capability {cap!r} must be bool")

    # Dialect path conformance
    ep = profile.endpoint_path
    if not isinstance(ep, str) or not ep.startswith("/") or ".." in ep or any(ch.isspace() for ch in ep):
        errs.append(f"{pid}: invalid endpoint_path {ep!r}")
    elif profile.dialect in DIALECT_ENDPOINT_SUFFIXES:
        suffixes = DIALECT_ENDPOINT_SUFFIXES[profile.dialect]
        if not any(ep.endswith(suf) for suf in suffixes):
            errs.append(
                f"{pid}: endpoint_path {ep!r} does not conform to {profile.dialect} suffixes {suffixes}"
            )

    return errs


def validate_catalog(catalog: tuple[ProviderProfile, ...] | list[ProviderProfile]) -> tuple[list[str], dict[str, list[str]]]:
    """Validate full catalog invariants and return (global_errors, per_provider_errors)."""
    global_errs: list[str] = []
    per_provider: dict[str, list[str]] = {}
    if len(catalog) < MIN_PROVIDER_COUNT:
        global_errs.append(f"catalog count {len(catalog)} is below required minimum {MIN_PROVIDER_COUNT}")

    seen_ids: set[str] = set()
    dialects_seen: set[str] = set()
    tiers_seen: set[str] = set()

    for prof in catalog:
        pid = prof.provider_id
        p_errs = validate_profile(prof)
        if pid in seen_ids:
            p_errs.append(f"duplicate provider_id {pid!r}")
            global_errs.append(f"duplicate provider_id {pid!r}")
        seen_ids.add(pid)
        if prof.dialect in VALID_DIALECTS:
            dialects_seen.add(prof.dialect)
        if prof.cost_tier in VALID_COST_TIERS:
            tiers_seen.add(prof.cost_tier)
        per_provider[pid] = p_errs if pid not in per_provider else [*per_provider[pid], *p_errs]

    if missing_dialects := sorted(VALID_DIALECTS - dialects_seen):
        global_errs.append(f"missing canonical dialect(s) in catalog: {', '.join(missing_dialects)}")
    if missing_tiers := sorted(VALID_COST_TIERS - tiers_seen):
        global_errs.append(f"missing cost tier(s) in catalog: {', '.join(missing_tiers)}")

    return global_errs, per_provider


def emit_junit_xml(
    path: Path,
    catalog: tuple[ProviderProfile, ...],
    global_errs: list[str],
    per_provider: dict[str, list[str]],
    elapsed_s: float,
) -> None:
    """Emit zero-skip JUnit XML compatible with scripts/ci/check_no_skips.py."""
    total_tests = len(catalog) + 1
    failures = (1 if global_errs else 0) + sum(1 for p in catalog if per_provider.get(p.provider_id))
    root = ET.Element(
        "testsuite",
        {
            "name": SUITE_NAME,
            "tests": str(total_tests),
            "failures": str(failures),
            "errors": "0",
            "skipped": "0",
            "time": f"{elapsed_s:.6f}",
        },
    )

    cat_tc = ET.SubElement(
        root,
        "testcase",
        {"classname": SUITE_NAME, "name": "catalog_global_invariants", "time": f"{elapsed_s:.6f}"},
    )
    if global_errs:
        fail_el = ET.SubElement(cat_tc, "failure", {"message": "catalog invariant violation"})
        fail_el.text = "\n".join(global_errs)

    per_case_t = elapsed_s / max(len(catalog), 1)
    for prof in catalog:
        tc = ET.SubElement(
            root,
            "testcase",
            {
                "classname": f"{SUITE_NAME}.{prof.dialect}.{prof.cost_tier}",
                "name": prof.provider_id,
                "time": f"{per_case_t:.6f}",
            },
        )
        p_errs = per_provider.get(prof.provider_id, [])
        if p_errs:
            fail_el = ET.SubElement(tc, "failure", {"message": f"{prof.provider_id} conformance failure"})
            fail_el.text = "\n".join(p_errs)

    path.parent.mkdir(parents=True, exist_ok=True)
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    path.write_bytes(xml_bytes)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP to prevent DNS-rebinding TOCTOU."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = 5.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def probe_live_remote(profile: ProviderProfile, timeout_s: float = 5.0) -> tuple[bool, str]:
    """Opt-in HTTPS HEAD health probe with strict https://, SSRF check, and IP pinning."""
    if profile.local_loopback:
        return True, "local_loopback_not_probed_remotely"
    parsed = urlsplit(profile.base_url)
    host = (parsed.hostname or "").rstrip(".").lower()
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username
        or parsed.password
        or host in LOOPBACK_HOSTS
        or any(host.endswith(suf) for suf in FORBIDDEN_REMOTE_TLDS)
        or _is_forbidden_remote_ip(host)
    ):
        return False, f"blocked_non_https_or_private_host:{profile.base_url}"
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"dns_error:{exc}"
    if not infos:
        return False, f"dns_empty:{host}"
    validated_ips: list[str] = []
    for info in infos:
        resolved_ip = str(info[4][0])
        if _is_forbidden_remote_ip(resolved_ip):
            return False, f"ssrf_blocked_resolved_ip:{resolved_ip}"
        validated_ips.append(resolved_ip)
    host_header = host if port == 443 else f"{host}:{port}"
    conn = PinnedHTTPSConnection(
        host,
        pinned_ip=validated_ips[0],
        port=port,
        timeout=timeout_s,
        context=ssl.create_default_context(),
    )
    try:
        conn.request(
            "HEAD",
            "/",
            headers={"Host": host_header, "User-Agent": "kairem-provider-probe/1.0"},
        )
        resp = conn.getresponse()
        resp.read()
        return True, f"http_{resp.status}"
    except (OSError, http.client.HTTPException) as exc:
        return False, f"connect_error:{exc}"
    finally:
        conn.close()


def run_self_tests() -> int:
    """Run fault-detecting self-tests proving offline conformance & mutation rejection."""
    base = list(build_provider_catalog())
    remote_sample = base[1]
    local_profiles = [p for p in base if p.local_loopback]
    local_sample = local_profiles[0]
    anthropic_sample = next(p for p in base if p.dialect == "anthropic")

    def collect_errs(items: list[ProviderProfile]) -> list[str]:
        g_errs, p_errs = validate_catalog(items)
        return [*g_errs, *(err for errs in p_errs.values() for err in errs)]

    def with_replaced(target: ProviderProfile, mutated: ProviderProfile) -> list[ProviderProfile]:
        return [mutated if p.provider_id == target.provider_id else p for p in base]

    # Direct validate_profile & _is_forbidden_remote_ip edge checks
    public_ip_profile = replace(remote_sample, base_url="https://1.1.1.1")
    ip_helper_errs: list[str] = []
    if _is_forbidden_remote_ip("1.1.1.1"):
        ip_helper_errs.append("public IPv4 1.1.1.1 falsely blocked")
    if _is_forbidden_remote_ip("2606:4700:4700::1111"):
        ip_helper_errs.append("public IPv6 falsely blocked")
    for bad_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1"):
        if not _is_forbidden_remote_ip(bad_ip):
            ip_helper_errs.append(f"forbidden IP {bad_ip} not blocked")

    # JUnit XML positive + failure rendering checks
    junit_errs: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        jp = Path(tmp) / "probe-junit.xml"
        g_ok, p_ok = validate_catalog(base)
        emit_junit_xml(jp, tuple(base), g_ok, p_ok, 0.01)
        raw_xml = jp.read_text(encoding="utf-8")
        if XML_DTD_RE.search(raw_xml):
            junit_errs.append("unexpected DOCTYPE/ENTITY in generated JUnit XML")
        else:
            parsed_root = ET.fromstring(raw_xml)  # nosec B314 - local self-test XML checked for DTD above
            if parsed_root.attrib.get("skipped") != "0":
                junit_errs.append(f"expected skipped=0, got {parsed_root.attrib.get('skipped')}")
            if int(parsed_root.attrib.get("tests", "0")) != len(base) + 1:
                junit_errs.append(f"unexpected tests count: {parsed_root.attrib.get('tests')}")
            if int(parsed_root.attrib.get("failures", "1")) != 0:
                junit_errs.append(f"unexpected failures count: {parsed_root.attrib.get('failures')}")
            if list(parsed_root.iter("skipped")):
                junit_errs.append("found unexpected <skipped> element")

        jp_fail = Path(tmp) / "probe-fail-junit.xml"
        emit_junit_xml(jp_fail, (remote_sample,), ["global boom"], {remote_sample.provider_id: ["provider boom"]}, 0.01)
        fail_root = ET.fromstring(jp_fail.read_text(encoding="utf-8"))  # nosec B314 - local self-test XML
        if fail_root.attrib.get("failures") != "2" or len(list(fail_root.iter("failure"))) != 2:
            junit_errs.append("failing JUnit XML did not record both global and provider failures")

    # Mocked probe_live_remote checks (zero network calls; restored in try/finally)
    live_errs: list[str] = []
    orig_getaddrinfo = socket.getaddrinfo
    orig_conn_cls = globals()["PinnedHTTPSConnection"]
    try:
        ok_local, msg_local = probe_live_remote(local_sample)
        if not ok_local or msg_local != "local_loopback_not_probed_remotely":
            live_errs.append(f"local_loopback live probe mismatch: {(ok_local, msg_local)}")

        for bad_url in (
            "http://api.groq.com",
            "https://localhost.",
            "https://metadata.internal.",
            "https://user:pw@api.groq.com",
            "https://10.0.0.5",
            "https://",
        ):
            ok_bad, msg_bad = probe_live_remote(replace(remote_sample, base_url=bad_url))
            if ok_bad or not msg_bad.startswith("blocked_non_https_or_private_host:"):
                live_errs.append(f"expected pre-DNS block for {bad_url}, got {(ok_bad, msg_bad)}")

        def _dns_fail(*_a: Any, **_kw: Any) -> list[Any]:
            raise OSError("nxdomain")

        socket.getaddrinfo = _dns_fail  # type: ignore[assignment]
        ok_dns, msg_dns = probe_live_remote(remote_sample)
        if ok_dns or not msg_dns.startswith("dns_error:"):
            live_errs.append(f"expected dns_error, got {(ok_dns, msg_dns)}")

        socket.getaddrinfo = lambda *_a, **_kw: []  # type: ignore[assignment]
        ok_empty, msg_empty = probe_live_remote(remote_sample)
        if ok_empty or not msg_empty.startswith("dns_empty:"):
            live_errs.append(f"expected dns_empty, got {(ok_empty, msg_empty)}")

        for resolved_bad in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1"):
            socket.getaddrinfo = (  # type: ignore[assignment]
                lambda *_a, _ip=resolved_bad, **_kw: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_ip, 443)),
                ]
            )
            ok_ssrf, msg_ssrf = probe_live_remote(remote_sample)
            if ok_ssrf or not msg_ssrf.startswith("ssrf_blocked_resolved_ip:"):
                live_errs.append(f"expected resolved-IP block for {resolved_bad}, got {(ok_ssrf, msg_ssrf)}")

        captured: dict[str, Any] = {}

        class _FakeResp:
            status = 200

            def read(self) -> bytes:
                return b""

        class _FakeConn:
            def __init__(self, host: str, *, pinned_ip: str, port: int = 443, timeout: float = 5.0, context: Any = None) -> None:
                captured["host"] = host
                captured["pinned_ip"] = pinned_ip
                captured["port"] = port
                captured["closed"] = False

            def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
                captured["method"] = method
                captured["headers"] = headers or {}
                if captured.get("raise_exc") is not None:
                    raise captured["raise_exc"]

            def getresponse(self) -> _FakeResp:
                return _FakeResp()

            def close(self) -> None:
                captured["closed"] = True

        socket.getaddrinfo = lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]  # type: ignore[assignment]
        globals()["PinnedHTTPSConnection"] = _FakeConn

        ok_pub, msg_pub = probe_live_remote(remote_sample)
        if not ok_pub or msg_pub != "http_200" or captured.get("pinned_ip") != "1.1.1.1" or captured.get("headers", {}).get("Host") != "api.groq.com" or not captured.get("closed"):
            live_errs.append(f"public live probe failed: {(ok_pub, msg_pub, captured)}")

        ok_port, msg_port = probe_live_remote(replace(remote_sample, base_url="https://api.groq.com:8443"))
        if not ok_port or msg_port != "http_200" or captured.get("headers", {}).get("Host") != "api.groq.com:8443":
            live_errs.append(f"custom port Host header failed: {(ok_port, msg_port, captured)}")

        for exc in (http.client.BadStatusLine("garbled"), OSError("reset")):
            captured["raise_exc"] = exc
            ok_err, msg_err = probe_live_remote(remote_sample)
            if ok_err or not msg_err.startswith("connect_error:") or not captured.get("closed"):
                live_errs.append(f"expected connect_error for {exc!r}, got {(ok_err, msg_err)}")
    finally:
        socket.getaddrinfo = orig_getaddrinfo
        globals()["PinnedHTTPSConnection"] = orig_conn_cls

    cases: list[tuple[str, list[str], str | None]] = [
        ("pos_valid_62_provider_catalog", collect_errs(base) + ip_helper_errs + junit_errs + live_errs, None),
        ("pos_public_literal_ipv4_allowed", validate_profile(public_ip_profile), None),
        ("neg_duplicate_provider_id", collect_errs([*base, base[0]]), "duplicate provider_id"),
        ("neg_catalog_count_below_62", collect_errs(base[:-1]), "below required minimum 62"),
        ("neg_missing_canonical_dialect", collect_errs([p for p in base if p.dialect != "gemini"]), "missing canonical dialect"),
        ("neg_missing_cost_tier", collect_errs([p for p in base if p.cost_tier != "local_node"]), "missing cost tier"),
        ("neg_invalid_provider_id", validate_profile(replace(remote_sample, provider_id="Bad_ID")), "invalid provider_id"),
        ("neg_empty_display_name", validate_profile(replace(remote_sample, display_name="   ")), "empty display_name"),
        ("neg_non_bool_local_loopback", validate_profile(replace(remote_sample, local_loopback=1)), "local_loopback must be bool"),  # type: ignore[arg-type]
        ("neg_empty_host_url", validate_profile(replace(remote_sample, base_url="https://")), "malformed base_url"),
        ("neg_userinfo_in_url", validate_profile(replace(remote_sample, base_url="https://user@api.groq.com")), "malformed base_url"),
        ("neg_password_in_url", validate_profile(replace(remote_sample, base_url="https://:secret@api.groq.com")), "malformed base_url"),
        ("neg_query_in_url", validate_profile(replace(remote_sample, base_url="https://api.groq.com?x=1")), "malformed base_url"),
        ("neg_fragment_in_url", validate_profile(replace(remote_sample, base_url="https://api.groq.com#frag")), "malformed base_url"),
        ("neg_remote_http_scheme", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="http://api.groq.com"))), "must strictly use https://"),
        ("neg_remote_trailing_dot_localhost", validate_profile(replace(remote_sample, base_url="https://localhost.")), "I-04 SSRF violation"),
        ("neg_remote_trailing_dot_internal", validate_profile(replace(remote_sample, base_url="https://metadata.internal.")), "I-04 SSRF violation"),
        ("neg_remote_local_tld", validate_profile(replace(remote_sample, base_url="https://node.local")), "I-04 SSRF violation"),
        ("neg_remote_dotless_host", validate_profile(replace(remote_sample, base_url="https://intranet")), "must be a public FQDN"),
        ("neg_remote_private_ip_ssrf", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="https://10.0.0.5"))), "I-04 SSRF violation"),
        ("neg_remote_link_local_ssrf", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="https://169.254.169.254"))), "I-04 SSRF violation"),
        ("neg_remote_cgnat_ssrf", collect_errs(with_replaced(remote_sample, replace(remote_sample, base_url="https://100.64.0.1"))), "I-04 SSRF violation"),
        ("neg_remote_ipv4_mapped_ipv6_ssrf", validate_profile(replace(remote_sample, base_url="https://[::ffff:127.0.0.1]")), "I-04 SSRF violation"),
        ("neg_remote_local_node_tier", validate_profile(replace(remote_sample, cost_tier="local_node")), "cannot use cost_tier='local_node'"),
        ("neg_local_bad_scheme", validate_profile(replace(local_sample, base_url="ftp://127.0.0.1:11434")), "local loopback must use http/https"),
        ("neg_local_non_loopback_host", collect_errs(with_replaced(local_sample, replace(local_sample, base_url="http://api.example.com"))), "must use loopback host"),
        ("neg_local_bad_cost_tier", validate_profile(replace(local_sample, cost_tier="tier1_free")), "must use cost_tier='local_node'"),
        ("neg_local_bad_zpr_mode", validate_profile(replace(local_sample, zpr_isolation_mode="api_opt_out")), "must declare local_loopback_only ZPR isolation"),
        ("neg_local_bad_zpr_opt_out", validate_profile(replace(local_sample, zpr_opt_out_supported=False)), "must declare local_loopback_only ZPR isolation"),
        ("neg_unknown_dialect", collect_errs(with_replaced(remote_sample, replace(remote_sample, dialect="cohere_legacy"))), "unknown dialect"),
        ("neg_non_dict_capabilities", validate_profile(replace(remote_sample, capabilities=["streaming"])), "capabilities must be a mapping"),  # type: ignore[arg-type]
        ("neg_missing_capability_field", collect_errs(with_replaced(remote_sample, replace(remote_sample, capabilities={"streaming": True, "tools": True, "vision": True}))), "missing required capability field"),
        ("neg_non_bool_capability_field", collect_errs(with_replaced(remote_sample, replace(remote_sample, capabilities={"streaming": 1, "tools": True, "vision": True, "structured_json": True}))), "must be bool"),
        ("neg_invalid_cost_tier", collect_errs(with_replaced(remote_sample, replace(remote_sample, cost_tier="free_unlimited"))), "invalid cost_tier"),
        ("neg_non_bool_zpr_opt_out", validate_profile(replace(remote_sample, zpr_opt_out_supported=1)), "zpr_opt_out_supported must be bool"),  # type: ignore[arg-type]
        ("neg_empty_zpr_policy_ref", validate_profile(replace(remote_sample, zpr_policy_ref="  ")), "empty zpr_policy_ref"),
        ("neg_invalid_zpr_mode", collect_errs(with_replaced(remote_sample, replace(remote_sample, zpr_isolation_mode="unknown_mode"))), "invalid zpr_isolation_mode"),
        ("neg_endpoint_no_leading_slash", validate_profile(replace(remote_sample, endpoint_path="v1/chat/completions")), "invalid endpoint_path"),
        ("neg_endpoint_dotdot_traversal", validate_profile(replace(remote_sample, endpoint_path="/v1/../chat/completions")), "invalid endpoint_path"),
        ("neg_endpoint_whitespace", validate_profile(replace(remote_sample, endpoint_path="/v1/chat completions")), "invalid endpoint_path"),
        ("neg_dialect_path_mismatch", collect_errs(with_replaced(anthropic_sample, replace(anthropic_sample, endpoint_path="/v1/chat/completions"))), "does not conform to anthropic"),
    ]
    results = [(name, (not errs) if exp is None else any(exp in m for m in errs), len(errs)) for name, errs, exp in cases]
    for name, ok, count in results:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name} (errors={count})")
    return 0 if all(ok for _, ok, _ in results) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Kairem 62-provider protocol conformance probe.")
    parser.add_argument("--self-test", action="store_true", help="Run fault-detecting self-tests.")
    parser.add_argument("--junit", type=Path, default=None, help="Write zero-skip JUnit XML report to path.")
    parser.add_argument(
        "--live",
        action="store_true",
        help="Opt-in live HTTPS HEAD probe against remote providers (never used in PR CI).",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-provider live HTTPS timeout in seconds.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()

    start = time.perf_counter()
    catalog = build_provider_catalog()
    global_errs, per_provider = validate_catalog(catalog)
    elapsed_s = time.perf_counter() - start

    if args.junit is not None:
        emit_junit_xml(args.junit, catalog, global_errs, per_provider, elapsed_s)

    all_errs = [*global_errs, *(err for errs in per_provider.values() for err in errs)]
    if all_errs:
        for err in all_errs:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    remote_count = sum(1 for p in catalog if not p.local_loopback)
    local_count = sum(1 for p in catalog if p.local_loopback)
    print(
        f"OK: {len(catalog)}/{MIN_PROVIDER_COUNT} provider conformance profiles verified offline "
        f"(remote={remote_count}, local_loopback={local_count}, elapsed={elapsed_s * 1000:.2f}ms)."
    )

    if args.live:
        reachable = 0
        for prof in catalog:
            if prof.local_loopback:
                continue
            ok, detail = probe_live_remote(prof, timeout_s=args.timeout)
            status = "UP" if ok else "UNREACHABLE"
            print(f"[live] {status}: {prof.provider_id} ({prof.base_url}) -> {detail}")
            if ok:
                reachable += 1
        print(f"[live] summary: {reachable}/{remote_count} remote HTTPS endpoints responded.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
