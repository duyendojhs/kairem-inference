"""Deterministic offline differential corpus for the Python Reference Oracle (I-12, I-19).

Contains deterministic hand-crafted and seeded property-based (`seed=20270102`) test cases covering:
- IR & lossless fast-path translation (multi-tool, thinking+signature, Unicode/combining, empty/malformed)
- 1-byte UTF-8-safe SSE & Ollama NDJSON streaming translation (chunked multi-tool JSON, thinking+signature, late/missing usage, combining Unicode, malformed/empty streams)
- 2-tier key pool, routing, 85% preemption, capability parity (`tools`+`vision`+`min_context_tokens`), pre- vs post-first-byte retry/failover, budget caps & alerts
- GatewayRouteError HTTP status taxonomy across all 13 variants
- Seeded deterministic property-based IR & 1-byte streaming cases (`PROP_SEED = 20270102`)
"""

from __future__ import annotations

from dataclasses import dataclass
import random
from typing import Any

from ml.oracle.ir_oracle import compact_json

UTF8_SAMPLE: str = "Xin chào 🌊 中文 日本語 🚀"
UNICODE_EDGE_SAMPLE: str = "Cafe\u0301 a\u0300\u0323 \U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466 \U0001f469\U0001f3fd\u200d\U0001f4bb \u0645\u0631\u062d\u0628\u0627 \u4e2d\u6587 \U0001f30a"
PROP_SEED: int = 20270102


@dataclass(frozen=True, slots=True)
class CorpusCase:
    name: str
    subcommand: str  # "parity-ir" | "parity-stream" | "parity-router" | "parity-errors"
    payload: dict[str, Any]


def _sse(event: str | None, data: str) -> bytes:
    parts: list[str] = []
    if event is not None:
        parts.append(f"event: {event}\n")
    for line in data.split("\n"):
        parts.append(f"data: {line}\n")
    parts.append("\n")
    return "".join(parts).encode("utf-8")


def _ndjson(*objs: dict[str, Any]) -> bytes:
    return "".join(compact_json(o) + "\n" for o in objs).encode("utf-8")


def _ep(
    provider_id: str,
    key_id: str,
    cost_tier: str,
    *,
    weight: int = 100,
    tools: bool = True,
    vision: bool = True,
    structured_json: bool = True,
    max_context_tokens: int = 128_000,
    in_rate: int = 0,
    out_rate: int = 0,
    rpm: int = 100,
    tpm: int = 100_000,
    rpd: int = 1_000,
) -> dict[str, Any]:
    return {
        "provider_id": provider_id,
        "key_id": key_id,
        "cost_tier": cost_tier,
        "weight": weight,
        "tools": tools,
        "vision": vision,
        "structured_json": structured_json,
        "max_context_tokens": max_context_tokens,
        "input_micro_usd_per_1k": in_rate,
        "output_micro_usd_per_1k": out_rate,
        "rpm": rpm,
        "tpm": tpm,
        "rpd": rpd,
    }


def _default_req(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "tools": False,
        "vision": False,
        "structured_json": False,
        "min_context_tokens": 0,
    }
    base.update(overrides)
    return base


def _build_ir_cases() -> list[CorpusCase]:
    verbatim_openai = (
        '{"model":"gpt-5","temperature":1.00,"top_p":0.30000000000000004,"min_p":1e-5,"bias":-0.0,'
        '"messages":[{"role":"user","content":"escape: \\"quote\\" \\/slash\\/ \\u003ctag\\u003e \\\\path"}],'
        '"x_vendor":{"cache_control":{"type":"ephemeral"},"order":[3,1,2]}}'
    )
    verbatim_anthropic = (
        '{"model":"claude-sonnet-4","max_tokens":512,"temperature":0.50,'
        '"messages":[{"role":"user","content":"hello \\u003cworld\\u003e"}],'
        '"metadata":{"x_custom_order":[9,8,7]}}'
    )
    oai_full = compact_json(
        {
            "model": "claude-sonnet-4",
            "messages": [
                {"role": "system", "content": "Rule 1."},
                {"role": "developer", "content": "Rule 2."},
                {"role": "user", "content": f"Check weather: {UTF8_SAMPLE}"},
                {
                    "role": "assistant",
                    "reasoning_content": "Need lookup_weather tool",
                    "content": "Calling tool now.",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "lookup_weather",
                                "arguments": '{"city":"Hanoi"}',
                            },
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "28C sunny"},
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "lookup_weather",
                        "description": "Fetch weather",
                        "parameters": {
                            "type": "object",
                            "properties": {"city": {"type": "string"}},
                            "required": ["city"],
                        },
                    },
                }
            ],
            "max_tokens": 256,
            "temperature": 0.25,
            "stream": True,
        }
    )
    anth_full = compact_json(
        {
            "model": "gpt-5",
            "system": [
                {"type": "text", "text": "Be concise."},
                {"type": "text", "text": "Cite tool results."},
            ],
            "messages": [
                {"role": "user", "content": f"Analyze {UTF8_SAMPLE}"},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": "Step 1", "signature": "sig_abc"},
                        {"type": "text", "text": "Checking"},
                        {
                            "type": "tool_use",
                            "id": "tu_1",
                            "name": "search_docs",
                            "input": {"q": "kairem"},
                        },
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "tu_1",
                            "content": [{"type": "text", "text": "Found 3 docs"}],
                        }
                    ],
                },
            ],
            "tools": [
                {
                    "name": "search_docs",
                    "description": "Search internal docs",
                    "input_schema": {
                        "type": "object",
                        "properties": {"q": {"type": "string"}},
                    },
                }
            ],
            "max_tokens": 512,
            "temperature": 0.5,
            "stream": False,
        }
    )
    gem_full = compact_json(
        {
            "model": "gemini-2.5-pro",
            "systemInstruction": {"parts": [{"text": "Be precise."}]},
            "contents": [
                {"role": "user", "parts": [{"text": f"Query {UTF8_SAMPLE}"}]},
                {
                    "role": "model",
                    "parts": [
                        {"text": "Thinking deeply", "thought": True, "thoughtSignature": "gsig_1"},
                        {
                            "functionCall": {
                                "id": "fc_1",
                                "name": "calc",
                                "args": {"expr": "2+2"},
                            }
                        },
                    ],
                },
                {
                    "role": "user",
                    "parts": [
                        {
                            "functionResponse": {
                                "id": "fc_1",
                                "name": "calc",
                                "response": {"content": "4"},
                            }
                        }
                    ],
                },
            ],
            "tools": [
                {
                    "functionDeclarations": [
                        {
                            "name": "calc",
                            "description": "Evaluate math",
                            "parameters": {"type": "object"},
                        }
                    ]
                }
            ],
            "generationConfig": {"maxOutputTokens": 128, "temperature": 0.0},
            "stream": True,
        }
    )
    ollama_full = compact_json(
        {
            "model": "qwen3:14b",
            "messages": [
                {"role": "system", "content": "Sys A"},
                {"role": "system", "content": "Sys B"},
                {"role": "user", "content": f"Ping {UTF8_SAMPLE}"},
                {
                    "role": "assistant",
                    "content": "",
                    "thinking": "Use ping tool",
                    "tool_calls": [
                        {
                            "id": "ol_1",
                            "function": {"name": "ping", "arguments": {"n": 1}},
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "ol_1", "tool_name": "ping", "content": "pong"},
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "ping",
                        "description": "Send ping",
                        "parameters": {"type": "object"},
                    },
                }
            ],
            "options": {"num_predict": 64, "temperature": 0.5},
            "stream": False,
        }
    )

    return [
        CorpusCase(
            "ir_fast_path_openai_verbatim",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "openai",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": verbatim_openai,
            },
        ),
        CorpusCase(
            "ir_fast_path_anthropic_verbatim",
            "parity-ir",
            {
                "ingress": "anthropic",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": verbatim_anthropic,
            },
        ),
        CorpusCase(
            "ir_openai_to_anthropic_full",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": oai_full,
            },
        ),
        CorpusCase(
            "ir_anthropic_to_openai_full",
            "parity-ir",
            {
                "ingress": "anthropic",
                "egress": "openai",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": anth_full,
            },
        ),
        CorpusCase(
            "ir_openai_to_gemini_full",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "gemini",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": oai_full,
            },
        ),
        CorpusCase(
            "ir_gemini_to_openai_full",
            "parity-ir",
            {
                "ingress": "gemini",
                "egress": "openai",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": gem_full,
            },
        ),
        CorpusCase(
            "ir_openai_to_ollama_full",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "ollama",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": oai_full,
            },
        ),
        CorpusCase(
            "ir_ollama_to_openai_full",
            "parity-ir",
            {
                "ingress": "ollama",
                "egress": "openai",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": ollama_full,
            },
        ),
        CorpusCase(
            "ir_same_dialect_with_rewrite_forces_translation",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "openai",
                "profile_rewrite": True,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": oai_full,
            },
        ),
        CorpusCase(
            "ir_neg_invalid_json",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": '{"model": "gpt-5", "messages": [',
            },
        ),
        CorpusCase(
            "ir_neg_unsupported_dialect",
            "parity-ir",
            {
                "ingress": "cohere",
                "egress": "openai",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": oai_full,
            },
        ),
        CorpusCase(
            "ir_neg_missing_model_and_bad_n",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": '{"n":2,"model":"gpt-5","messages":[]}',
            },
        ),
        CorpusCase(
            "ir_multi_tool_openai_to_anthropic",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": compact_json(
                    {
                        "model": "claude-sonnet-4",
                        "messages": [
                            {"role": "user", "content": f"Run 2 tools: {UNICODE_EDGE_SAMPLE}"},
                            {
                                "role": "assistant",
                                "content": "Invoking weather and fx tools.",
                                "tool_calls": [
                                    {
                                        "id": "call_multi_1",
                                        "type": "function",
                                        "function": {
                                            "name": "get_weather",
                                            "arguments": '{"city":"Hanoi","units":"c"}',
                                        },
                                    },
                                    {
                                        "id": "call_multi_2",
                                        "type": "function",
                                        "function": {
                                            "name": "get_fx",
                                            "arguments": '{"pair":"USD/VND"}',
                                        },
                                    },
                                ],
                            },
                            {"role": "tool", "tool_call_id": "call_multi_1", "content": "29C"},
                            {"role": "tool", "tool_call_id": "call_multi_2", "content": "25400"},
                        ],
                        "tools": [
                            {
                                "type": "function",
                                "function": {
                                    "name": "get_weather",
                                    "parameters": {"type": "object"},
                                },
                            },
                            {
                                "type": "function",
                                "function": {
                                    "name": "get_fx",
                                    "parameters": {"type": "object"},
                                },
                            },
                        ],
                        "max_tokens": 256,
                        "temperature": 0.5,
                        "stream": True,
                    }
                ),
            },
        ),
        CorpusCase(
            "ir_anthropic_thinking_signature_to_gemini",
            "parity-ir",
            {
                "ingress": "anthropic",
                "egress": "gemini",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": anth_full,
            },
        ),
        CorpusCase(
            "ir_anthropic_thinking_signature_to_ollama",
            "parity-ir",
            {
                "ingress": "anthropic",
                "egress": "ollama",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": anth_full,
            },
        ),
        CorpusCase(
            "ir_gemini_thinking_signature_to_anthropic",
            "parity-ir",
            {
                "ingress": "gemini",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": gem_full,
            },
        ),
        CorpusCase(
            "ir_unicode_combining_zwj_openai_to_anthropic",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": compact_json(
                    {
                        "model": "claude-sonnet-4",
                        "messages": [
                            {"role": "system", "content": UNICODE_EDGE_SAMPLE},
                            {"role": "user", "content": f"Echo: {UNICODE_EDGE_SAMPLE}"},
                        ],
                        "max_tokens": 128,
                        "temperature": 0.25,
                    }
                ),
            },
        ),
        CorpusCase(
            "ir_neg_empty_payload",
            "parity-ir",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "profile_rewrite": False,
                "content_middleware": False,
                "stream_rewrite": False,
                "payload": "",
            },
        ),
    ]


def _build_stream_cases() -> list[CorpusCase]:
    oai_tools_sse = b"".join(
        [
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [
                            {"index": 0, "delta": {"content": UTF8_SAMPLE}, "finish_reason": None}
                        ],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_w1",
                                            "type": "function",
                                            "function": {"name": "weather", "arguments": '{"city":'},
                                        }
                                    ]
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {"index": 0, "function": {"arguments": '"Hanoi"}'}}
                                    ]
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [],
                        "usage": {"prompt_tokens": 30, "completion_tokens": 12, "total_tokens": 42},
                    }
                ),
            ),
            _sse(None, "[DONE]"),
        ]
    )

    anth_thinking_sse = b"".join(
        [
            _sse(
                "message_start",
                compact_json(
                    {
                        "type": "message_start",
                        "message": {
                            "id": "msg_42",
                            "type": "message",
                            "role": "assistant",
                            "model": "claude-sonnet-4",
                            "content": [],
                            "usage": {"input_tokens": 18, "output_tokens": 0},
                        },
                    }
                ),
            ),
            _sse(
                "content_block_start",
                compact_json(
                    {
                        "type": "content_block_start",
                        "index": 0,
                        "content_block": {"type": "thinking", "thinking": ""},
                    }
                ),
            ),
            _sse(
                "content_block_delta",
                compact_json(
                    {
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": {"type": "thinking_delta", "thinking": "Reasoning step 🌊"},
                    }
                ),
            ),
            _sse(
                "content_block_delta",
                compact_json(
                    {
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": {"type": "signature_delta", "signature": "sig_99"},
                    }
                ),
            ),
            _sse("content_block_stop", '{"type":"content_block_stop","index":0}'),
            _sse(
                "content_block_start",
                compact_json(
                    {
                        "type": "content_block_start",
                        "index": 1,
                        "content_block": {"type": "text", "text": ""},
                    }
                ),
            ),
            _sse(
                "content_block_delta",
                compact_json(
                    {
                        "type": "content_block_delta",
                        "index": 1,
                        "delta": {"type": "text_delta", "text": UTF8_SAMPLE},
                    }
                ),
            ),
            _sse("content_block_stop", '{"type":"content_block_stop","index":1}'),
            _sse(
                "message_delta",
                compact_json(
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": "end_turn"},
                        "usage": {"output_tokens": 9},
                    }
                ),
            ),
            _sse("message_stop", '{"type":"message_stop"}'),
        ]
    )

    oai_simple_sse = b"".join(
        [
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-g",
                        "object": "chat.completion.chunk",
                        "model": "gemini-2.5-pro",
                        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-g",
                        "object": "chat.completion.chunk",
                        "model": "gemini-2.5-pro",
                        "choices": [
                            {"index": 0, "delta": {"content": UTF8_SAMPLE}, "finish_reason": None}
                        ],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-g",
                        "object": "chat.completion.chunk",
                        "model": "gemini-2.5-pro",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-g",
                        "object": "chat.completion.chunk",
                        "model": "gemini-2.5-pro",
                        "choices": [],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                    }
                ),
            ),
            _sse(None, "[DONE]"),
        ]
    )

    gemini_full_sse = b"".join(
        [
            _sse(None, compact_json({"responseId": "gem-1", "modelVersion": "gemini-2.5-pro"})),
            _sse(
                None,
                compact_json(
                    {
                        "candidates": [
                            {
                                "content": {
                                    "role": "model",
                                    "parts": [
                                        {
                                            "text": "Thinking step",
                                            "thought": True,
                                            "thoughtSignature": "gs_1",
                                        }
                                    ],
                                }
                            }
                        ]
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "candidates": [
                            {
                                "content": {
                                    "role": "model",
                                    "parts": [
                                        {"text": UTF8_SAMPLE},
                                        {
                                            "functionCall": {
                                                "id": "fc_g1",
                                                "name": "lookup",
                                                "args": {"city": "Hanoi"},
                                            }
                                        },
                                    ],
                                }
                            }
                        ]
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "candidates": [{"finishReason": "STOP"}],
                        "usageMetadata": {
                            "promptTokenCount": 14,
                            "candidatesTokenCount": 8,
                            "totalTokenCount": 22,
                        },
                    }
                ),
            ),
        ]
    )

    ollama_ndjson = _ndjson(
        {"model": "qwen3:14b", "created_at": "ol-stream-1", "done": False},
        {"message": {"role": "assistant", "content": "", "thinking": "Plan 🌊"}, "done": False},
        {"message": {"role": "assistant", "content": UTF8_SAMPLE}, "done": False},
        {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "tc_ol_1", "function": {"name": "ping", "arguments": {"n": 2}}}
                ],
            },
            "done": False,
        },
        {"done": True, "done_reason": "stop", "prompt_eval_count": 21, "eval_count": 13},
    )

    ollama_text_ndjson = _ndjson(
        {"model": "qwen3:14b", "created_at": "ol-stream-2", "done": False},
        {"message": {"role": "assistant", "content": UTF8_SAMPLE}, "done": False},
        {"done": True, "done_reason": "stop", "prompt_eval_count": 15, "eval_count": 6},
    )

    oai_truncated_sse = b"".join(
        [
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-trunc",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [{"index": 0, "delta": {"content": "Hi"}, "finish_reason": None}],
                    }
                ),
            ),
            _sse(
                None,
                compact_json(
                    {
                        "id": "chatcmpl-trunc",
                        "object": "chat.completion.chunk",
                        "model": "gpt-5",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                ),
            ),
        ]
    )

    anth_missing_stop_sse = b"".join(
        [
            _sse(
                "message_start",
                compact_json(
                    {
                        "type": "message_start",
                        "message": {
                            "id": "msg_trunc",
                            "type": "message",
                            "role": "assistant",
                            "model": "claude-sonnet-4",
                            "content": [],
                            "usage": {"input_tokens": 5, "output_tokens": 0},
                        },
                    }
                ),
            ),
            _sse(
                "content_block_delta",
                compact_json(
                    {
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": {"type": "text_delta", "text": "Partial"},
                    }
                ),
            ),
            _sse(
                "message_delta",
                compact_json(
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": "end_turn"},
                        "usage": {"output_tokens": 2},
                    }
                ),
            ),
        ]
    )

    fast_path_wire = (
        f": keepalive\ndata: {{\"x_vendor\":\"raw\",\"text\":\"{UTF8_SAMPLE}\"}}\r\n\r\n".encode("utf-8")
    )

    return [
        CorpusCase(
            "stream_openai_to_anthropic_1b_utf8_tools",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": oai_tools_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_anthropic_to_openai_1b_thinking",
            "parity-stream",
            {
                "ingress": "anthropic",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": anth_thinking_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_openai_to_gemini_1b_utf8",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "gemini",
                "chunk_size": 1,
                "wire_hex": oai_simple_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_ollama_ndjson_to_openai_1b",
            "parity-stream",
            {
                "ingress": "ollama",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": ollama_ndjson.hex(),
            },
        ),
        CorpusCase(
            "stream_ollama_ndjson_to_anthropic_1b",
            "parity-stream",
            {
                "ingress": "ollama",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": ollama_text_ndjson.hex(),
            },
        ),
        CorpusCase(
            "stream_gemini_to_ollama_1b_tools_thinking",
            "parity-stream",
            {
                "ingress": "gemini",
                "egress": "ollama",
                "chunk_size": 1,
                "wire_hex": gemini_full_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_anthropic_to_gemini_1b_thinking",
            "parity-stream",
            {
                "ingress": "anthropic",
                "egress": "gemini",
                "chunk_size": 1,
                "wire_hex": anth_thinking_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_openai_to_ollama_1b_tools",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "ollama",
                "chunk_size": 1,
                "wire_hex": oai_tools_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_fast_path_openai_1b_verbatim",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": fast_path_wire.hex(),
            },
        ),
        CorpusCase(
            "stream_neg_openai_truncated_eof",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": oai_truncated_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_neg_anthropic_missing_message_stop",
            "parity-stream",
            {
                "ingress": "anthropic",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": anth_missing_stop_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_neg_unsupported_dialect",
            "parity-stream",
            {
                "ingress": "cohere",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": "",
            },
        ),
        CorpusCase(
            "stream_neg_invalid_hex",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": "zz",
            },
        ),
        CorpusCase(
            "stream_multi_tool_chunked_args_openai_to_anthropic_1b",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": b"".join(
                    [
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {
                                                "tool_calls": [
                                                    {
                                                        "index": 0,
                                                        "id": "call_a",
                                                        "type": "function",
                                                        "function": {"name": "weather", "arguments": '{"ci'},
                                                    }
                                                ]
                                            },
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {
                                                "tool_calls": [
                                                    {"index": 0, "function": {"arguments": 'ty":"Hanoi"}'}}
                                                ]
                                            },
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {
                                                "tool_calls": [
                                                    {
                                                        "index": 1,
                                                        "id": "call_b",
                                                        "type": "function",
                                                        "function": {"name": "fx", "arguments": '{"pair":'},
                                                    }
                                                ]
                                            },
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {
                                                "tool_calls": [
                                                    {"index": 1, "function": {"arguments": '"USD/VND"}'}}
                                                ]
                                            },
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-mt",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [],
                                    "usage": {
                                        "prompt_tokens": 44,
                                        "completion_tokens": 21,
                                        "total_tokens": 65,
                                    },
                                }
                            ),
                        ),
                        _sse(None, "[DONE]"),
                    ]
                ).hex(),
            },
        ),
        CorpusCase(
            "stream_multi_tool_chunked_args_anthropic_to_openai_1b",
            "parity-stream",
            {
                "ingress": "anthropic",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": b"".join(
                    [
                        _sse(
                            "message_start",
                            compact_json(
                                {
                                    "type": "message_start",
                                    "message": {
                                        "id": "msg_mt",
                                        "type": "message",
                                        "role": "assistant",
                                        "model": "claude-sonnet-4",
                                        "content": [],
                                        "usage": {"input_tokens": 31, "output_tokens": 0},
                                    },
                                }
                            ),
                        ),
                        _sse(
                            "content_block_start",
                            compact_json(
                                {
                                    "type": "content_block_start",
                                    "index": 0,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": "tu_a",
                                        "name": "weather",
                                        "input": {},
                                    },
                                }
                            ),
                        ),
                        _sse(
                            "content_block_delta",
                            compact_json(
                                {
                                    "type": "content_block_delta",
                                    "index": 0,
                                    "delta": {"type": "input_json_delta", "partial_json": '{"city":'},
                                }
                            ),
                        ),
                        _sse(
                            "content_block_delta",
                            compact_json(
                                {
                                    "type": "content_block_delta",
                                    "index": 0,
                                    "delta": {"type": "input_json_delta", "partial_json": '"Tokyo"}'},
                                }
                            ),
                        ),
                        _sse("content_block_stop", '{"type":"content_block_stop","index":0}'),
                        _sse(
                            "content_block_start",
                            compact_json(
                                {
                                    "type": "content_block_start",
                                    "index": 1,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": "tu_b",
                                        "name": "time_now",
                                        "input": {},
                                    },
                                }
                            ),
                        ),
                        _sse(
                            "content_block_delta",
                            compact_json(
                                {
                                    "type": "content_block_delta",
                                    "index": 1,
                                    "delta": {"type": "input_json_delta", "partial_json": '{"tz":"Asia/'},
                                }
                            ),
                        ),
                        _sse(
                            "content_block_delta",
                            compact_json(
                                {
                                    "type": "content_block_delta",
                                    "index": 1,
                                    "delta": {"type": "input_json_delta", "partial_json": 'Tokyo"}'},
                                }
                            ),
                        ),
                        _sse("content_block_stop", '{"type":"content_block_stop","index":1}'),
                        _sse(
                            "message_delta",
                            compact_json(
                                {
                                    "type": "message_delta",
                                    "delta": {"stop_reason": "tool_use"},
                                    "usage": {"output_tokens": 17},
                                }
                            ),
                        ),
                        _sse("message_stop", '{"type":"message_stop"}'),
                    ]
                ).hex(),
            },
        ),
        CorpusCase(
            "stream_anthropic_thinking_signature_to_ollama_1b",
            "parity-stream",
            {
                "ingress": "anthropic",
                "egress": "ollama",
                "chunk_size": 1,
                "wire_hex": anth_thinking_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_gemini_thinking_signature_to_anthropic_1b",
            "parity-stream",
            {
                "ingress": "gemini",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": gemini_full_sse.hex(),
            },
        ),
        CorpusCase(
            "stream_late_usage_and_cache_anthropic_to_openai_1b",
            "parity-stream",
            {
                "ingress": "anthropic",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": b"".join(
                    [
                        _sse(
                            "message_start",
                            compact_json(
                                {
                                    "type": "message_start",
                                    "message": {
                                        "id": "msg_late_u",
                                        "type": "message",
                                        "role": "assistant",
                                        "model": "claude-sonnet-4",
                                        "content": [],
                                        "usage": {
                                            "input_tokens": 50,
                                            "output_tokens": 0,
                                            "cache_read_input_tokens": 20,
                                        },
                                    },
                                }
                            ),
                        ),
                        _sse(
                            "content_block_start",
                            compact_json(
                                {
                                    "type": "content_block_start",
                                    "index": 0,
                                    "content_block": {"type": "text", "text": ""},
                                }
                            ),
                        ),
                        _sse(
                            "content_block_delta",
                            compact_json(
                                {
                                    "type": "content_block_delta",
                                    "index": 0,
                                    "delta": {"type": "text_delta", "text": UNICODE_EDGE_SAMPLE},
                                }
                            ),
                        ),
                        _sse("content_block_stop", '{"type":"content_block_stop","index":0}'),
                        _sse(
                            "message_delta",
                            compact_json(
                                {
                                    "type": "message_delta",
                                    "delta": {"stop_reason": "end_turn"},
                                }
                            ),
                        ),
                        _sse(
                            "message_delta",
                            compact_json(
                                {
                                    "type": "message_delta",
                                    "delta": {},
                                    "usage": {"output_tokens": 14},
                                }
                            ),
                        ),
                        _sse("message_stop", '{"type":"message_stop"}'),
                    ]
                ).hex(),
            },
        ),
        CorpusCase(
            "stream_missing_usage_openai_to_anthropic_1b",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": b"".join(
                    [
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-nousage",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-nousage",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {"content": UNICODE_EDGE_SAMPLE},
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                            ),
                        ),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "id": "chatcmpl-nousage",
                                    "object": "chat.completion.chunk",
                                    "model": "gpt-5",
                                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                                }
                            ),
                        ),
                        _sse(None, "[DONE]"),
                    ]
                ).hex(),
            },
        ),
        CorpusCase(
            "stream_missing_usage_gemini_to_openai_1b",
            "parity-stream",
            {
                "ingress": "gemini",
                "egress": "openai",
                "chunk_size": 1,
                "wire_hex": b"".join(
                    [
                        _sse(None, compact_json({"responseId": "gem-nu", "modelVersion": "gemini-2.5-pro"})),
                        _sse(
                            None,
                            compact_json(
                                {
                                    "candidates": [
                                        {
                                            "content": {
                                                "role": "model",
                                                "parts": [{"text": UNICODE_EDGE_SAMPLE}],
                                            },
                                            "finishReason": "STOP",
                                        }
                                    ]
                                }
                            ),
                        ),
                    ]
                ).hex(),
            },
        ),
        CorpusCase(
            "stream_empty_payload_openai_to_anthropic",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": "",
            },
        ),
        CorpusCase(
            "stream_neg_malformed_json_frame",
            "parity-stream",
            {
                "ingress": "openai",
                "egress": "anthropic",
                "chunk_size": 1,
                "wire_hex": b'data: {"choices":[\n\n'.hex(),
            },
        ),
    ]


def _build_router_cases() -> list[CorpusCase]:
    free_ep = _ep("groq", "free-1", "free", weight=100, rpm=10)
    paid_ep = _ep("openai", "paid-1", "paid", weight=200, in_rate=1_000, out_rate=2_000, rpm=100)

    return [
        CorpusCase(
            "router_strict_free_never_spills_on_429_503",
            "parity-router",
            {
                "spend_mode": "strict-free",
                "hard_budget_cap": 100_000,
                "max_attempts": 2,
                "failure_threshold": 3,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [free_ep, paid_ep],
                "outcomes": [
                    {"kind": "failed", "status": 429, "first_byte_emitted": False},
                    {"kind": "failed", "status": 503, "first_byte_emitted": False},
                ],
            },
        ),
        CorpusCase(
            "router_strict_free_never_spills_on_85pct_preempt",
            "parity-router",
            {
                "spend_mode": "strict-free",
                "hard_budget_cap": 100_000,
                "max_attempts": 2,
                "failure_threshold": 3,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 100,
                "max_output_tokens": 100,
                "endpoints": [_ep("groq", "free-rpm10", "free", rpm=10), paid_ep],
                "warmup_calls": 9,
                "outcomes": [
                    {"kind": "success", "actual_prompt_tokens": 50, "actual_output_tokens": 50}
                ],
            },
        ),
        CorpusCase(
            "router_free_then_paid_unset_cap_fails_closed",
            "parity-router",
            {
                "spend_mode": "free-then-paid",
                "hard_budget_cap": None,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 500,
                "max_output_tokens": 500,
                "endpoints": [_ep("groq", "free-rpm1", "free", rpm=1), paid_ep],
                "warmup_calls": 1,
                "outcomes": [
                    {"kind": "success", "actual_prompt_tokens": 500, "actual_output_tokens": 500}
                ],
            },
        ),
        CorpusCase(
            "router_free_then_paid_spills_and_refunds",
            "parity-router",
            {
                "spend_mode": "free-then-paid",
                "hard_budget_cap": 100_000,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [_ep("groq", "free-rpm1", "free", rpm=1), paid_ep],
                "warmup_calls": 1,
                "outcomes": [
                    {"kind": "success", "actual_prompt_tokens": 400, "actual_output_tokens": 200}
                ],
            },
        ),
        CorpusCase(
            "router_paid_only_unset_cap",
            "parity-router",
            {
                "spend_mode": "paid-only",
                "hard_budget_cap": None,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [paid_ep],
                "outcomes": [],
            },
        ),
        CorpusCase(
            "router_paid_only_over_cap",
            "parity-router",
            {
                "spend_mode": "paid-only",
                "hard_budget_cap": 500,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [paid_ep],
                "outcomes": [],
            },
        ),
        CorpusCase(
            "router_85pct_rpm_preemption_rotates_backup",
            "parity-router",
            {
                "spend_mode": "strict-free",
                "hard_budget_cap": None,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 100,
                "max_output_tokens": 100,
                "endpoints": [
                    _ep("groq", "free-primary", "free", weight=200, rpm=10),
                    _ep("cerebras", "free-backup", "free", weight=100, rpm=10),
                ],
                "warmup_calls": 9,
                "outcomes": [
                    {"kind": "success", "actual_prompt_tokens": 100, "actual_output_tokens": 50}
                ],
            },
        ),
        CorpusCase(
            "router_capability_parity_vision_and_context",
            "parity-router",
            {
                "spend_mode": "strict-free",
                "hard_budget_cap": None,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(vision=True, min_context_tokens=128_000),
                "estimated_prompt_tokens": 500,
                "max_output_tokens": 500,
                "endpoints": [
                    _ep("groq", "no-vision", "free", weight=300, vision=False, max_context_tokens=200_000),
                    _ep("fireworks", "small-ctx", "free", weight=250, vision=True, max_context_tokens=32_000),
                    _ep("together", "capable", "free", weight=100, vision=True, max_context_tokens=128_000),
                ],
                "outcomes": [
                    {"kind": "success", "actual_prompt_tokens": 500, "actual_output_tokens": 200}
                ],
            },
        ),
        CorpusCase(
            "router_auth_401_disables_key_with_alert",
            "parity-router",
            {
                "spend_mode": "strict-free",
                "hard_budget_cap": None,
                "max_attempts": 3,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 100,
                "max_output_tokens": 100,
                "endpoints": [
                    _ep("alpha", "k1", "free", weight=200),
                    _ep("beta", "k2", "free", weight=100),
                ],
                "outcomes": [
                    {"kind": "failed", "status": 401, "first_byte_emitted": False},
                    {"kind": "success", "actual_prompt_tokens": 100, "actual_output_tokens": 50},
                ],
            },
        ),
        CorpusCase(
            "router_post_first_byte_503_blocks_retry",
            "parity-router",
            {
                "spend_mode": "paid-only",
                "hard_budget_cap": 100_000,
                "max_attempts": 3,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [
                    _ep("anthropic", "paid-a", "paid", weight=200, in_rate=1_000, out_rate=2_000),
                    _ep("openai", "paid-b", "paid", weight=100, in_rate=1_000, out_rate=2_000),
                ],
                "outcomes": [
                    {
                        "kind": "failed",
                        "status": 503,
                        "first_byte_emitted": True,
                        "actual_prompt_tokens": 0,
                        "actual_output_tokens": 0,
                    },
                    {"kind": "success", "actual_prompt_tokens": 100, "actual_output_tokens": 50},
                ],
            },
        ),
        CorpusCase(
            "router_non_retryable_422_no_retry",
            "parity-router",
            {
                "spend_mode": "strict-free",
                "hard_budget_cap": None,
                "max_attempts": 3,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 100,
                "max_output_tokens": 100,
                "endpoints": [
                    _ep("alpha", "k1", "free", weight=200),
                    _ep("beta", "k2", "free", weight=100),
                ],
                "outcomes": [
                    {"kind": "failed", "status": 422, "first_byte_emitted": False},
                    {"kind": "success", "actual_prompt_tokens": 100, "actual_output_tokens": 50},
                ],
            },
        ),
        CorpusCase(
            "router_over_cap_actual_spend_emits_alert",
            "parity-router",
            {
                "spend_mode": "paid-only",
                "hard_budget_cap": 3_000,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [paid_ep],
                "outcomes": [
                    {"kind": "success", "actual_prompt_tokens": 2_000, "actual_output_tokens": 1_000}
                ],
            },
        ),
        CorpusCase(
            "router_store_unavailable_fails_closed",
            "parity-router",
            {
                "spend_mode": "paid-only",
                "hard_budget_cap": 100_000,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [paid_ep],
                "store_unavailable": True,
                "outcomes": [],
            },
        ),
        CorpusCase(
            "router_capability_mismatch_tools_vision_context_none_eligible",
            "parity-router",
            {
                "spend_mode": "free-then-paid",
                "hard_budget_cap": 100_000,
                "max_attempts": 2,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(tools=True, vision=True, min_context_tokens=128_000),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [
                    _ep("p1", "no-tools", "free", tools=False, vision=True, max_context_tokens=200_000),
                    _ep("p2", "no-vision", "free", tools=True, vision=False, max_context_tokens=200_000),
                    _ep("p3", "small-ctx", "paid", tools=True, vision=True, max_context_tokens=64_000, in_rate=1000, out_rate=2000),
                ],
                "outcomes": [],
            },
        ),
        CorpusCase(
            "router_pre_first_byte_503_retries_and_succeeds",
            "parity-router",
            {
                "spend_mode": "free-then-paid",
                "hard_budget_cap": 100_000,
                "max_attempts": 3,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(tools=True, vision=True, min_context_tokens=64_000),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [
                    _ep("alpha", "free-a", "free", weight=200, tools=True, vision=True, max_context_tokens=128_000),
                    _ep("beta", "free-b", "free", weight=100, tools=True, vision=True, max_context_tokens=128_000),
                ],
                "outcomes": [
                    {"kind": "failed", "status": 503, "first_byte_emitted": False},
                    {"kind": "success", "actual_prompt_tokens": 800, "actual_output_tokens": 300},
                ],
            },
        ),
        CorpusCase(
            "router_post_first_byte_500_aborts_without_retry",
            "parity-router",
            {
                "spend_mode": "free-then-paid",
                "hard_budget_cap": 100_000,
                "max_attempts": 3,
                "failure_threshold": 2,
                "cooldown_ms": 5_000,
                "required": _default_req(tools=True, vision=True, min_context_tokens=64_000),
                "estimated_prompt_tokens": 1_000,
                "max_output_tokens": 500,
                "endpoints": [
                    _ep("alpha", "free-a", "free", weight=200, tools=True, vision=True, max_context_tokens=128_000),
                    _ep("beta", "free-b", "free", weight=100, tools=True, vision=True, max_context_tokens=128_000),
                ],
                "outcomes": [
                    {"kind": "failed", "status": 500, "first_byte_emitted": True},
                    {"kind": "success", "actual_prompt_tokens": 800, "actual_output_tokens": 300},
                ],
            },
        ),
    ]


def _build_error_cases() -> list[CorpusCase]:
    return [
        CorpusCase(
            "errors_all_13_gateway_route_variants",
            "parity-errors",
            {
                "variants": [
                    "Unauthorized",
                    "UnknownModel",
                    "BudgetExceeded",
                    "BudgetCapUnset",
                    "BudgetStoreUnavailable",
                    "NoEligibleCandidate",
                    "RetriesExhausted",
                    "UpstreamFailedAfterFirstByte",
                    "UpstreamNonRetryable400",
                    "UpstreamNonRetryable401",
                    "UpstreamNonRetryable403",
                    "UpstreamNonRetryable404",
                    "UpstreamNonRetryable422",
                    "SettlementFailed",
                    "PricingOverflow",
                    "InvalidRequest",
                    "InvalidTenant",
                ]
            },
        )
    ]


def _build_seeded_property_cases(seed: int = PROP_SEED) -> list[CorpusCase]:
    """Generate deterministic seeded property-based IR & 1-byte SSE/NDJSON stream cases."""
    rng = random.Random(seed)
    dialects = ("openai", "anthropic", "gemini", "ollama")
    text_pool = (
        "Hello world",
        UTF8_SAMPLE,
        UNICODE_EDGE_SAMPLE,
        "Line 1\\nLine 2 \"quoted\"",
        "Symbols: <tag> & /path/",
    )
    temps = (None, 0.0, 0.25, 0.5, 0.75, 1.0)
    max_toks = (None, 64, 128, 512)
    cases: list[CorpusCase] = []

    # 8 seeded IR cases across all 4 ingress/egress dialects
    for idx in range(8):
        ingress = dialects[idx % len(dialects)]
        egress = dialects[(idx + 1 + rng.randrange(len(dialects) - 1)) % len(dialects)]
        model = f"prop-model-{idx}"
        sys_txt = rng.choice((None, rng.choice(text_pool)))
        user_txt = rng.choice(text_pool)
        include_tool = rng.choice((True, False))
        include_thinking = rng.choice((True, False))
        max_tok = rng.choice(max_toks)
        temp = rng.choice(temps)
        stream_flag = rng.choice((True, False))
        arg_val = rng.randint(1, 999)

        if ingress == "openai":
            msgs: list[dict[str, Any]] = []
            if sys_txt is not None:
                msgs.append({"role": "system", "content": sys_txt})
            msgs.append({"role": "user", "content": user_txt})
            if include_tool or include_thinking:
                asst: dict[str, Any] = {"role": "assistant", "content": "working"}
                if include_thinking:
                    asst["reasoning_content"] = f"plan-{idx} 🌊"
                if include_tool:
                    asst["tool_calls"] = [
                        {
                            "id": f"c_{idx}",
                            "type": "function",
                            "function": {
                                "name": "prop_tool",
                                "arguments": compact_json({"n": arg_val}),
                            },
                        }
                    ]
                msgs.append(asst)
                if include_tool:
                    msgs.append({"role": "tool", "tool_call_id": f"c_{idx}", "content": "ok"})
            body: dict[str, Any] = {"model": model, "messages": msgs, "stream": stream_flag}
            if max_tok is not None:
                body["max_tokens"] = max_tok
            if temp is not None:
                body["temperature"] = temp
            if include_tool:
                body["tools"] = [
                    {
                        "type": "function",
                        "function": {"name": "prop_tool", "parameters": {"type": "object"}},
                    }
                ]
        elif ingress == "anthropic":
            asst_blocks: list[dict[str, Any]] = []
            if include_thinking:
                asst_blocks.append(
                    {"type": "thinking", "thinking": f"think-{idx}", "signature": f"sig_{idx}"}
                )
            asst_blocks.append({"type": "text", "text": "answering"})
            if include_tool:
                asst_blocks.append(
                    {"type": "tool_use", "id": f"tu_{idx}", "name": "prop_tool", "input": {"n": arg_val}}
                )
            msgs = [{"role": "user", "content": user_txt}, {"role": "assistant", "content": asst_blocks}]
            if include_tool:
                msgs.append(
                    {
                        "role": "user",
                        "content": [{"type": "tool_result", "tool_use_id": f"tu_{idx}", "content": "ok"}],
                    }
                )
            body = {"model": model, "messages": msgs, "max_tokens": max_tok or 256, "stream": stream_flag}
            if sys_txt is not None:
                body["system"] = sys_txt
            if temp is not None:
                body["temperature"] = temp
            if include_tool:
                body["tools"] = [{"name": "prop_tool", "input_schema": {"type": "object"}}]
        elif ingress == "gemini":
            parts: list[dict[str, Any]] = []
            if include_thinking:
                parts.append({"text": f"gthink-{idx}", "thought": True, "thoughtSignature": f"gsig_{idx}"})
            parts.append({"text": "gtext"})
            if include_tool:
                parts.append(
                    {"functionCall": {"id": f"fc_{idx}", "name": "prop_tool", "args": {"n": arg_val}}}
                )
            contents: list[dict[str, Any]] = [
                {"role": "user", "parts": [{"text": user_txt}]},
                {"role": "model", "parts": parts},
            ]
            if include_tool:
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "id": f"fc_{idx}",
                                    "name": "prop_tool",
                                    "response": {"content": "ok"},
                                }
                            }
                        ],
                    }
                )
            body = {"model": model, "contents": contents, "stream": stream_flag}
            if sys_txt is not None:
                body["systemInstruction"] = {"parts": [{"text": sys_txt}]}
            if max_tok is not None or temp is not None:
                cfg: dict[str, Any] = {}
                if max_tok is not None:
                    cfg["maxOutputTokens"] = max_tok
                if temp is not None:
                    cfg["temperature"] = temp
                body["generationConfig"] = cfg
            if include_tool:
                body["tools"] = [
                    {"functionDeclarations": [{"name": "prop_tool", "parameters": {"type": "object"}}]}
                ]
        else:
            msgs = []
            if sys_txt is not None:
                msgs.append({"role": "system", "content": sys_txt})
            msgs.append({"role": "user", "content": user_txt})
            if include_tool or include_thinking:
                ol_asst: dict[str, Any] = {"role": "assistant", "content": "ol-ans"}
                if include_thinking:
                    ol_asst["thinking"] = f"othink-{idx}"
                if include_tool:
                    ol_asst["tool_calls"] = [
                        {"id": f"ol_{idx}", "function": {"name": "prop_tool", "arguments": {"n": arg_val}}}
                    ]
                msgs.append(ol_asst)
                if include_tool:
                    msgs.append(
                        {"role": "tool", "tool_call_id": f"ol_{idx}", "tool_name": "prop_tool", "content": "ok"}
                    )
            body = {"model": model, "messages": msgs, "stream": stream_flag}
            if max_tok is not None or temp is not None:
                opts: dict[str, Any] = {}
                if max_tok is not None:
                    opts["num_predict"] = max_tok
                if temp is not None:
                    opts["temperature"] = temp
                body["options"] = opts

        cases.append(
            CorpusCase(
                f"prop_ir_{idx:02d}_{ingress}_to_{egress}",
                "parity-ir",
                {
                    "ingress": ingress,
                    "egress": egress,
                    "profile_rewrite": False,
                    "content_middleware": False,
                    "stream_rewrite": False,
                    "payload": compact_json(body),
                },
            )
        )

    # 8 seeded 1-byte SSE/NDJSON streaming cases
    stream_pairs = (
        ("openai", "anthropic"),
        ("anthropic", "openai"),
        ("anthropic", "gemini"),
        ("gemini", "anthropic"),
        ("openai", "gemini"),
        ("gemini", "openai"),
        ("ollama", "openai"),
        ("ollama", "anthropic"),
    )
    for idx, (ingress, egress) in enumerate(stream_pairs):
        t1 = rng.choice(text_pool)
        t2 = rng.choice(text_pool)
        with_usage = rng.choice((True, False))
        p_tok = rng.randint(5, 80)
        c_tok = rng.randint(3, 40)
        finish = rng.choice(("stop", "length"))

        if ingress == "openai":
            frames = [
                _sse(
                    None,
                    compact_json(
                        {
                            "id": f"p-oai-{idx}",
                            "object": "chat.completion.chunk",
                            "model": f"m-{idx}",
                            "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
                        }
                    ),
                ),
                _sse(
                    None,
                    compact_json(
                        {
                            "id": f"p-oai-{idx}",
                            "object": "chat.completion.chunk",
                            "model": f"m-{idx}",
                            "choices": [{"index": 0, "delta": {"content": t1}, "finish_reason": None}],
                        }
                    ),
                ),
                _sse(
                    None,
                    compact_json(
                        {
                            "id": f"p-oai-{idx}",
                            "object": "chat.completion.chunk",
                            "model": f"m-{idx}",
                            "choices": [{"index": 0, "delta": {"content": t2}, "finish_reason": None}],
                        }
                    ),
                ),
                _sse(
                    None,
                    compact_json(
                        {
                            "id": f"p-oai-{idx}",
                            "object": "chat.completion.chunk",
                            "model": f"m-{idx}",
                            "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                        }
                    ),
                ),
            ]
            if with_usage:
                frames.append(
                    _sse(
                        None,
                        compact_json(
                            {
                                "id": f"p-oai-{idx}",
                                "object": "chat.completion.chunk",
                                "model": f"m-{idx}",
                                "choices": [],
                                "usage": {
                                    "prompt_tokens": p_tok,
                                    "completion_tokens": c_tok,
                                    "total_tokens": p_tok + c_tok,
                                },
                            }
                        ),
                    )
                )
            frames.append(_sse(None, "[DONE]"))
            wire = b"".join(frames)
        elif ingress == "anthropic":
            stop_str = "end_turn" if finish == "stop" else "max_tokens"
            msg_obj: dict[str, Any] = {
                "id": f"p-anth-{idx}",
                "type": "message",
                "role": "assistant",
                "model": f"m-{idx}",
                "content": [],
            }
            if with_usage:
                msg_obj["usage"] = {"input_tokens": p_tok, "output_tokens": 0}
            frames = [
                _sse("message_start", compact_json({"type": "message_start", "message": msg_obj})),
                _sse(
                    "content_block_start",
                    compact_json(
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {"type": "thinking", "thinking": ""},
                        }
                    ),
                ),
                _sse(
                    "content_block_delta",
                    compact_json(
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "thinking_delta", "thinking": f"step {idx}"},
                        }
                    ),
                ),
                _sse(
                    "content_block_delta",
                    compact_json(
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "signature_delta", "signature": f"psig_{idx}"},
                        }
                    ),
                ),
                _sse("content_block_stop", '{"type":"content_block_stop","index":0}'),
                _sse(
                    "content_block_start",
                    compact_json(
                        {
                            "type": "content_block_start",
                            "index": 1,
                            "content_block": {"type": "text", "text": ""},
                        }
                    ),
                ),
                _sse(
                    "content_block_delta",
                    compact_json(
                        {
                            "type": "content_block_delta",
                            "index": 1,
                            "delta": {"type": "text_delta", "text": t1},
                        }
                    ),
                ),
                _sse(
                    "content_block_delta",
                    compact_json(
                        {
                            "type": "content_block_delta",
                            "index": 1,
                            "delta": {"type": "text_delta", "text": t2},
                        }
                    ),
                ),
                _sse("content_block_stop", '{"type":"content_block_stop","index":1}'),
                _sse(
                    "message_delta",
                    compact_json(
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": stop_str},
                            **({"usage": {"output_tokens": c_tok}} if with_usage else {}),
                        }
                    ),
                ),
                _sse("message_stop", '{"type":"message_stop"}'),
            ]
            wire = b"".join(frames)
        elif ingress == "gemini":
            g_fin = "STOP" if finish == "stop" else "MAX_TOKENS"
            end_frame: dict[str, Any] = {"candidates": [{"finishReason": g_fin}]}
            if with_usage:
                end_frame["usageMetadata"] = {
                    "promptTokenCount": p_tok,
                    "candidatesTokenCount": c_tok,
                    "totalTokenCount": p_tok + c_tok,
                }
            wire = b"".join(
                [
                    _sse(None, compact_json({"responseId": f"p-gem-{idx}", "modelVersion": f"m-{idx}"})),
                    _sse(
                        None,
                        compact_json(
                            {
                                "candidates": [
                                    {
                                        "content": {
                                            "role": "model",
                                            "parts": [
                                                {"text": t1},
                                                {"text": t2},
                                            ],
                                        }
                                    }
                                ]
                            }
                        ),
                    ),
                    _sse(None, compact_json(end_frame)),
                ]
            )
        else:
            tail_obj: dict[str, Any] = {"done": True, "done_reason": finish}
            if with_usage:
                tail_obj["prompt_eval_count"] = p_tok
                tail_obj["eval_count"] = c_tok
            wire = _ndjson(
                {"model": f"m-{idx}", "created_at": f"p-ol-{idx}", "done": False},
                {"message": {"role": "assistant", "content": t1}, "done": False},
                {"message": {"role": "assistant", "content": t2}, "done": False},
                tail_obj,
            )

        cases.append(
            CorpusCase(
                f"prop_stream_{idx:02d}_{ingress}_to_{egress}_1b",
                "parity-stream",
                {
                    "ingress": ingress,
                    "egress": egress,
                    "chunk_size": 1,
                    "wire_hex": wire.hex(),
                },
            )
        )

    return cases


def build_corpus() -> list[CorpusCase]:
    """Return the complete deterministic offline differential test corpus (hand-crafted + seeded)."""
    return (
        _build_ir_cases()
        + _build_stream_cases()
        + _build_router_cases()
        + _build_error_cases()
        + _build_seeded_property_cases(PROP_SEED)
    )
