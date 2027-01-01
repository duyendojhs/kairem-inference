"""Deterministic offline differential corpus for the Python Reference Oracle (I-12, I-19).

Contains 39 deterministic test cases covering:
- IR & lossless fast-path translation (12 cases)
- 1-byte UTF-8-safe SSE & Ollama NDJSON streaming translation (13 cases)
- 2-tier key pool, routing, 85% preemption, budget caps, retries & alerts (13 cases)
- GatewayRouteError HTTP status taxonomy across all 13 variants (1 comprehensive case)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ml.oracle.ir_oracle import compact_json

UTF8_SAMPLE: str = "Xin chào 🌊 中文 日本語 🚀"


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


def build_corpus() -> list[CorpusCase]:
    """Return the complete deterministic offline differential test corpus (39 cases)."""
    return (
        _build_ir_cases()
        + _build_stream_cases()
        + _build_router_cases()
        + _build_error_cases()
    )
