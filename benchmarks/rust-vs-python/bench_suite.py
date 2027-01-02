#!/usr/bin/env python3
"""Offline Rust-vs-Python I-19 benchmark verifier covering B1, B2, B3, and B4 (ADR-012, I-19).

Enforces all 4 I-19 hard floors from BUILD-CONTRACT.md Section 1 and ADR-012:
1. 100% exact byte-for-byte output parity (Rust == Python == expected fixture).
2. Sustained throughput (RPS): Rust >= 2.0x Python (configurable via --min-speedup).
3. Proxy latency overhead (p99): Rust <= 1/3 Python (Python p99 >= 3.0x Rust p99).
4. Peak memory footprint (RSS on Linux): Rust <= 1/3 Python (Python RSS >= 3.0x Rust RSS).

Pure Python 3.12 stdlib only; zero external network calls (I-12); zero skips (I-13).
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

_DELIM_RE = re.compile(rb"[\r\n]")
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TENANT_HEX = "aa" * 16
_TENANT_PREFIX = f"kairem:v1:{{{_TENANT_HEX}}}:"
ALL_CASES: tuple[str, ...] = ("B1", "B2", "B3", "B4")
B1_BATCH_REPEATS: int = 64
B2_STREAM_CHUNK_SIZE: int = 7
FIXED_NOW_MS: int = 1_700_000_000_000
MS_PER_MINUTE: int = 60_000
MS_PER_DAY: int = 86_400_000
DEFAULT_PREEMPTIVE_PCT: int = 85
DEFAULT_MAX_TOKENS: int = 4096
DEFAULT_LEASE_TTL_MS: int = 300_000
DEFAULT_MAX_REQUEST_TIMEOUT_S: float = 240.0
SETTLED_MARKER_TTL_MS: int = 3_600_000

B1_PAYLOAD: bytes = (
    b'{"model":"gpt-5","temperature":1.00,"top_p":0.30000000000000004,"min_p":1e-5,"bias":-0.0,'
    b'"messages":[{"role":"user","content":"escape: \\"quote\\" \\/slash\\/ \\u003ctag\\u003e \\\\path"}],'
    b'"x_vendor":{"cache_control":{"type":"ephemeral"},"order":[3,1,2]}}'
)


def _compact_json(obj: object) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Fixtures (B1..B4)
# ---------------------------------------------------------------------------


def build_b1_fixture() -> bytes:
    return B1_PAYLOAD


def build_b2_fixture() -> bytes:
    request = {
        "model": "claude-sonnet-4",
        "messages": [
            {"role": "system", "content": "Be concise and deterministic."},
            {"role": "user", "content": "Summarize: Xin chào 中文 日本語 🌊🚀"},
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "lookup_weather",
                    "description": "Fetch weather by city",
                    "parameters": {
                        "properties": {"city": {"type": "string"}},
                        "required": ["city"],
                        "type": "object",
                    },
                },
            }
        ],
        "max_tokens": 256,
        "temperature": 0.25,
        "stream": True,
    }
    chunks = [
        {
            "id": "chatcmpl-b2",
            "object": "chat.completion.chunk",
            "model": "claude-sonnet-4",
            "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
        },
        {
            "id": "chatcmpl-b2",
            "object": "chat.completion.chunk",
            "model": "claude-sonnet-4",
            "choices": [{"index": 0, "delta": {"content": "Xin chào "}, "finish_reason": None}],
        },
        {
            "id": "chatcmpl-b2",
            "object": "chat.completion.chunk",
            "model": "claude-sonnet-4",
            "choices": [
                {"index": 0, "delta": {"content": "中文 日本語 🌊🚀"}, "finish_reason": None}
            ],
        },
        {
            "id": "chatcmpl-b2",
            "object": "chat.completion.chunk",
            "model": "claude-sonnet-4",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        },
        {
            "id": "chatcmpl-b2",
            "object": "chat.completion.chunk",
            "model": "claude-sonnet-4",
            "choices": [],
            "usage": {"prompt_tokens": 24, "completion_tokens": 11, "total_tokens": 35},
        },
    ]
    sse_parts = [f"data: {_compact_json(chunk)}\n\n" for chunk in chunks]
    sse_parts.append("data: [DONE]\n\n")
    envelope = {"request": request, "stream_sse": "".join(sse_parts)}
    return _compact_json(envelope).encode("utf-8")


def build_b3_fixture() -> bytes:
    endings = (b"\r\n\r\n", b"\n\n", b"\r\n\n", b"\r\r")
    parts = (
        [b"\n\n\r\n\r\n"]
        + [
            f'event: delta{"\r\n" if i % 2 == 0 else "\n"}data: {{"i":{i},"text":"🌊 中文 日本語 🚀"}}'.encode()
            + endings[i % 4]
            for i in range(64)
        ]
        + ["data: trailing-partial 🌊中文".encode()]
    )
    return b"".join(parts)


def build_b4_fixture() -> bytes:
    endpoints: list[dict[str, object]] = [
        {
            "provider_id": "together",
            "key_id": "free-vision",
            "cost_tier": "free",
            "weight": 150,
            "tools": True,
            "vision": True,
            "structured_json": True,
            "max_context_tokens": 128_000,
            "input_micro_usd_per_1k": 0,
            "output_micro_usd_per_1k": 0,
            "rpm": 1,
            "tpm": 100_000,
            "rpd": 1_000,
        },
        {
            "provider_id": "anthropic",
            "key_id": "paid-primary",
            "cost_tier": "paid",
            "weight": 180,
            "tools": True,
            "vision": True,
            "structured_json": True,
            "max_context_tokens": 200_000,
            "input_micro_usd_per_1k": 1_000,
            "output_micro_usd_per_1k": 2_000,
            "rpm": 1_000,
            "tpm": 1_000_000,
            "rpd": 10_000,
        },
        {
            "provider_id": "openai",
            "key_id": "paid-backup",
            "cost_tier": "paid",
            "weight": 170,
            "tools": True,
            "vision": True,
            "structured_json": True,
            "max_context_tokens": 128_000,
            "input_micro_usd_per_1k": 1_500,
            "output_micro_usd_per_1k": 3_000,
            "rpm": 1_000,
            "tpm": 1_000_000,
            "rpd": 10_000,
        },
    ]
    # Add 15 additional Tier-1 Free endpoints (non-vision or lower context) and
    # 14 additional Tier-2 Paid endpoints to exercise realistic 32-endpoint pool ranking.
    free_providers = ("groq", "cerebras", "fireworks", "openrouter", "sambanova")
    for idx in range(15):
        prov = free_providers[idx % len(free_providers)]
        endpoints.append(
            {
                "provider_id": prov,
                "key_id": f"free-pool-{idx:02d}",
                "cost_tier": "free",
                "weight": 200 - idx,
                "tools": True,
                "vision": False,
                "structured_json": True,
                "max_context_tokens": 128_000,
                "input_micro_usd_per_1k": 0,
                "output_micro_usd_per_1k": 0,
                "rpm": 60,
                "tpm": 100_000,
                "rpd": 1_000,
            }
        )
    paid_providers = ("google", "mistral", "cohere", "bedrock", "vertex")
    for idx in range(14):
        prov = paid_providers[idx % len(paid_providers)]
        endpoints.append(
            {
                "provider_id": prov,
                "key_id": f"paid-pool-{idx:02d}",
                "cost_tier": "paid",
                "weight": 140 - idx,
                "tools": True,
                "vision": True,
                "structured_json": True,
                "max_context_tokens": 128_000,
                "input_micro_usd_per_1k": 2_000 + idx * 50,
                "output_micro_usd_per_1k": 4_000 + idx * 100,
                "rpm": 1_000,
                "tpm": 1_000_000,
                "rpd": 10_000,
            }
        )
    scenario = {
        "spend_mode": "free-then-paid",
        "hard_budget_cap": 100_000_000,
        "max_attempts": 3,
        "failure_threshold": 2,
        "cooldown_ms": 10_000,
        "endpoints": endpoints,
        "call1": {
            "required": {
                "tools": True,
                "vision": True,
                "structured_json": True,
                "min_context_tokens": 64_000,
            },
            "estimated_prompt_tokens": 1_000,
            "max_output_tokens": 500,
            "outcomes": [
                {"kind": "success", "actual_prompt_tokens": 600, "actual_output_tokens": 200}
            ],
        },
        "call2": {
            "required": {
                "tools": True,
                "vision": True,
                "structured_json": True,
                "min_context_tokens": 64_000,
            },
            "estimated_prompt_tokens": 1_000,
            "max_output_tokens": 500,
            "outcomes": [
                {
                    "kind": "failed",
                    "status": 503,
                    "first_byte_emitted": False,
                    "actual_prompt_tokens": 0,
                    "actual_output_tokens": 0,
                },
                {"kind": "success", "actual_prompt_tokens": 400, "actual_output_tokens": 200},
            ],
        },
    }
    return _compact_json(scenario).encode("utf-8")


# ---------------------------------------------------------------------------
# B1 Python Reference: Lossless Fast-Path (I-05)
# ---------------------------------------------------------------------------


def forward(
    payload: bytes,
    ingress: str = "openai",
    egress: str = "openai",
    profile_rewrite: bool = False,
    content_middleware: bool = False,
    stream_rewrite: bool = False,
) -> bytes:
    """Lossless fast-path oracle matching `kairem_ir::Route::passthrough` (ADR-002, I-05)."""
    if ingress == egress and bool(ingress) and not (
        profile_rewrite or content_middleware or stream_rewrite
    ):
        return payload
    raise ValueError(f"route ineligible for fast-path ({ingress!r}->{egress!r})")


def execute_b1_unit(payload: bytes) -> bytes:
    last = payload
    for _ in range(B1_BATCH_REPEATS):
        last = forward(payload, "openai", "openai", False, False, False)
    return last


# ---------------------------------------------------------------------------
# B3 & B2 Shared SSE Primitives: FrameTap + WHATWG SseDecoder (I-07)
# ---------------------------------------------------------------------------


class FrameTap:
    """Byte-level SSE frame observer matching `kairem_sse::FrameTap` (ADR-002, I-01, I-07)."""

    __slots__ = ("in_frame", "line_has_bytes", "after_cr")

    def __init__(self) -> None:
        self.in_frame = False
        self.line_has_bytes = False
        self.after_cr = False

    def observe(self, chunk: bytes) -> int:
        if not chunk:
            return 0
        frames = 0
        pos = 0
        in_f = self.in_frame
        has_b = self.line_has_bytes
        after_cr = self.after_cr
        for match in _DELIM_RE.finditer(chunk):
            idx = match.start()
            if idx > pos:
                in_f, has_b, after_cr = True, True, False
            delim = chunk[idx]
            if delim == 10 and after_cr:
                after_cr = False
            else:
                if has_b:
                    has_b = False
                elif in_f:
                    frames += 1
                    in_f = False
                after_cr = delim == 13
            pos = idx + 1
        if pos < len(chunk):
            in_f, has_b, after_cr = True, True, False
        self.in_frame, self.line_has_bytes, self.after_cr = in_f, has_b, after_cr
        return frames


@dataclass(slots=True)
class SseEvent:
    event: str | None
    data: str
    id: str | None = None
    retry: int | None = None


class SseDecoder:
    """Incremental WHATWG SSE decoder matching `kairem_sse::SseDecoder` (I-07)."""

    __slots__ = (
        "max_frame_bytes",
        "line_buf",
        "after_cr",
        "event",
        "data_parts",
        "has_data",
        "ev_id",
        "retry",
        "frame_bytes",
    )

    def __init__(self, max_frame_bytes: int = 1024 * 1024) -> None:
        self.max_frame_bytes = max_frame_bytes
        self.line_buf = bytearray()
        self.after_cr = False
        self.event: str | None = None
        self.data_parts: list[str] = []
        self.has_data = False
        self.ev_id: str | None = None
        self.retry: int | None = None
        self.frame_bytes = 0

    def _push_line_bytes(self, data: bytes) -> None:
        nxt = self.frame_bytes + len(data)
        if nxt > self.max_frame_bytes:
            raise ValueError(f"SSE frame exceeds maximum size of {self.max_frame_bytes} bytes")
        self.frame_bytes = nxt
        self.line_buf.extend(data)

    def _process_line(self, line: bytes) -> None:
        colon = line.find(b":")
        if colon == 0:
            return
        if colon > 0:
            field = line[:colon]
            val = line[colon + 1 :]
            if val.startswith(b" "):
                val = val[1:]
        else:
            field = line
            val = b""

        if field == b"data":
            text = val.decode("utf-8")
            self.data_parts.append(text)
            self.has_data = True
        elif field == b"event":
            self.event = val.decode("utf-8")
        elif field == b"id":
            text = val.decode("utf-8")
            if "\0" not in text:
                self.ev_id = text
        elif field == b"retry":
            text = val.decode("utf-8")
            if text.isascii() and text.isdigit():
                self.retry = int(text)

    def _dispatch(self) -> SseEvent | None:
        self.frame_bytes = 0
        event = self.event
        ev_id = self.ev_id
        retry = self.retry
        self.event = None
        self.ev_id = None
        self.retry = None
        has_data = self.has_data
        self.has_data = False
        if has_data:
            data = "\n".join(self.data_parts)
            self.data_parts.clear()
            return SseEvent(event=event, data=data, id=ev_id, retry=retry)
        self.data_parts.clear()
        return None

    def _finish_line(self) -> SseEvent | None:
        if not self.line_buf:
            return self._dispatch()
        line = bytes(self.line_buf)
        self.line_buf.clear()
        self._process_line(line)
        return None

    def feed(self, chunk: bytes) -> list[SseEvent]:
        events: list[SseEvent] = []
        pos = 0
        for match in _DELIM_RE.finditer(chunk):
            idx = match.start()
            if idx > pos:
                self.after_cr = False
                self._push_line_bytes(chunk[pos:idx])
            delim = chunk[idx]
            if delim == 10 and self.after_cr:
                self.after_cr = False
            else:
                ev = self._finish_line()
                if ev is not None:
                    events.append(ev)
                self.after_cr = delim == 13
            pos = idx + 1
        if pos < len(chunk):
            self.after_cr = False
            self._push_line_bytes(chunk[pos:])
        return events

    def finish(self) -> SseEvent | None:
        self.after_cr = False
        if self.line_buf:
            line = bytes(self.line_buf)
            self.line_buf.clear()
            self._process_line(line)
        return self._dispatch()


def encode_sse_event(event: str | None, data: str) -> bytes:
    parts: list[str] = []
    if event is not None:
        if "\r" in event or "\n" in event:
            raise ValueError("SSE event name cannot contain CR or LF")
        parts.append(f"event: {event}\n")
    for line in data.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        parts.append(f"data: {line}\n")
    parts.append("\n")
    return "".join(parts).encode("utf-8")


# ---------------------------------------------------------------------------
# B2 Python Reference: OpenAI -> Anthropic Request & Streaming Translation
# ---------------------------------------------------------------------------


def _extract_oai_content(content: object) -> str | None:
    if content is None:
        return None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = [part["text"] for part in content if part.get("type") == "text"]
        return "\n".join(texts)
    raise ValueError("unsupported OpenAI content type")


def translate_oai_to_anthropic_request(req_bytes: bytes) -> bytes:
    wire = json.loads(req_bytes)
    model = wire.get("model")
    if not isinstance(model, str) or not model:
        raise ValueError("missing model")
    raw_messages = wire.get("messages")
    if not isinstance(raw_messages, list):
        raise ValueError("missing messages")

    system_parts: list[str] = []
    messages: list[dict[str, object]] = []
    leading = True
    for msg in raw_messages:
        role = msg["role"]
        if leading and role in ("system", "developer"):
            text = _extract_oai_content(msg.get("content"))
            if text is not None:
                system_parts.append(text)
            continue
        leading = False
        if role == "system":
            text = _extract_oai_content(msg.get("content"))
            if text is not None:
                system_parts.append(text)
            continue
        text = _extract_oai_content(msg.get("content")) or ""
        blocks: list[dict[str, object]] = [{"type": "text", "text": text}]
        out_role = "user" if role in ("user", "tool") else "assistant"
        messages.append({"role": out_role, "content": blocks})

    tools_out: list[dict[str, object]] = []
    for tool in wire.get("tools", []):
        fn = tool["function"]
        entry: dict[str, object] = {"name": fn["name"]}
        if fn.get("description") is not None:
            entry["description"] = fn["description"]
        entry["input_schema"] = fn["parameters"]
        tools_out.append(entry)

    out: dict[str, object] = {"model": model}
    if system_parts:
        out["system"] = "\n".join(system_parts)
    out["messages"] = messages
    if tools_out:
        out["tools"] = tools_out
    max_tokens = wire.get("max_completion_tokens") or wire.get("max_tokens") or DEFAULT_MAX_TOKENS
    out["max_tokens"] = max_tokens
    if wire.get("temperature") is not None:
        out["temperature"] = wire["temperature"]
    if wire.get("stream"):
        out["stream"] = True
    return _compact_json(out).encode("utf-8")


def _oai_finish_to_anthropic(reason: str) -> str:
    return {
        "stop": "end_turn",
        "length": "max_tokens",
        "tool_calls": "tool_use",
        "content_filter": "refusal",
    }.get(reason, reason)


def translate_oai_to_anthropic_stream(stream_bytes: bytes) -> bytes:
    decoder = SseDecoder()
    out = bytearray()
    started = False
    closed = False
    pending_start: tuple[str, str] | None = None
    block_index = 0
    open_block: str | None = None
    finish_reason: str | None = None
    usage_in = 0
    usage_out = 0
    saw_done = False

    def ensure_started() -> None:
        nonlocal started, pending_start
        if started:
            return
        msg_id, model = pending_start if pending_start is not None else ("", "")
        pending_start = None
        payload = {
            "type": "message_start",
            "message": {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [],
                "usage": {"input_tokens": usage_in, "output_tokens": usage_out},
            },
        }
        out.extend(encode_sse_event("message_start", _compact_json(payload)))
        started = True

    def close_block() -> None:
        nonlocal open_block, block_index
        if open_block is not None:
            out.extend(
                encode_sse_event(
                    "content_block_stop",
                    _compact_json({"type": "content_block_stop", "index": block_index}),
                )
            )
            block_index += 1
            open_block = None

    def handle_frame(ev: SseEvent) -> None:
        nonlocal pending_start, open_block, finish_reason, usage_in, usage_out, saw_done, closed
        if closed:
            return
        trimmed = ev.data.strip()
        if not trimmed:
            return
        if trimmed == "[DONE]":
            if not saw_done:
                raise ValueError("missing finish_reason before [DONE]")
            ensure_started()
            delta_payload = {
                "type": "message_delta",
                "delta": {"stop_reason": _oai_finish_to_anthropic(finish_reason or "stop")},
                "usage": {"input_tokens": usage_in, "output_tokens": usage_out},
            }
            out.extend(encode_sse_event("message_delta", _compact_json(delta_payload)))
            out.extend(encode_sse_event("message_stop", '{"type":"message_stop"}'))
            closed = True
            return

        chunk = json.loads(trimmed)
        choices = chunk.get("choices") or []
        chunk_finish: str | None = None
        if choices:
            choice = choices[-1]
            delta = choice.get("delta") or {}
            if delta.get("role") is not None and (chunk.get("id") or chunk.get("model")):
                pending_start = (chunk.get("id", ""), chunk.get("model", ""))
            content = delta.get("content")
            if content:
                ensure_started()
                if open_block != "text":
                    close_block()
                    open_block = "text"
                    out.extend(
                        encode_sse_event(
                            "content_block_start",
                            _compact_json(
                                {
                                    "type": "content_block_start",
                                    "index": block_index,
                                    "content_block": {"type": "text", "text": ""},
                                }
                            ),
                        )
                    )
                out.extend(
                    encode_sse_event(
                        "content_block_delta",
                        _compact_json(
                            {
                                "type": "content_block_delta",
                                "index": block_index,
                                "delta": {"type": "text_delta", "text": content},
                            }
                        ),
                    )
                )
            chunk_finish = choice.get("finish_reason")

        usage = chunk.get("usage")
        if isinstance(usage, dict):
            if usage.get("prompt_tokens", 0):
                usage_in = int(usage["prompt_tokens"])
            if usage.get("completion_tokens", 0):
                usage_out = int(usage["completion_tokens"])

        if chunk_finish is not None:
            ensure_started()
            close_block()
            finish_reason = chunk_finish
            saw_done = True

    for offset in range(0, len(stream_bytes), B2_STREAM_CHUNK_SIZE):
        for frame in decoder.feed(stream_bytes[offset : offset + B2_STREAM_CHUNK_SIZE]):
            handle_frame(frame)
    tail = decoder.finish()
    if tail is not None:
        handle_frame(tail)
    return bytes(out)


def execute_b2_unit(req_bytes: bytes, stream_bytes: bytes) -> bytes:
    translated_req = translate_oai_to_anthropic_request(req_bytes)
    translated_stream = translate_oai_to_anthropic_stream(stream_bytes)
    return translated_req + b"\n---\n" + translated_stream


# ---------------------------------------------------------------------------
# B3 Python Reference: 1-Byte FrameTap + SseDecoder over 64 UTF-8 Frames
# ---------------------------------------------------------------------------


def execute_b3_unit(wire: bytes) -> bytes:
    tap = FrameTap()
    decoder = SseDecoder()
    tap_frames = 0
    decoded_events = 0
    total_data_bytes = 0
    for idx in range(len(wire)):
        piece = wire[idx : idx + 1]
        tap_frames += tap.observe(piece)
        for ev in decoder.feed(piece):
            decoded_events += 1
            total_data_bytes += len(ev.data.encode("utf-8"))
    tail = decoder.finish()
    if tail is not None:
        decoded_events += 1
        total_data_bytes += len(tail.data.encode("utf-8"))
    return f"{tap_frames}:{decoded_events}:{total_data_bytes}\n".encode("ascii")


# ---------------------------------------------------------------------------
# B4 Python Reference: 2-Tier Router + Pre-Flight Quota & Reconciliation
# ---------------------------------------------------------------------------


def _ceil_per_1k(tokens: int, rate: int) -> int:
    return (tokens * rate + 999) // 1000


def _retryable_status(status: int) -> bool:
    return status in (408, 429) or 500 <= status <= 599


def _is_tier_allowed(spend_mode: str, cost_tier: str, hard_budget_cap: int | None) -> bool:
    if spend_mode == "strict-free":
        return cost_tier == "free"
    if spend_mode == "free-then-paid":
        return cost_tier == "free" or hard_budget_cap is not None
    if spend_mode == "paid-only":
        return cost_tier == "paid" and hard_budget_cap is not None
    raise ValueError(f"unsupported spend_mode: {spend_mode}")


def _validate_tenant_keys(
    provider_id: str, key_id: str, lease_id: str, now_ms: int
) -> tuple[str, str, str, str]:
    """Validate segment syntax and build tenant-prefixed Redis keys (I-03)."""
    if (
        not _SEGMENT_RE.match(provider_id)
        or not _SEGMENT_RE.match(key_id)
        or not _SEGMENT_RE.match(lease_id)
    ):
        raise ValueError("InvalidQuotaKey")
    min_bucket = now_ms // MS_PER_MINUTE
    day_bucket = now_ms // MS_PER_DAY
    keys = (
        f"{_TENANT_PREFIX}budget",
        f"{_TENANT_PREFIX}key:{provider_id}:{key_id}:state",
        f"{_TENANT_PREFIX}key:{provider_id}:{key_id}:rpm:{min_bucket}",
        f"{_TENANT_PREFIX}key:{provider_id}:{key_id}:tpm:{min_bucket}",
        f"{_TENANT_PREFIX}key:{provider_id}:{key_id}:rpd:{day_bucket}",
        f"{_TENANT_PREFIX}budget_leases",
        f"{_TENANT_PREFIX}key:{provider_id}:{key_id}:probe_leases",
        f"{_TENANT_PREFIX}settled:{lease_id}",
        f"{_TENANT_PREFIX}budget_lease_exp",
        f"{_TENANT_PREFIX}key:{provider_id}:{key_id}:probe_lease_exp",
    )
    if not all(k.startswith(_TENANT_PREFIX) for k in keys):
        raise ValueError("CrossTenantKey")
    return keys[2], keys[3], keys[4], keys[7]


class _PyQuotaStore:
    """Async in-memory semantic mirror of Rust `InMemoryQuotaStore` (I-03, I-09, I-17)."""

    __slots__ = (
        "spent",
        "reserved",
        "rpm",
        "tpm",
        "rpd",
        "failures",
        "cooldown_until",
        "disabled",
        "budget_leases",
        "settled_leases",
        "lease_seq",
    )

    def __init__(self) -> None:
        self.spent = 0
        self.reserved = 0
        self.rpm: dict[str, int] = {}
        self.tpm: dict[str, int] = {}
        self.rpd: dict[str, int] = {}
        self.failures: dict[tuple[str, str], int] = {}
        self.cooldown_until: dict[tuple[str, str], int] = {}
        self.disabled: set[tuple[str, str]] = set()
        self.budget_leases: dict[str, tuple[int, int]] = {}
        self.settled_leases: dict[str, int] = {}
        self.lease_seq = 0

    def next_lease_id(self, attempt: int) -> str:
        self.lease_seq += 1
        return f"rt-py-{self.lease_seq}-a{attempt}"

    def _reap_expired(self, now_ms: int) -> None:
        expired_leases = [lid for lid, (_, exp) in self.budget_leases.items() if exp <= now_ms]
        for lid in expired_leases:
            amt, _ = self.budget_leases.pop(lid)
            self.reserved = max(0, self.reserved - amt)
        expired_settled = [sk for sk, exp in self.settled_leases.items() if exp <= now_ms]
        for sk in expired_settled:
            del self.settled_leases[sk]

    async def lease_and_reserve(
        self,
        ep: dict[str, object],
        lease_id: str,
        now_ms: int,
        estimated_tokens: int,
        is_paid: bool,
        budget_cap: int | None,
        reserve_micro_usd: int,
    ) -> str:
        provider_id = str(ep["provider_id"])
        key_id = str(ep["key_id"])
        rpm_key, tpm_key, rpd_key, settled_key = _validate_tenant_keys(
            provider_id, key_id, lease_id, now_ms
        )
        self._reap_expired(now_ms)
        if lease_id in self.budget_leases or settled_key in self.settled_leases:
            raise ValueError("DuplicateLease")

        scope = (provider_id, key_id)
        if scope in self.disabled:
            return "KEY_DISABLED"
        if self.cooldown_until.get(scope, 0) > now_ms:
            return "COOLDOWN"

        rpm_used = self.rpm.get(rpm_key, 0)
        tpm_used = self.tpm.get(tpm_key, 0)
        rpd_used = self.rpd.get(rpd_key, 0)
        rpm_lim = int(ep["rpm"])
        tpm_lim = int(ep["tpm"])
        rpd_lim = int(ep["rpd"])

        if rpm_used + 1 > rpm_lim or tpm_used + estimated_tokens > tpm_lim or rpd_used + 1 > rpd_lim:
            return "RATE_LIMITED"
        if (
            rpm_used * 100 >= rpm_lim * DEFAULT_PREEMPTIVE_PCT
            or tpm_used * 100 >= tpm_lim * DEFAULT_PREEMPTIVE_PCT
            or rpd_used * 100 >= rpd_lim * DEFAULT_PREEMPTIVE_PCT
        ):
            return "PREEMPTED_85PCT"

        if is_paid:
            if budget_cap is None or budget_cap <= 0:
                return "CAP_UNSET"
            if self.spent + self.reserved + reserve_micro_usd > budget_cap:
                return "BUDGET_EXCEEDED"
            self.reserved += reserve_micro_usd
            self.budget_leases[lease_id] = (reserve_micro_usd, now_ms + DEFAULT_LEASE_TTL_MS)

        self.rpm[rpm_key] = rpm_used + 1
        self.tpm[tpm_key] = tpm_used + estimated_tokens
        self.rpd[rpd_key] = rpd_used + 1
        return "LEASED"

    async def record_outcome(
        self,
        ep: dict[str, object],
        lease_id: str,
        now_ms: int,
        reserved_micro_usd: int,
        actual_micro_usd: int,
        estimated_tokens: int,
        actual_tokens: int,
        outcome_kind: str,
        failure_threshold: int,
        cooldown_ms: int,
    ) -> int:
        provider_id = str(ep["provider_id"])
        key_id = str(ep["key_id"])
        _, tpm_key, _, settled_key = _validate_tenant_keys(provider_id, key_id, lease_id, now_ms)
        self._reap_expired(now_ms)
        if settled_key in self.settled_leases:
            return 0
        self.settled_leases[settled_key] = now_ms + SETTLED_MARKER_TTL_MS
        self.budget_leases.pop(lease_id, None)

        scope = (provider_id, key_id)
        cur_tpm = self.tpm.get(tpm_key, 0)
        self.tpm[tpm_key] = max(0, cur_tpm - estimated_tokens + actual_tokens)

        release = min(self.reserved, reserved_micro_usd)
        self.reserved -= release
        self.spent += actual_micro_usd
        refunded = max(0, release - actual_micro_usd)

        if outcome_kind == "success":
            self.failures[scope] = 0
            self.cooldown_until[scope] = 0
        elif outcome_kind == "transient":
            fails = self.failures.get(scope, 0) + 1
            self.failures[scope] = fails
            if fails >= failure_threshold:
                self.cooldown_until[scope] = now_ms + cooldown_ms
        elif outcome_kind == "permanent_auth":
            self.disabled.add(scope)
        return refunded


def _ordered_b4_candidates(
    endpoints: list[dict[str, object]],
    spend_mode: str,
    hard_budget_cap: int | None,
    required: dict[str, object],
) -> list[dict[str, object]]:
    if spend_mode == "paid-only" and hard_budget_cap is None:
        raise ValueError("BudgetCapUnset")
    req_tools = bool(required["tools"])
    req_vision = bool(required["vision"])
    req_json = bool(required["structured_json"])
    req_ctx = int(required["min_context_tokens"])

    eligible = [
        ep
        for ep in endpoints
        if (not req_tools or bool(ep["tools"]))
        and (not req_vision or bool(ep["vision"]))
        and (not req_json or bool(ep["structured_json"]))
        and int(ep["max_context_tokens"]) >= req_ctx
        and _is_tier_allowed(spend_mode, str(ep["cost_tier"]), hard_budget_cap)
    ]
    eligible.sort(
        key=lambda ep: (
            0 if ep["cost_tier"] == "free" else 1,
            -int(ep["weight"]),
            str(ep["provider_id"]),
            str(ep["key_id"]),
        )
    )
    return eligible


async def _invoke_mock_upstream(outcome: dict[str, object]) -> dict[str, object]:
    return outcome


async def _dispatch_b4_call(
    store: _PyQuotaStore,
    fixture: dict[str, object],
    call: dict[str, object],
    now_ms: int,
) -> dict[str, object]:
    spend_mode = str(fixture["spend_mode"])
    hard_budget_cap = fixture.get("hard_budget_cap")
    cap_int = int(hard_budget_cap) if hard_budget_cap is not None else None
    max_attempts = int(fixture["max_attempts"])
    failure_threshold = int(fixture["failure_threshold"])
    cooldown_ms = int(fixture["cooldown_ms"])
    endpoints = list(fixture["endpoints"])  # type: ignore[arg-type]
    required: dict[str, object] = call["required"]  # type: ignore[assignment]
    est_prompt = int(call["estimated_prompt_tokens"])
    max_out = int(call["max_output_tokens"])
    est_tokens = est_prompt + max_out
    outcomes: list[dict[str, object]] = call["outcomes"]  # type: ignore[assignment]

    candidates = _ordered_b4_candidates(endpoints, spend_mode, cap_int, required)
    if not candidates:
        raise ValueError("NoEligibleCandidate")

    attempt = 0
    start_idx = 0
    outcome_pos = 0
    while True:
        chosen_idx = -1
        chosen_ep: dict[str, object] | None = None
        chosen_lease_id = ""
        reserved_micro_usd = 0
        for offset in range(len(candidates)):
            idx = (start_idx + offset) % len(candidates)
            ep = candidates[idx]
            is_paid = ep["cost_tier"] == "paid"
            reserve = (
                _ceil_per_1k(est_prompt, int(ep["input_micro_usd_per_1k"]))
                + _ceil_per_1k(max_out, int(ep["output_micro_usd_per_1k"]))
                if is_paid
                else 0
            )
            lease_id = store.next_lease_id(attempt + 1)
            decision = await store.lease_and_reserve(
                ep, lease_id, now_ms, est_tokens, is_paid, cap_int, reserve
            )
            if decision == "LEASED":
                chosen_idx = idx
                chosen_ep = ep
                chosen_lease_id = lease_id
                reserved_micro_usd = reserve
                break
            if decision == "CAP_UNSET":
                raise ValueError("BudgetCapUnset")

        if chosen_ep is None:
            raise ValueError("NoEligibleCandidate")

        attempt += 1
        outcome = await asyncio.wait_for(
            _invoke_mock_upstream(outcomes[min(outcome_pos, len(outcomes) - 1)]),
            timeout=DEFAULT_MAX_REQUEST_TIMEOUT_S,
        )
        outcome_pos += 1
        is_paid = chosen_ep["cost_tier"] == "paid"

        if outcome["kind"] == "success":
            act_p = int(outcome["actual_prompt_tokens"])
            act_o = int(outcome["actual_output_tokens"])
            actual_micro_usd = (
                _ceil_per_1k(act_p, int(chosen_ep["input_micro_usd_per_1k"]))
                + _ceil_per_1k(act_o, int(chosen_ep["output_micro_usd_per_1k"]))
                if is_paid
                else 0
            )
            refunded = await store.record_outcome(
                chosen_ep,
                chosen_lease_id,
                now_ms,
                reserved_micro_usd,
                actual_micro_usd,
                est_tokens,
                act_p + act_o,
                "success",
                failure_threshold,
                cooldown_ms,
            )
            return {
                "provider_id": str(chosen_ep["provider_id"]),
                "key_id": str(chosen_ep["key_id"]),
                "cost_tier": str(chosen_ep["cost_tier"]),
                "attempts": attempt,
                "reserved_micro_usd": reserved_micro_usd,
                "actual_micro_usd": actual_micro_usd,
                "refunded_micro_usd": refunded,
            }

        status = int(outcome["status"])
        first_byte = bool(outcome.get("first_byte_emitted", False))
        act_p = int(outcome.get("actual_prompt_tokens", 0))
        act_o = int(outcome.get("actual_output_tokens", 0))
        actual_micro_usd = (
            _ceil_per_1k(act_p, int(chosen_ep["input_micro_usd_per_1k"]))
            + _ceil_per_1k(act_o, int(chosen_ep["output_micro_usd_per_1k"]))
            if is_paid
            else 0
        )
        if is_paid and first_byte and actual_micro_usd == 0:
            actual_micro_usd = reserved_micro_usd
        if status in (401, 403):
            o_kind = "permanent_auth"
        elif _retryable_status(status):
            o_kind = "transient"
        else:
            o_kind = "success"
        await store.record_outcome(
            chosen_ep,
            chosen_lease_id,
            now_ms,
            reserved_micro_usd,
            actual_micro_usd,
            est_tokens,
            act_p + act_o,
            o_kind,
            failure_threshold,
            cooldown_ms,
        )
        if first_byte:
            raise ValueError("UpstreamFailedAfterFirstByte")
        if not _retryable_status(status):
            raise ValueError(f"UpstreamNonRetryable:{status}")
        if attempt >= max_attempts:
            raise ValueError("RetriesExhausted")
        start_idx = (chosen_idx + 1) % len(candidates)


async def _execute_b4_unit_async(fixture: dict[str, object]) -> bytes:
    store = _PyQuotaStore()
    call1 = await _dispatch_b4_call(store, fixture, fixture["call1"], FIXED_NOW_MS)  # type: ignore[arg-type]
    call2 = await _dispatch_b4_call(store, fixture, fixture["call2"], FIXED_NOW_MS + 1)  # type: ignore[arg-type]
    out = {"call1": call1, "call2": call2, "spent_micro_usd": store.spent}
    return _compact_json(out).encode("utf-8") + b"\n"


async def _run_b4_bench_async(
    fixture: dict[str, object], samples: int
) -> tuple[bytes, list[int], int]:
    """Run B4 warmup and timed loop inside a single event-loop entry (mirrors Rust rt.block_on)."""
    result = await _execute_b4_unit_async(fixture)
    latencies: list[int] = []
    start = time.perf_counter_ns()
    for _ in range(samples):
        t0 = time.perf_counter_ns()
        result = await _execute_b4_unit_async(fixture)
        latencies.append(time.perf_counter_ns() - t0)
    total_ns = max(time.perf_counter_ns() - start, 1)
    return result, latencies, total_ns


def execute_b4_unit(
    fixture: dict[str, object], loop: asyncio.AbstractEventLoop | None = None
) -> bytes:
    if loop is not None:
        return loop.run_until_complete(_execute_b4_unit_async(fixture))
    return asyncio.run(_execute_b4_unit_async(fixture))


# ---------------------------------------------------------------------------
# Metrics, Floor Enforcement (All 4 I-19 Floors), and Subprocess Runner
# ---------------------------------------------------------------------------


def peak_rss_kib() -> int:
    """Return process Peak RSS in KiB on Linux/Unix, or 0 cleanly on Windows."""
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("VmHWM:") and len(parts := line.split()) >= 2:
                    return int(parts[1])
        except (OSError, ValueError):
            pass
    if os.name == "posix":
        try:
            import resource

            rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            return rss // 1024 if platform.system() == "Darwin" else rss
        except (ImportError, OSError, ValueError):
            return 0
    return 0


def _pos_num(v: object) -> bool:
    return (
        isinstance(v, (int, float))
        and not isinstance(v, bool)
        and math.isfinite(float(v))
        and float(v) > 0.0
    )


def _non_neg_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def parse_metrics_line(
    stderr_bytes: bytes, expected_impl: str, expected_case: str
) -> dict[str, object]:
    lines = [
        ln.strip()
        for ln in stderr_bytes.decode("utf-8", errors="replace").splitlines()
        if ln.strip()
    ]
    parsed = next(
        (json.loads(raw) for raw in reversed(lines) if raw.startswith("{") and raw.endswith("}")),
        None,
    )
    if (
        not isinstance(parsed, dict)
        or parsed.get("impl") != expected_impl
        or parsed.get("case") != expected_case
    ):
        raise ValueError(f"{expected_impl}/{expected_case}: invalid metrics header in stderr")
    if (
        not _pos_num(parsed.get("ops_per_sec"))
        or not _non_neg_int(parsed.get("p99_ns"))
        or not _non_neg_int(parsed.get("peak_rss_kib"))
    ):
        raise ValueError(f"{expected_impl}/{expected_case}: invalid numeric metrics {parsed!r}")
    return parsed


def compare_metrics(
    case: str,
    expected_out: bytes,
    py_out: bytes,
    rs_out: bytes,
    py_m: dict[str, object],
    rs_m: dict[str, object],
    min_speedup: float = 2.0,
    min_p99_ratio: float = 3.0,
    min_rss_ratio: float = 3.0,
    require_rss: bool = False,
) -> list[str]:
    """Enforce all 4 I-19 hard floors: parity, RPS >= 2x, p99 <= 1/3, RSS <= 1/3."""
    if not (_pos_num(min_speedup) and _pos_num(min_p99_ratio) and _pos_num(min_rss_ratio)):
        return [
            f"{case}: invalid thresholds (speedup={min_speedup!r}, p99={min_p99_ratio!r}, rss={min_rss_ratio!r})"
        ]

    errs: list[str] = []
    # Floor 1: 100% exact byte-for-byte output parity
    if py_out != expected_out:
        errs.append(
            f"{case}: python output mismatch against expected fixture ({len(py_out)} != {len(expected_out)}B)"
        )
    if rs_out != expected_out:
        errs.append(
            f"{case}: rust output mismatch against expected fixture ({len(rs_out)} != {len(expected_out)}B)"
        )
    if rs_out != py_out:
        errs.append(
            f"{case}: rust/python output parity mismatch (rust={len(rs_out)}B, python={len(py_out)}B)"
        )
    if (
        py_m.get("impl") != "python"
        or py_m.get("case") != case
        or rs_m.get("impl") != "rust"
        or rs_m.get("case") != case
    ):
        errs.append(f"{case}: invalid metrics header")

    # Floor 2: Throughput (RPS) >= min_speedup * Python
    py_ops, rs_ops = py_m.get("ops_per_sec"), rs_m.get("ops_per_sec")
    if not _pos_num(py_ops) or not _pos_num(rs_ops):
        errs.append(f"{case}: non-positive throughput metrics (py={py_ops!r}, rs={rs_ops!r})")
    else:
        py_f, rs_f = float(py_ops), float(rs_ops)
        if rs_f < min_speedup * py_f:
            errs.append(
                f"{case}: RPS speedup {rs_f / py_f:.3f}x below floor {min_speedup:.3f}x "
                f"(rust={rs_f:.2f}, python={py_f:.2f})"
            )

    # Floor 3: Proxy latency p99 <= 1/min_p99_ratio of Python (py_p99 >= min_p99_ratio * rs_p99)
    py_p99, rs_p99 = py_m.get("p99_ns"), rs_m.get("p99_ns")
    if not _non_neg_int(py_p99) or not _non_neg_int(rs_p99):
        errs.append(f"{case}: invalid p99 latency metrics (py={py_p99!r}, rs={rs_p99!r})")
    else:
        py_p99_i, rs_p99_i = int(py_p99), int(rs_p99)
        if rs_p99_i == 0:
            if py_p99_i <= 0:
                errs.append(f"{case}: invalid zero p99 latency for both rust and python")
        elif py_p99_i < min_p99_ratio * rs_p99_i:
            errs.append(
                f"{case}: p99 ratio {py_p99_i / rs_p99_i:.3f}x below floor {min_p99_ratio:.3f}x "
                f"(python={py_p99_i}ns, rust={rs_p99_i}ns)"
            )

    # Floor 4: Peak RSS <= 1/min_rss_ratio of Python (py_rss >= min_rss_ratio * rs_rss on Linux)
    py_rss, rs_rss = py_m.get("peak_rss_kib"), rs_m.get("peak_rss_kib")
    if not _non_neg_int(py_rss) or not _non_neg_int(rs_rss):
        errs.append(f"{case}: invalid RSS metrics (py={py_rss!r}, rs={rs_rss!r})")
    else:
        py_rss_i, rs_rss_i = int(py_rss), int(rs_rss)
        if py_rss_i > 0 and rs_rss_i > 0:
            if py_rss_i < min_rss_ratio * rs_rss_i:
                errs.append(
                    f"{case}: RSS ratio {py_rss_i / rs_rss_i:.3f}x below floor {min_rss_ratio:.3f}x "
                    f"(python={py_rss_i}KiB, rust={rs_rss_i}KiB)"
                )
        elif require_rss:
            errs.append(
                f"{case}: missing positive Linux Peak RSS measurement "
                f"(python={py_rss_i}KiB, rust={rs_rss_i}KiB)"
            )

    return errs


def run_oracle(case: str, samples: int) -> int:
    if samples <= 0 or case not in ALL_CASES:
        print(f"ERROR: invalid oracle case={case!r} or samples={samples}", file=sys.stderr)
        return 1

    payload = sys.stdin.buffer.read()
    latencies: list[int] = []

    if case == "B1":
        result = execute_b1_unit(payload)
        start = time.perf_counter_ns()
        for _ in range(samples):
            t0 = time.perf_counter_ns()
            result = execute_b1_unit(payload)
            latencies.append(time.perf_counter_ns() - t0)
        total_ns = max(time.perf_counter_ns() - start, 1)
    elif case == "B2":
        env = json.loads(payload)
        req_bytes = _compact_json(env["request"]).encode("utf-8")
        stream_bytes = str(env["stream_sse"]).encode("utf-8")
        result = execute_b2_unit(req_bytes, stream_bytes)
        start = time.perf_counter_ns()
        for _ in range(samples):
            t0 = time.perf_counter_ns()
            result = execute_b2_unit(req_bytes, stream_bytes)
            latencies.append(time.perf_counter_ns() - t0)
        total_ns = max(time.perf_counter_ns() - start, 1)
    elif case == "B3":
        result = execute_b3_unit(payload)
        start = time.perf_counter_ns()
        for _ in range(samples):
            t0 = time.perf_counter_ns()
            result = execute_b3_unit(payload)
            latencies.append(time.perf_counter_ns() - t0)
        total_ns = max(time.perf_counter_ns() - start, 1)
    else:
        fixture: dict[str, object] = json.loads(payload)
        loop = asyncio.new_event_loop()
        try:
            result, latencies, total_ns = loop.run_until_complete(
                _run_b4_bench_async(fixture, samples)
            )
        finally:
            loop.close()

    latencies.sort()
    p99 = latencies[min(len(latencies) - 1, max(0, (len(latencies) * 99 - 1) // 100))]
    metrics = {
        "impl": "python",
        "case": case,
        "ops_per_sec": round(samples * 1_000_000_000 / total_ns, 2),
        "p99_ns": p99,
        "peak_rss_kib": peak_rss_kib(),
    }
    print(json.dumps(metrics, separators=(",", ":")), file=sys.stderr, flush=True)
    sys.stdout.buffer.write(result)
    sys.stdout.buffer.flush()
    return 0


def resolve_rust_bin(raw_path: str) -> Path:
    base = Path(raw_path)
    cands = (
        [Path(f"{raw_path}.exe"), base]
        if (os.name == "nt" and base.suffix.lower() != ".exe")
        else [base]
    )
    if not base.is_absolute():
        rust_root = Path(__file__).resolve().parents[2] / "rust"
        cands.extend([rust_root / c for c in list(cands)])
    return next((c for c in cands if c.is_file()), cands[0])


def _run_proc(cmd: list[str], payload: bytes, label: str) -> tuple[bytes, bytes]:
    try:
        res = subprocess.run(cmd, input=payload, capture_output=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"{label}: failed to execute {cmd[0]!r}: {exc}") from exc
    if res.returncode != 0:
        err_text = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"{label}: exit={res.returncode}: {err_text}")
    return res.stdout, res.stderr


def _build_case_fixtures() -> dict[str, tuple[bytes, bytes]]:
    b1_in = build_b1_fixture()
    b2_in = build_b2_fixture()
    b2_env = json.loads(b2_in)
    b2_exp = execute_b2_unit(
        _compact_json(b2_env["request"]).encode("utf-8"),
        str(b2_env["stream_sse"]).encode("utf-8"),
    )
    b3_in = build_b3_fixture()
    b3_exp = execute_b3_unit(b3_in)
    b4_in = build_b4_fixture()
    b4_exp = execute_b4_unit(json.loads(b4_in))
    return {
        "B1": (b1_in, b1_in),
        "B2": (b2_in, b2_exp),
        "B3": (b3_in, b3_exp),
        "B4": (b4_in, b4_exp),
    }


def _fmt_ratio(num: float | None) -> str:
    if num is None:
        return "n/a"
    if math.isinf(num):
        return "inf"
    return f"{num:.2f}x"


def run_suite(
    rust_bin: str,
    samples: int,
    min_speedup: float,
    min_p99_ratio: float,
    min_rss_ratio: float,
    cases: tuple[str, ...] = ALL_CASES,
    json_out: Path | None = None,
) -> int:
    rust_path = resolve_rust_bin(rust_bin)
    if (
        samples <= 0
        or not (_pos_num(min_speedup) and _pos_num(min_p99_ratio) and _pos_num(min_rss_ratio))
        or not rust_path.is_file()
    ):
        print(f"ERROR: invalid config or missing Rust binary: {rust_path}", file=sys.stderr)
        return 1

    fixtures = _build_case_fixtures()
    script_path = str(Path(__file__).resolve())
    require_rss = sys.platform.startswith("linux")
    rows: list[tuple[str, str, float, int, int, float | None, float | None, float | None]] = []
    report_cases: list[dict[str, object]] = []
    errs: list[str] = []

    for case in cases:
        payload, expected = fixtures[case]
        try:
            py_out, py_err = _run_proc(
                [sys.executable, script_path, "--oracle", case, "--samples", str(samples)],
                payload,
                f"python/{case}",
            )
            rs_out, rs_err = _run_proc(
                [str(rust_path), "bench", case, str(samples)],
                payload,
                f"rust/{case}",
            )
            py_m = parse_metrics_line(py_err, "python", case)
            rs_m = parse_metrics_line(rs_err, "rust", case)
        except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        py_ops, rs_ops = float(py_m["ops_per_sec"]), float(rs_m["ops_per_sec"])
        py_p99, rs_p99 = int(py_m["p99_ns"]), int(rs_m["p99_ns"])
        py_rss, rs_rss = int(py_m["peak_rss_kib"]), int(rs_m["peak_rss_kib"])

        rps_speedup = rs_ops / py_ops
        if rs_p99 == 0:
            p99_ratio: float | None = math.inf if py_p99 > 0 else 0.0
        else:
            p99_ratio = py_p99 / rs_p99
        rss_ratio: float | None = (py_rss / rs_rss) if (py_rss > 0 and rs_rss > 0) else None

        rows.append((case, "python", py_ops, py_p99, py_rss, 1.0, 1.0, 1.0 if rss_ratio else None))
        rows.append((case, "rust", rs_ops, rs_p99, rs_rss, rps_speedup, p99_ratio, rss_ratio))

        case_errs = compare_metrics(
            case=case,
            expected_out=expected,
            py_out=py_out,
            rs_out=rs_out,
            py_m=py_m,
            rs_m=rs_m,
            min_speedup=min_speedup,
            min_p99_ratio=min_p99_ratio,
            min_rss_ratio=min_rss_ratio,
            require_rss=require_rss,
        )
        errs.extend(case_errs)

        report_cases.append(
            {
                "case": case,
                "parity_ok": rs_out == py_out == expected,
                "python": py_m,
                "rust": rs_m,
                "rps_speedup": round(rps_speedup, 4),
                "p99_ratio": (
                    "inf"
                    if (p99_ratio is not None and math.isinf(p99_ratio))
                    else (round(p99_ratio, 4) if p99_ratio is not None else None)
                ),
                "rss_ratio": round(rss_ratio, 4) if rss_ratio is not None else None,
                "errors": case_errs,
            }
        )

    hdr = (
        f"{'Case':<5} {'Impl':<7} {'Ops/sec':>14} {'p99 (ns)':>12} "
        f"{'Peak RSS (KiB)':>16} {'RPS Speedup':>12} {'p99 Ratio':>10} {'RSS Ratio':>10}"
    )
    print(f"{hdr}\n{'-' * len(hdr)}")
    for c, im, ops, p99, rss, spd, p99_r, rss_r in rows:
        print(
            f"{c:<5} {im:<7} {ops:>14.2f} {p99:>12d} {rss:>16d} "
            f"{_fmt_ratio(spd):>12} {_fmt_ratio(p99_r):>10} {_fmt_ratio(rss_r):>10}"
        )

    if json_out is not None:
        summary = {
            "platform": sys.platform,
            "samples": samples,
            "thresholds": {
                "min_speedup": min_speedup,
                "min_p99_ratio": min_p99_ratio,
                "min_rss_ratio": min_rss_ratio,
                "require_rss": require_rss,
            },
            "passed": not errs,
            "cases": report_cases,
        }
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps(summary, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )

    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr)
        return 1

    print(
        f"OK: B1..B4 100% parity, RPS >= {min_speedup:.2f}x, p99 ratio >= {min_p99_ratio:.2f}x"
        + (f", RSS ratio >= {min_rss_ratio:.2f}x" if require_rss else " (RSS check skipped off-Linux)")
        + " verified."
    )
    return 0


# ---------------------------------------------------------------------------
# Self-Test Suite (I-15: Positive + Negative Proofs for All 4 I-19 Floors)
# ---------------------------------------------------------------------------


def run_self_tests() -> int:
    py_base = {
        "impl": "python",
        "case": "B1",
        "ops_per_sec": 100.0,
        "p99_ns": 9000,
        "peak_rss_kib": 15000,
    }
    rs_exact_floor = {
        "impl": "rust",
        "case": "B1",
        "ops_per_sec": 200.0,
        "p99_ns": 3000,
        "peak_rss_kib": 5000,
    }
    rs_zero_p99 = {
        "impl": "rust",
        "case": "B1",
        "ops_per_sec": 500.0,
        "p99_ns": 0,
        "peak_rss_kib": 4000,
    }
    py_zero_p99 = {**py_base, "p99_ns": 0}
    rs_low_rps = {**rs_exact_floor, "ops_per_sec": 199.9}
    rs_bad_p99 = {**rs_exact_floor, "p99_ns": 3001}
    rs_bad_rss = {**rs_exact_floor, "peak_rss_kib": 5001}
    py_win_rss = {**py_base, "peak_rss_kib": 0}
    rs_win_rss = {**rs_exact_floor, "peak_rss_kib": 0}

    fixtures = _build_case_fixtures()
    script_path = str(Path(__file__).resolve())
    oracle_all_ok = True
    for case in ALL_CASES:
        payload, expected = fixtures[case]
        out, err = _run_proc(
            [sys.executable, script_path, "--oracle", case, "--samples", "5"],
            payload,
            f"self-test/{case}",
        )
        metrics = parse_metrics_line(err, "python", case)
        if out != expected or not _pos_num(metrics["ops_per_sec"]):
            oracle_all_ok = False

    # Verify B3 1-byte split UTF-8 + mixed endings produces exact frame & event counts
    b3_result = execute_b3_unit(fixtures["B3"][0]).decode("ascii").strip()
    b3_parts = b3_result.split(":")
    b3_counts_ok = len(b3_parts) == 3 and b3_parts[0] == "64" and b3_parts[1] == "65" and int(b3_parts[2]) > 0

    # Verify B4 output exercises Tier-1 capability parity + Tier-2 paid failover & reconciliation
    b4_obj = json.loads(fixtures["B4"][1])
    b4_semantic_ok = (
        b4_obj["call1"]["provider_id"] == "together"
        and b4_obj["call1"]["cost_tier"] == "free"
        and b4_obj["call1"]["attempts"] == 1
        and b4_obj["call2"]["provider_id"] == "openai"
        and b4_obj["call2"]["cost_tier"] == "paid"
        and b4_obj["call2"]["attempts"] == 2
        and b4_obj["call2"]["reserved_micro_usd"] == 3000
        and b4_obj["call2"]["actual_micro_usd"] == 1200
        and b4_obj["call2"]["refunded_micro_usd"] == 1800
        and b4_obj["spent_micro_usd"] == 1200
    )

    # Verify B4 single-entry async benchmark loop parity & timing collection
    b4_bench_out, b4_bench_lats, b4_bench_total = asyncio.run(
        _run_b4_bench_async(json.loads(fixtures["B4"][0]), 3)
    )
    b4_bench_async_ok = (
        b4_bench_out == fixtures["B4"][1]
        and len(b4_bench_lats) == 3
        and all(lat >= 0 for lat in b4_bench_lats)
        and b4_bench_total >= 1
    )

    # Verify B4 strict-free never spills to paid and paid-only without cap fails closed
    strict_free_ok = not _is_tier_allowed("strict-free", "paid", 100_000)
    paid_unset_cap_ok = not _is_tier_allowed("paid-only", "paid", None)

    checks = [
        (
            "pos_all_four_floors_exact_boundary",
            not compare_metrics(
                "B1", b"ok", b"ok", b"ok", py_base, rs_exact_floor, 2.0, 3.0, 3.0, True
            ),
        ),
        (
            "pos_p99_zero_rust_positive_python",
            not compare_metrics(
                "B1", b"ok", b"ok", b"ok", py_base, rs_zero_p99, 2.0, 3.0, 3.0, True
            ),
        ),
        (
            "neg_p99_both_zero_rejected",
            any(
                "zero p99" in e
                for e in compare_metrics(
                    "B1", b"ok", b"ok", b"ok", py_zero_p99, rs_zero_p99, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        (
            "neg_floor1_parity_mismatch",
            any(
                "parity mismatch" in e
                for e in compare_metrics(
                    "B1", b"ok", b"ok", b"bad", py_base, rs_exact_floor, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        (
            "neg_floor1_python_fixture_mismatch",
            any(
                "python output mismatch" in e
                for e in compare_metrics(
                    "B1", b"ok", b"bad", b"ok", py_base, rs_exact_floor, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        (
            "neg_floor2_rps_below_2x",
            any(
                "RPS speedup" in e
                for e in compare_metrics(
                    "B1", b"ok", b"ok", b"ok", py_base, rs_low_rps, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        (
            "neg_floor3_p99_ratio_below_3x",
            any(
                "p99 ratio" in e
                for e in compare_metrics(
                    "B1", b"ok", b"ok", b"ok", py_base, rs_bad_p99, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        (
            "neg_floor4_rss_ratio_below_3x",
            any(
                "RSS ratio" in e
                for e in compare_metrics(
                    "B1", b"ok", b"ok", b"ok", py_base, rs_bad_rss, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        (
            "pos_windows_zero_rss_allowed_when_not_required",
            not compare_metrics(
                "B1", b"ok", b"ok", b"ok", py_win_rss, rs_win_rss, 2.0, 3.0, 3.0, False
            ),
        ),
        (
            "neg_linux_zero_rss_rejected_when_required",
            any(
                "missing positive Linux Peak RSS" in e
                for e in compare_metrics(
                    "B1", b"ok", b"ok", b"ok", py_win_rss, rs_win_rss, 2.0, 3.0, 3.0, True
                )
            ),
        ),
        ("pos_peak_rss_kib_non_negative", _non_neg_int(peak_rss_kib())),
        ("pos_b3_1byte_utf8_counts", b3_counts_ok),
        ("pos_b4_semantic_routing_and_reconciliation", b4_semantic_ok),
        ("pos_b4_single_entry_async_bench_loop", b4_bench_async_ok),
        ("pos_b4_strict_free_and_unset_cap_guards", strict_free_ok and paid_unset_cap_ok),
        ("pos_oracle_subprocess_b1_b2_b3_b4", oracle_all_ok),
    ]

    for name, ok in checks:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name}")
    return 0 if all(ok for _, ok in checks) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline Rust-vs-Python I-19 benchmark verifier (B1..B4)."
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--oracle", choices=ALL_CASES, default=None)
    parser.add_argument("--rust-bin", default="target/release/examples/oracle_harness")
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--min-speedup", type=float, default=2.0)
    parser.add_argument("--min-p99-ratio", type=float, default=3.0)
    parser.add_argument("--min-rss-ratio", type=float, default=3.0)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()
    if args.oracle is not None:
        return run_oracle(case=args.oracle, samples=args.samples)
    return run_suite(
        rust_bin=args.rust_bin,
        samples=args.samples,
        min_speedup=args.min_speedup,
        min_p99_ratio=args.min_p99_ratio,
        min_rss_ratio=args.min_rss_ratio,
        json_out=args.json_out,
    )


if __name__ == "__main__":
    sys.exit(main())
