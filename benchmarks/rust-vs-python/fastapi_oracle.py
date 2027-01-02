#!/usr/bin/env python3
"""Tier-2 High-Performance Python HTTP SSE Proxy Oracle (ADR-012, I-19).

Idiomatic async FastAPI + uvloop + pydantic_core (Rust-compiled JSON) + pooled
httpx.AsyncClient proxy used by `benchmarks/rust-vs-python/bench_http_b5.py` (B5)
to benchmark the Rust `kairem-gateway` HTTP/1.1 SSE proxy (`oracle_harness serve-b5`)
against a realistic production-tuned Python web stack with zero known CVEs.

Endpoints:
- `GET /healthz` -> `200 OK` `{"status":"ok"}`
- `POST /v1/chat/completions` -> translates OpenAI JSON request to Anthropic
  JSON request, streams upstream Anthropic SSE from `KAIREM_B5_UPSTREAM_URL`
  through a `pydantic_core`-accelerated `Anthropic -> OpenAI` SSE translator matching
  `ml/oracle/ir_oracle.py` and `ml/oracle/stream_oracle.py` semantics 100%.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from pathlib import Path
import sys
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
import httpx
import pydantic_core

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ml.oracle.ir_oracle import ANTHROPIC_DEFAULT_MAX_TOKENS, OracleCodecError  # noqa: E402
from ml.oracle.stream_oracle import SseDecoder, Usage, merge_usage_pipeline  # noqa: E402

_UPSTREAM_BASE = os.environ.get("KAIREM_B5_UPSTREAM_URL", "http://127.0.0.1:18080").rstrip("/")
_UPSTREAM_MESSAGES_URL = (
    _UPSTREAM_BASE if _UPSTREAM_BASE.endswith("/v1/messages") else f"{_UPSTREAM_BASE}/v1/messages"
)

_ANTH_STOP_MAP: dict[str, str] = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "max_tokens": "length",
    "tool_use": "tool_calls",
    "refusal": "content_filter",
}


def _extract_oai_text(content: Any) -> str | None:
    if content is None or isinstance(content, str):
        return content
    if not isinstance(content, list):
        raise OracleCodecError("invalid_json", "expected string or list for content")
    parts: list[str] = []
    for item in content:
        if not isinstance(item, dict) or item.get("type") != "text":
            raise OracleCodecError("protocol_error", "unsupported content part")
        parts.append(str(item.get("text") or ""))
    return "\n".join(parts)


class FastJsonResponse(Response):
    """Zero-CVE Rust-compiled JSON response using FastAPI's `pydantic_core.to_json`."""

    media_type = "application/json"

    def render(self, content: Any) -> bytes:
        return pydantic_core.to_json(content)


def translate_openai_to_anthropic_fast_json(req_bytes: bytes) -> bytes:
    """Fast pydantic_core OpenAI -> Anthropic request translator matching `ml/oracle/ir_oracle.py`."""
    try:
        wire = pydantic_core.from_json(req_bytes)
    except ValueError as exc:
        raise OracleCodecError("invalid_json", str(exc)) from exc
    if not isinstance(wire, dict):
        raise OracleCodecError("invalid_json", "root must be object")

    n_val = wire.get("n")
    if n_val is not None and (isinstance(n_val, bool) or n_val != 1):
        raise OracleCodecError("protocol_error", "OpenAI n must be 1")

    model = wire.get("model")
    if not isinstance(model, str) or not model:
        raise OracleCodecError("invalid_request", "missing required field: model")
    raw_messages = wire.get("messages")
    if not isinstance(raw_messages, list):
        raise OracleCodecError("invalid_request", "missing required field: messages")

    system_parts: list[str] = []
    out_messages: list[dict[str, Any]] = []
    leading = True
    last_was_tool = False

    for raw_msg in raw_messages:
        if not isinstance(raw_msg, dict):
            raise OracleCodecError("invalid_json", "message must be object")
        role = raw_msg.get("role")
        if not isinstance(role, str):
            raise OracleCodecError("invalid_json", "message.role must be string")

        if leading and role in ("system", "developer"):
            text = _extract_oai_text(raw_msg.get("content"))
            if text is not None:
                system_parts.append(text)
            continue
        leading = False

        if role in ("system", "developer"):
            text = _extract_oai_text(raw_msg.get("content"))
            if text is not None:
                system_parts.append(text)
            continue

        if role == "tool":
            tid = raw_msg.get("tool_call_id")
            if not isinstance(tid, str) or not tid:
                raise OracleCodecError("invalid_request", "missing tool_call_id")
            block: dict[str, Any] = {
                "type": "tool_result",
                "tool_use_id": tid,
                "content": _extract_oai_text(raw_msg.get("content")) or "",
            }
            if last_was_tool and out_messages:
                out_messages[-1]["content"].append(block)
            else:
                out_messages.append({"role": "user", "content": [block]})
                last_was_tool = True
            continue

        if role not in ("user", "assistant"):
            raise OracleCodecError("protocol_error", f"unsupported role: {role}")

        blocks: list[dict[str, Any]] = []
        reasoning = raw_msg.get("reasoning_content")
        raw_tcs = raw_msg.get("tool_calls") or []
        if isinstance(reasoning, str):
            blocks.append({"type": "thinking", "thinking": reasoning})

        content = raw_msg.get("content")
        if isinstance(content, str):
            if content or (reasoning is None and not raw_tcs):
                blocks.append({"type": "text", "text": content})
        elif content is not None:
            for part in content:
                if not isinstance(part, dict) or part.get("type") != "text":
                    raise OracleCodecError("protocol_error", "unsupported content part")
                blocks.append({"type": "text", "text": str(part.get("text") or "")})

        for tc in raw_tcs:
            fn = tc.get("function") or {}
            args_raw = fn.get("arguments")
            if not isinstance(args_raw, str):
                raise OracleCodecError("invalid_json", "tool_call arguments must be string")
            try:
                args_obj = pydantic_core.from_json(args_raw)
            except ValueError as exc:
                raise OracleCodecError("invalid_json", str(exc)) from exc
            blocks.append(
                {
                    "type": "tool_use",
                    "id": str(tc["id"]),
                    "name": str(fn["name"]),
                    "input": args_obj,
                }
            )

        out_messages.append({"role": role, "content": blocks})
        last_was_tool = False

    out: dict[str, Any] = {"model": model}
    if system_parts:
        out["system"] = "\n".join(system_parts)
    out["messages"] = out_messages

    raw_tools = wire.get("tools") or []
    if raw_tools:
        tools_out: list[dict[str, Any]] = []
        for tool in raw_tools:
            if not isinstance(tool, dict) or tool.get("type") != "function":
                raise OracleCodecError("protocol_error", "unsupported tool type")
            fn = tool.get("function") or {}
            entry: dict[str, Any] = {"name": str(fn["name"])}
            if fn.get("description") is not None:
                entry["description"] = str(fn["description"])
            params = fn.get("parameters")
            entry["input_schema"] = params if params is not None else {}
            tools_out.append(entry)
        out["tools"] = tools_out

    max_tokens = wire.get("max_completion_tokens")
    if max_tokens is None:
        max_tokens = wire.get("max_tokens")
    out["max_tokens"] = (
        int(max_tokens) if max_tokens is not None else ANTHROPIC_DEFAULT_MAX_TOKENS
    )
    if wire.get("temperature") is not None:
        out["temperature"] = float(wire["temperature"])
    if wire.get("stream"):
        out["stream"] = True
    return pydantic_core.to_json(out)


def _sse_data_frame(payload: dict[str, Any]) -> bytes:
    return b"data: " + pydantic_core.to_json(payload) + b"\n\n"


def _anth_usage_from_dict(u: dict[str, Any]) -> Usage:
    inp = int(u.get("input_tokens") or 0)
    out = int(u.get("output_tokens") or 0)
    cache = u.get("cache_read_input_tokens")
    return Usage(inp, out, inp + out, None, int(cache) if cache is not None else None)


def _oai_usage_dict(usage: Usage) -> dict[str, Any]:
    out: dict[str, Any] = {
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "total_tokens": usage.total_tokens,
    }
    if usage.reasoning_tokens is not None:
        out["completion_tokens_details"] = {"reasoning_tokens": usage.reasoning_tokens}
    if usage.cache_read_tokens is not None:
        out["prompt_tokens_details"] = {"cached_tokens": usage.cache_read_tokens}
    return out


class FastAnthropicToOpenAiStream:
    """pydantic_core-accelerated Anthropic -> OpenAI SSE translator matching `ml/oracle/stream_oracle.py`."""

    __slots__ = ("decoder", "usage", "observed_frames", "saw_done", "sealed")

    def __init__(self) -> None:
        self.decoder = SseDecoder()
        self.usage: Usage | None = None
        self.observed_frames = 0
        self.saw_done = False
        self.sealed = False

    def _merge_usage(self, nxt: Usage) -> None:
        self.usage = (
            merge_usage_pipeline(self.usage, nxt) if self.usage is not None else nxt
        )

    def _finalize(self, out: bytearray) -> None:
        if self.usage is not None:
            usage = self.usage
            self.usage = None
            out.extend(
                _sse_data_frame(
                    {
                        "id": "",
                        "object": "chat.completion.chunk",
                        "model": "",
                        "choices": [],
                        "usage": _oai_usage_dict(usage),
                    }
                )
            )
        out.extend(b"data: [DONE]\n\n")

    def _process_frame(self, event_name: str | None, data: str, out: bytearray) -> None:
        trimmed = data.strip()
        if not trimmed:
            return
        try:
            ev = pydantic_core.from_json(trimmed)
        except ValueError as exc:
            raise OracleCodecError("invalid_json", str(exc)) from exc
        if not isinstance(ev, dict):
            raise OracleCodecError("invalid_json", "expected JSON object")

        kind = event_name if event_name is not None else ev.get("type")
        if not isinstance(kind, str):
            raise OracleCodecError("invalid_request", "missing type")

        if kind == "message_start":
            msg = ev["message"]
            self.observed_frames += 1
            out.extend(
                _sse_data_frame(
                    {
                        "id": str(msg["id"]),
                        "object": "chat.completion.chunk",
                        "model": str(msg["model"]),
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"role": "assistant"},
                                "finish_reason": None,
                            }
                        ],
                    }
                )
            )
            if isinstance(msg.get("usage"), dict):
                self.observed_frames += 1
                self._merge_usage(_anth_usage_from_dict(msg["usage"]))
        elif kind == "content_block_start":
            idx = int(ev["index"])
            cb = ev["content_block"]
            cb_type = cb.get("type")
            if cb_type == "tool_use":
                self.observed_frames += 1
                out.extend(
                    _sse_data_frame(
                        {
                            "id": "",
                            "object": "chat.completion.chunk",
                            "model": "",
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "tool_calls": [
                                            {
                                                "index": idx,
                                                "id": str(cb["id"]),
                                                "type": "function",
                                                "function": {
                                                    "name": str(cb["name"]),
                                                    "arguments": "",
                                                },
                                            }
                                        ]
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        }
                    )
                )
            elif cb_type == "text":
                text = cb.get("text", "")
                if text:
                    self.observed_frames += 1
                    out.extend(
                        _sse_data_frame(
                            {
                                "id": "",
                                "object": "chat.completion.chunk",
                                "model": "",
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {"content": text},
                                        "finish_reason": None,
                                    }
                                ],
                            }
                        )
                    )
            elif cb_type == "thinking":
                thinking = cb.get("thinking", "")
                if thinking or cb.get("signature") is not None:
                    self.observed_frames += 1
                    if thinking:
                        out.extend(
                            _sse_data_frame(
                                {
                                    "id": "",
                                    "object": "chat.completion.chunk",
                                    "model": "",
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {"reasoning_content": thinking},
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                            )
                        )
        elif kind == "content_block_delta":
            idx = int(ev["index"])
            delta = ev["delta"]
            d_type = delta.get("type")
            if d_type == "text_delta":
                self.observed_frames += 1
                out.extend(
                    _sse_data_frame(
                        {
                            "id": "",
                            "object": "chat.completion.chunk",
                            "model": "",
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {"content": str(delta["text"])},
                                    "finish_reason": None,
                                }
                            ],
                        }
                    )
                )
            elif d_type == "thinking_delta":
                self.observed_frames += 1
                thinking_text = str(delta["thinking"])
                if thinking_text:
                    out.extend(
                        _sse_data_frame(
                            {
                                "id": "",
                                "object": "chat.completion.chunk",
                                "model": "",
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {"reasoning_content": thinking_text},
                                        "finish_reason": None,
                                    }
                                ],
                            }
                        )
                    )
            elif d_type == "signature_delta":
                self.observed_frames += 1
            elif d_type == "input_json_delta":
                self.observed_frames += 1
                out.extend(
                    _sse_data_frame(
                        {
                            "id": "",
                            "object": "chat.completion.chunk",
                            "model": "",
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "tool_calls": [
                                            {
                                                "index": idx,
                                                "function": {
                                                    "arguments": str(delta["partial_json"])
                                                },
                                            }
                                        ]
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        }
                    )
                )
        elif kind == "message_delta":
            if isinstance(ev.get("usage"), dict):
                self.observed_frames += 1
                self._merge_usage(_anth_usage_from_dict(ev["usage"]))
            delta = ev.get("delta") or {}
            stop_reason = delta.get("stop_reason") if isinstance(delta, dict) else None
            if isinstance(stop_reason, str):
                self.observed_frames += 1
                self.saw_done = True
                mapped = _ANTH_STOP_MAP.get(stop_reason, stop_reason)
                out.extend(
                    _sse_data_frame(
                        {
                            "id": "",
                            "object": "chat.completion.chunk",
                            "model": "",
                            "choices": [
                                {"index": 0, "delta": {}, "finish_reason": mapped}
                            ],
                        }
                    )
                )
        elif kind == "message_stop":
            if not self.saw_done:
                raise OracleCodecError("invalid_request", "missing finish_reason")
            self._finalize(out)
            self.sealed = True
        elif kind in ("ping", "content_block_stop"):
            return
        else:
            raise OracleCodecError("protocol_error", f"unsupported event: {kind}")

    def feed(self, chunk: bytes) -> bytes:
        if self.sealed:
            return b""
        out = bytearray()
        for frame in self.decoder.feed(chunk):
            if self.sealed:
                break
            self._process_frame(frame.event, frame.data, out)
        return bytes(out)

    def finish(self) -> bytes:
        if self.sealed:
            return b""
        out = bytearray()
        tail = self.decoder.finish()
        if tail is not None:
            self._process_frame(tail.event, tail.data, out)
        if self.sealed or self.observed_frames == 0:
            return bytes(out)
        if not self.saw_done:
            raise OracleCodecError("invalid_request", "missing finish_reason")
        raise OracleCodecError("invalid_request", "missing stream_terminator")


@asynccontextmanager
async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
    client = httpx.AsyncClient(
        limits=httpx.Limits(max_connections=128, max_keepalive_connections=64),
        timeout=httpx.Timeout(30.0),
        trust_env=False,
    )
    app_instance.state.client = client
    try:
        yield
    finally:
        await client.aclose()


app = FastAPI(lifespan=lifespan, default_response_class=FastJsonResponse)


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat_completions(request: Request) -> StreamingResponse:
    raw_body = await request.body()
    try:
        anth_payload = translate_openai_to_anthropic_fast_json(raw_body)
    except OracleCodecError as exc:
        raise HTTPException(status_code=400, detail={"error": exc.error_kind}) from exc

    client: httpx.AsyncClient = request.app.state.client

    async def event_stream() -> AsyncIterator[bytes]:
        translator = FastAnthropicToOpenAiStream()
        async with client.stream(
            "POST",
            _UPSTREAM_MESSAGES_URL,
            content=anth_payload,
            headers={
                "content-type": "application/json",
                "accept": "text/event-stream",
            },
        ) as upstream:
            if upstream.status_code != 200:
                raise HTTPException(status_code=502, detail={"error": "upstream_status"})
            async for chunk in upstream.aiter_raw():
                translated = translator.feed(chunk)
                if translated:
                    yield translated
            tail = translator.finish()
            if tail:
                yield tail

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )
