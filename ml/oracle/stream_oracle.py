"""Reference implementation of 1-byte UTF-8-safe SSE & Ollama NDJSON streaming translation (I-06, I-07, I-19).

Speaks the exact JSON contract of `oracle_harness parity-stream` using pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any

from ml.oracle.ir_oracle import SUPPORTED_DIALECTS, OracleCodecError, compact_json

_DELIM_RE = re.compile(rb"[\r\n]")
DEFAULT_MAX_FRAME_BYTES: int = 1024 * 1024
U64_MAX: int = (1 << 64) - 1


@dataclass(slots=True)
class SseEvent:
    event: str | None
    data: str
    id: str | None = None
    retry: int | None = None


@dataclass(slots=True)
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    reasoning_tokens: int | None = None
    cache_read_tokens: int | None = None


@dataclass(slots=True)
class EvMessageStart:
    id: str
    model: str


@dataclass(slots=True)
class EvTextDelta:
    text: str


@dataclass(slots=True)
class EvThinkingDelta:
    text: str
    signature: str | None = None


@dataclass(slots=True)
class EvToolCallStart:
    index: int
    id: str
    name: str


@dataclass(slots=True)
class EvToolCallDelta:
    index: int
    arguments_delta: str


@dataclass(slots=True)
class EvUsage:
    usage: Usage


@dataclass(slots=True)
class EvDone:
    finish_reason: str  # canonical: "stop" | "length" | "tool_calls" | "content_filter" | other


StreamEvent = (
    EvMessageStart
    | EvTextDelta
    | EvThinkingDelta
    | EvToolCallStart
    | EvToolCallDelta
    | EvUsage
    | EvDone
)


# ---------------------------------------------------------------------------
# Incremental Framing: WHATWG SseDecoder + Ollama NDJSON Decoder + SSE Encoder
# ---------------------------------------------------------------------------


class SseDecoder:
    """1-byte chunk & UTF-8 safe WHATWG SSE decoder matching `kairem_sse::SseDecoder` (I-07)."""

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

    def __init__(self, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> None:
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
            raise OracleCodecError("protocol_error", "SSE frame exceeds maximum size")
        self.frame_bytes = nxt
        self.line_buf.extend(data)

    def _decode_utf8(self, raw: bytes) -> str:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OracleCodecError("protocol_error", "invalid UTF-8 in SSE frame") from exc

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
            self.data_parts.append(self._decode_utf8(val))
            self.has_data = True
        elif field == b"event":
            self.event = self._decode_utf8(val)
        elif field == b"id":
            text = self._decode_utf8(val)
            if "\0" not in text:
                self.ev_id = text
        elif field == b"retry":
            text = self._decode_utf8(val)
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


class NdjsonDecoder:
    """1-byte chunk & UTF-8 safe Ollama NDJSON line decoder matching `kairem-gateway::framing`."""

    __slots__ = ("max_frame_bytes", "line_buf")

    def __init__(self, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> None:
        self.max_frame_bytes = max_frame_bytes
        self.line_buf = bytearray()

    def _take_line(self) -> SseEvent | None:
        raw = bytes(self.line_buf)
        self.line_buf.clear()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise OracleCodecError("protocol_error", "invalid UTF-8 in NDJSON") from exc
        if not text.strip():
            return None
        return SseEvent(event=None, data=text)

    def feed(self, chunk: bytes) -> list[SseEvent]:
        frames: list[SseEvent] = []
        pos = 0
        while pos < len(chunk):
            nl = chunk.find(b"\n", pos)
            if nl == -1:
                piece = chunk[pos:]
                if len(self.line_buf) + len(piece) > self.max_frame_bytes:
                    raise OracleCodecError("protocol_error", "NDJSON frame too large")
                self.line_buf.extend(piece)
                break
            piece = chunk[pos:nl]
            if len(self.line_buf) + len(piece) > self.max_frame_bytes:
                raise OracleCodecError("protocol_error", "NDJSON frame too large")
            self.line_buf.extend(piece)
            ev = self._take_line()
            if ev is not None:
                frames.append(ev)
            pos = nl + 1
        return frames

    def finish(self) -> SseEvent | None:
        return self._take_line()


def encode_sse_event(event: str | None, data: str) -> bytes:
    parts: list[str] = []
    if event is not None:
        if "\r" in event or "\n" in event:
            raise OracleCodecError("protocol_error", "SSE event name contains CR/LF")
        parts.append(f"event: {event}\n")
    for line in data.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        parts.append(f"data: {line}\n")
    parts.append("\n")
    return "".join(parts).encode("utf-8")


# ---------------------------------------------------------------------------
# Usage Merge & Finish-Reason Normalization
# ---------------------------------------------------------------------------


def _sat_add(a: int, b: int) -> int:
    return min(U64_MAX, a + b)


def merge_usage_pipeline(prev: Usage, nxt: Usage) -> Usage:
    prompt = nxt.prompt_tokens if nxt.prompt_tokens != 0 else prev.prompt_tokens
    completion = nxt.completion_tokens if nxt.completion_tokens != 0 else prev.completion_tokens
    if prompt != 0 or completion != 0:
        total = _sat_add(prompt, completion)
    else:
        total = nxt.total_tokens if nxt.total_tokens != 0 else prev.total_tokens
    reasoning = (
        nxt.reasoning_tokens
        if (nxt.reasoning_tokens is not None and nxt.reasoning_tokens != 0)
        else (prev.reasoning_tokens if prev.reasoning_tokens is not None else nxt.reasoning_tokens)
    )
    cache_read = (
        nxt.cache_read_tokens
        if (nxt.cache_read_tokens is not None and nxt.cache_read_tokens != 0)
        else (
            prev.cache_read_tokens if prev.cache_read_tokens is not None else nxt.cache_read_tokens
        )
    )
    return Usage(prompt, completion, total, reasoning, cache_read)


def merge_usage_anthropic(prev: Usage, nxt: Usage) -> Usage:
    prompt = nxt.prompt_tokens if nxt.prompt_tokens != 0 else prev.prompt_tokens
    completion = nxt.completion_tokens if nxt.completion_tokens != 0 else prev.completion_tokens
    if prompt != 0 or completion != 0:
        total = _sat_add(prompt, completion)
    else:
        total = nxt.total_tokens if nxt.total_tokens != 0 else prev.total_tokens
    reasoning = nxt.reasoning_tokens if nxt.reasoning_tokens is not None else prev.reasoning_tokens
    cache_read = (
        nxt.cache_read_tokens
        if (nxt.cache_read_tokens is not None and nxt.cache_read_tokens != 0)
        else (
            prev.cache_read_tokens if prev.cache_read_tokens is not None else nxt.cache_read_tokens
        )
    )
    return Usage(prompt, completion, total, reasoning, cache_read)


def _decode_json_str(text: str) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise OracleCodecError("invalid_json", str(exc)) from exc
    if not isinstance(parsed, dict):
        raise OracleCodecError("invalid_json", "expected JSON object")
    return parsed


def _encode_args_delta(delta: str) -> Any:
    try:
        return json.loads(delta)
    except ValueError:
        return delta


def _decode_args_delta(raw_val: Any) -> str:
    if isinstance(raw_val, str):
        return raw_val
    return compact_json(raw_val)


# ---------------------------------------------------------------------------
# OpenAI Stream Codec
# ---------------------------------------------------------------------------


def _oai_decode_finish(reason: str) -> str:
    if reason == "stop":
        return "stop"
    if reason == "length":
        return "length"
    if reason in ("tool_calls", "function_call"):
        return "tool_calls"
    if reason == "content_filter":
        return "content_filter"
    return reason


def _oai_usage_from_dict(u: dict[str, Any]) -> Usage:
    prompt = int(u.get("prompt_tokens") or 0)
    completion = int(u.get("completion_tokens") or 0)
    total_raw = int(u.get("total_tokens") or 0)
    total = _sat_add(prompt, completion) if total_raw == 0 else total_raw
    comp_det = u.get("completion_tokens_details")
    reasoning = (
        int(comp_det["reasoning_tokens"])
        if isinstance(comp_det, dict) and comp_det.get("reasoning_tokens") is not None
        else None
    )
    prompt_det = u.get("prompt_tokens_details")
    cache_read = (
        int(prompt_det["cached_tokens"])
        if isinstance(prompt_det, dict) and prompt_det.get("cached_tokens") is not None
        else None
    )
    return Usage(prompt, completion, total, reasoning, cache_read)


def _oai_usage_to_dict(usage: Usage) -> dict[str, Any]:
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


def decode_openai_stream(event_name: str | None, data: str) -> list[StreamEvent]:
    del event_name
    trimmed = data.strip()
    if not trimmed or trimmed == "[DONE]":
        return []
    chunk = _decode_json_str(trimmed)
    events: list[StreamEvent] = []
    choices = chunk.get("choices") or []
    if not isinstance(choices, list):
        raise OracleCodecError("invalid_json", "choices must be list")

    finish_reason: str | None = None
    if choices:
        if len(choices) > 1 or int(choices[-1].get("index", 0)) != 0:
            raise OracleCodecError("protocol_error", "multiple OpenAI choices")
        choice = choices[-1]
        delta = choice.get("delta") or {}
        cid = chunk.get("id") or ""
        model = chunk.get("model") or ""
        if delta.get("role") is not None and (cid or model):
            events.append(EvMessageStart(id=cid, model=model))
        reasoning = delta.get("reasoning_content")
        if isinstance(reasoning, str) and reasoning:
            events.append(EvThinkingDelta(text=reasoning, signature=None))
        content = delta.get("content")
        if isinstance(content, str) and content:
            events.append(EvTextDelta(text=content))
        tool_calls = delta.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                idx = int(tc.get("index", 0))
                fn = tc.get("function") or {}
                fn_name = fn.get("name")
                fn_args = fn.get("arguments")
                if tc.get("id") is not None or fn_name is not None:
                    events.append(
                        EvToolCallStart(index=idx, id=tc.get("id") or "", name=fn_name or "")
                    )
                if isinstance(fn_args, str) and fn_args:
                    events.append(EvToolCallDelta(index=idx, arguments_delta=fn_args))
        finish_reason = choice.get("finish_reason")

    usage_raw = chunk.get("usage")
    if isinstance(usage_raw, dict):
        events.append(EvUsage(usage=_oai_usage_from_dict(usage_raw)))
    if isinstance(finish_reason, str):
        events.append(EvDone(finish_reason=_oai_decode_finish(finish_reason)))
    return events


def encode_openai_stream(ev: StreamEvent) -> list[tuple[str | None, str]]:
    if isinstance(ev, EvMessageStart):
        payload: dict[str, Any] = {
            "id": ev.id,
            "object": "chat.completion.chunk",
            "model": ev.model,
            "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
        }
    elif isinstance(ev, EvTextDelta):
        payload = {
            "id": "",
            "object": "chat.completion.chunk",
            "model": "",
            "choices": [{"index": 0, "delta": {"content": ev.text}, "finish_reason": None}],
        }
    elif isinstance(ev, EvThinkingDelta):
        if not ev.text:
            return []
        payload = {
            "id": "",
            "object": "chat.completion.chunk",
            "model": "",
            "choices": [
                {"index": 0, "delta": {"reasoning_content": ev.text}, "finish_reason": None}
            ],
        }
    elif isinstance(ev, EvToolCallStart):
        payload = {
            "id": "",
            "object": "chat.completion.chunk",
            "model": "",
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {
                                "index": ev.index,
                                "id": ev.id,
                                "type": "function",
                                "function": {"name": ev.name, "arguments": ""},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ],
        }
    elif isinstance(ev, EvToolCallDelta):
        payload = {
            "id": "",
            "object": "chat.completion.chunk",
            "model": "",
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": ev.index, "function": {"arguments": ev.arguments_delta}}
                        ]
                    },
                    "finish_reason": None,
                }
            ],
        }
    elif isinstance(ev, EvUsage):
        payload = {
            "id": "",
            "object": "chat.completion.chunk",
            "model": "",
            "choices": [],
            "usage": _oai_usage_to_dict(ev.usage),
        }
    else:
        payload = {
            "id": "",
            "object": "chat.completion.chunk",
            "model": "",
            "choices": [{"index": 0, "delta": {}, "finish_reason": ev.finish_reason}],
        }
    return [(None, compact_json(payload))]


# ---------------------------------------------------------------------------
# Anthropic Stream Codec & Stateful MessageStream
# ---------------------------------------------------------------------------


def _anth_decode_stop(reason: str) -> str:
    if reason in ("end_turn", "stop_sequence"):
        return "stop"
    if reason == "max_tokens":
        return "length"
    if reason == "tool_use":
        return "tool_calls"
    if reason == "refusal":
        return "content_filter"
    return reason


def _anth_encode_stop(reason: str) -> str:
    if reason == "stop":
        return "end_turn"
    if reason == "length":
        return "max_tokens"
    if reason == "tool_calls":
        return "tool_use"
    if reason == "content_filter":
        return "refusal"
    return reason


def _anth_usage_from_dict(u: dict[str, Any]) -> Usage:
    inp = int(u.get("input_tokens") or 0)
    out = int(u.get("output_tokens") or 0)
    cache = u.get("cache_read_input_tokens")
    return Usage(inp, out, _sat_add(inp, out), None, int(cache) if cache is not None else None)


def _anth_usage_to_dict(usage: Usage) -> dict[str, Any]:
    out: dict[str, Any] = {
        "input_tokens": usage.prompt_tokens,
        "output_tokens": usage.completion_tokens,
    }
    if usage.cache_read_tokens is not None:
        out["cache_read_input_tokens"] = usage.cache_read_tokens
    return out


def is_anthropic_terminal(event_name: str | None, data: str) -> bool:
    if event_name == "message_stop":
        return True
    if event_name is not None:
        return False
    try:
        probe = json.loads(data.strip())
    except ValueError:
        return False
    return isinstance(probe, dict) and probe.get("type") == "message_stop"


def decode_anthropic_stream(event_name: str | None, data: str) -> list[StreamEvent]:
    trimmed = data.strip()
    if not trimmed:
        return []
    if event_name is not None:
        kind = event_name
    else:
        probe = _decode_json_str(trimmed)
        raw_type = probe.get("type")
        if not isinstance(raw_type, str):
            raise OracleCodecError("invalid_request", "missing required field: type")
        kind = raw_type

    if kind in ("ping", "content_block_stop", "message_stop"):
        _decode_json_str(trimmed)
        return []
    if kind == "message_start":
        ev = _decode_json_str(trimmed)
        msg = ev.get("message")
        if not isinstance(msg, dict):
            raise OracleCodecError("invalid_json", "missing message in message_start")
        out: list[StreamEvent] = [EvMessageStart(id=str(msg["id"]), model=str(msg["model"]))]
        if isinstance(msg.get("usage"), dict):
            out.append(EvUsage(usage=_anth_usage_from_dict(msg["usage"])))
        return out
    if kind == "content_block_start":
        ev = _decode_json_str(trimmed)
        idx = int(ev["index"])
        cb = ev.get("content_block")
        if not isinstance(cb, dict):
            raise OracleCodecError("invalid_json", "missing content_block")
        cb_type = cb.get("type")
        if cb_type == "tool_use":
            return [EvToolCallStart(index=idx, id=str(cb["id"]), name=str(cb["name"]))]
        if cb_type == "text":
            text = cb.get("text", "")
            return [EvTextDelta(text=text)] if text else []
        if cb_type == "thinking":
            thinking = cb.get("thinking", "")
            sig = cb.get("signature")
            if thinking or sig is not None:
                return [EvThinkingDelta(text=thinking, signature=sig)]
            return []
        raise OracleCodecError("invalid_json", f"unknown content_block type: {cb_type}")
    if kind == "content_block_delta":
        ev = _decode_json_str(trimmed)
        idx = int(ev["index"])
        delta = ev.get("delta")
        if not isinstance(delta, dict):
            raise OracleCodecError("invalid_json", "missing delta")
        d_type = delta.get("type")
        if d_type == "text_delta":
            return [EvTextDelta(text=str(delta["text"]))]
        if d_type == "thinking_delta":
            return [EvThinkingDelta(text=str(delta["thinking"]), signature=None)]
        if d_type == "signature_delta":
            return [EvThinkingDelta(text="", signature=str(delta["signature"]))]
        if d_type == "input_json_delta":
            return [EvToolCallDelta(index=idx, arguments_delta=str(delta["partial_json"]))]
        raise OracleCodecError("invalid_json", f"unknown delta type: {d_type}")
    if kind == "message_delta":
        ev = _decode_json_str(trimmed)
        out = []
        if isinstance(ev.get("usage"), dict):
            out.append(EvUsage(usage=_anth_usage_from_dict(ev["usage"])))
        delta = ev.get("delta") or {}
        stop_reason = delta.get("stop_reason") if isinstance(delta, dict) else None
        if isinstance(stop_reason, str):
            out.append(EvDone(finish_reason=_anth_decode_stop(stop_reason)))
        return out
    raise OracleCodecError("protocol_error", f"stream event: {kind}")


def _encode_anthropic_at(
    ev: StreamEvent, block_index: int | None, start_usage: Usage | None
) -> list[tuple[str | None, str]]:
    if isinstance(ev, EvMessageStart):
        msg_body: dict[str, Any] = {
            "id": ev.id,
            "type": "message",
            "role": "assistant",
            "model": ev.model,
            "content": [],
        }
        if start_usage is not None:
            msg_body["usage"] = _anth_usage_to_dict(start_usage)
        return [("message_start", compact_json({"type": "message_start", "message": msg_body}))]
    if isinstance(ev, EvTextDelta):
        payload = {
            "type": "content_block_delta",
            "index": block_index if block_index is not None else 0,
            "delta": {"type": "text_delta", "text": ev.text},
        }
        return [("content_block_delta", compact_json(payload))]
    if isinstance(ev, EvThinkingDelta):
        idx = block_index if block_index is not None else 0
        out: list[tuple[str | None, str]] = []
        if ev.text or ev.signature is None:
            out.append(
                (
                    "content_block_delta",
                    compact_json(
                        {
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": {"type": "thinking_delta", "thinking": ev.text},
                        }
                    ),
                )
            )
        if ev.signature is not None:
            out.append(
                (
                    "content_block_delta",
                    compact_json(
                        {
                            "type": "content_block_delta",
                            "index": idx,
                            "delta": {"type": "signature_delta", "signature": ev.signature},
                        }
                    ),
                )
            )
        return out
    if isinstance(ev, EvToolCallStart):
        idx = block_index if block_index is not None else ev.index
        payload = {
            "type": "content_block_start",
            "index": idx,
            "content_block": {"type": "tool_use", "id": ev.id, "name": ev.name, "input": {}},
        }
        return [("content_block_start", compact_json(payload))]
    if isinstance(ev, EvToolCallDelta):
        idx = block_index if block_index is not None else ev.index
        payload = {
            "type": "content_block_delta",
            "index": idx,
            "delta": {"type": "input_json_delta", "partial_json": ev.arguments_delta},
        }
        return [("content_block_delta", compact_json(payload))]
    if isinstance(ev, EvUsage):
        payload = {
            "type": "message_delta",
            "delta": {},
            "usage": _anth_usage_to_dict(ev.usage),
        }
        return [("message_delta", compact_json(payload))]
    payload = {
        "type": "message_delta",
        "delta": {"stop_reason": _anth_encode_stop(ev.finish_reason)},
    }
    return [("message_delta", compact_json(payload))]


class AnthropicMessageStream:
    """Stateful Anthropic SSE stream encoder matching `kairem-proto-anthropic::MessageStream`."""

    __slots__ = ("started", "closed", "pending_start", "index", "block", "reason", "usage")

    def __init__(self) -> None:
        self.started = False
        self.closed = False
        self.pending_start: tuple[str, str] | None = None
        self.index = 0
        self.block: tuple[str, int] | None = None
        self.reason: str | None = None
        self.usage: Usage | None = None

    def _close_block(self, out: list[tuple[str | None, str]]) -> None:
        if self.block is not None:
            self.block = None
            out.append(
                (
                    "content_block_stop",
                    f'{{"type":"content_block_stop","index":{self.index}}}',
                )
            )
            self.index += 1

    def _ensure_block(self, kind: tuple[str, int], out: list[tuple[str | None, str]]) -> None:
        if self.block == kind:
            return
        self._close_block(out)
        content = (
            '{"type":"text","text":""}'
            if kind[0] == "text"
            else '{"type":"thinking","thinking":""}'
        )
        self.block = kind
        out.append(
            (
                "content_block_start",
                f'{{"type":"content_block_start","index":{self.index},"content_block":{content}}}',
            )
        )

    def _ensure_started(self, out: list[tuple[str | None, str]]) -> None:
        if self.started:
            return
        msg_id, model = self.pending_start if self.pending_start is not None else ("", "")
        self.pending_start = None
        out.extend(
            _encode_anthropic_at(
                EvMessageStart(id=msg_id, model=model),
                None,
                self.usage if self.usage is not None else Usage(),
            )
        )
        self.started = True

    def push(self, ev: StreamEvent) -> list[tuple[str | None, str]]:
        if self.closed or (self.reason is not None and not isinstance(ev, EvUsage)):
            raise OracleCodecError("protocol_error", "event after finish")
        out: list[tuple[str | None, str]] = []
        if isinstance(ev, EvMessageStart):
            if self.started or self.pending_start is not None or self.usage is not None:
                raise OracleCodecError("protocol_error", "duplicate message_start")
            self.pending_start = (ev.id, ev.model)
            return out
        if isinstance(ev, EvUsage):
            self.usage = (
                merge_usage_anthropic(self.usage, ev.usage)
                if self.usage is not None
                else ev.usage
            )
            return out

        self._ensure_started(out)
        if isinstance(ev, EvTextDelta):
            self._ensure_block(("text", 0), out)
        elif isinstance(ev, EvThinkingDelta):
            self._ensure_block(("thinking", 0), out)
        elif isinstance(ev, EvToolCallStart):
            self._close_block(out)
            self.block = ("tool", ev.index)
        elif isinstance(ev, EvToolCallDelta):
            if self.block != ("tool", ev.index):
                raise OracleCodecError("protocol_error", "inactive tool block")
        elif isinstance(ev, EvDone):
            self._close_block(out)
            self.reason = ev.finish_reason
            return out

        out.extend(_encode_anthropic_at(ev, self.index, None))
        return out

    def finish(self) -> list[tuple[str | None, str]]:
        if self.closed:
            return []
        if not self.started and self.pending_start is None and self.usage is None:
            return []
        if self.reason is None:
            raise OracleCodecError("invalid_request", "missing required field: finish_reason")
        out: list[tuple[str | None, str]] = []
        self._ensure_started(out)
        delta_payload = {
            "type": "message_delta",
            "delta": {"stop_reason": _anth_encode_stop(self.reason)},
            "usage": _anth_usage_to_dict(self.usage if self.usage is not None else Usage()),
        }
        self.closed = True
        out.append(("message_delta", compact_json(delta_payload)))
        out.append(("message_stop", '{"type":"message_stop"}'))
        return out


# ---------------------------------------------------------------------------
# Gemini Stream Codec
# ---------------------------------------------------------------------------


def _gem_decode_finish(reason: str | None, has_tool_use: bool) -> str:
    if reason in (None, "STOP"):
        return "tool_calls" if has_tool_use else "stop"
    if reason == "MAX_TOKENS":
        return "length"
    if reason in ("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII"):
        return "content_filter"
    return reason


def _gem_encode_finish(reason: str) -> str:
    if reason in ("stop", "tool_calls"):
        return "STOP"
    if reason == "length":
        return "MAX_TOKENS"
    if reason == "content_filter":
        return "SAFETY"
    return reason


def _gem_usage_from_dict(meta: dict[str, Any]) -> Usage:
    prompt = int(meta.get("promptTokenCount") or 0)
    cand = int(meta.get("candidatesTokenCount") or 0)
    total_raw = int(meta.get("totalTokenCount") or 0)
    total = total_raw if total_raw > 0 else _sat_add(prompt, cand)
    thoughts = meta.get("thoughtsTokenCount")
    cached = meta.get("cachedContentTokenCount")
    return Usage(
        prompt,
        cand,
        total,
        int(thoughts) if thoughts is not None else None,
        int(cached) if cached is not None else None,
    )


def _gem_usage_to_dict(usage: Usage) -> dict[str, Any]:
    out: dict[str, Any] = {
        "promptTokenCount": usage.prompt_tokens,
        "candidatesTokenCount": usage.completion_tokens,
        "totalTokenCount": usage.total_tokens,
    }
    if usage.reasoning_tokens is not None:
        out["thoughtsTokenCount"] = usage.reasoning_tokens
    if usage.cache_read_tokens is not None:
        out["cachedContentTokenCount"] = usage.cache_read_tokens
    return out


def decode_gemini_stream(event_name: str | None, data: str) -> list[StreamEvent]:
    del event_name
    trimmed = data.strip()
    if not trimmed or trimmed == "[DONE]":
        return []
    wire = _decode_json_str(trimmed)
    events: list[StreamEvent] = []
    candidates = wire.get("candidates") or []
    if len(candidates) > 1 or (candidates and int(candidates[-1].get("index", 0)) != 0):
        raise OracleCodecError("protocol_error", "multiple Gemini candidates")
    cand = candidates[-1] if candidates else None
    parts = (cand.get("content") or {}).get("parts") or [] if cand else []
    finish_reason = cand.get("finishReason") if cand else None

    if (
        (wire.get("responseId") is not None or wire.get("modelVersion") is not None)
        and not parts
        and finish_reason is None
        and wire.get("usageMetadata") is None
    ):
        events.append(
            EvMessageStart(
                id=wire.get("responseId") or "",
                model=wire.get("modelVersion") or "",
            )
        )
        return events

    tool_idx = 0
    has_tool_use = False
    for part in parts:
        fc = part.get("functionCall")
        if fc is not None:
            has_tool_use = True
            fc_name = fc.get("name", "")
            fc_id = fc.get("id")
            if not fc_name and fc_id is None:
                if "args" in fc and fc["args"] is not None:
                    events.append(
                        EvToolCallDelta(
                            index=tool_idx, arguments_delta=_decode_args_delta(fc["args"])
                        )
                    )
            else:
                cid = fc_id if fc_id else fc_name
                events.append(EvToolCallStart(index=tool_idx, id=cid, name=fc_name))
                if "args" in fc and fc["args"] is not None:
                    events.append(
                        EvToolCallDelta(index=tool_idx, arguments_delta=compact_json(fc["args"]))
                    )
            tool_idx += 1
        elif part.get("thought") is True:
            events.append(
                EvThinkingDelta(
                    text=part.get("text") or "", signature=part.get("thoughtSignature")
                )
            )
        elif "text" in part and part["text"] is not None:
            text = str(part["text"])
            if not (not text and finish_reason is not None):
                events.append(EvTextDelta(text=text))
        else:
            raise OracleCodecError("protocol_error", "unsupported Gemini stream part")

    if isinstance(wire.get("usageMetadata"), dict):
        events.append(EvUsage(usage=_gem_usage_from_dict(wire["usageMetadata"])))
    if isinstance(finish_reason, str):
        events.append(EvDone(finish_reason=_gem_decode_finish(finish_reason, has_tool_use)))
    return events


def encode_gemini_stream(ev: StreamEvent) -> list[tuple[str | None, str]]:
    wire: dict[str, Any] = {}
    if isinstance(ev, EvMessageStart):
        if ev.id:
            wire["responseId"] = ev.id
        if ev.model:
            wire["modelVersion"] = ev.model
    elif isinstance(ev, EvTextDelta):
        wire["candidates"] = [{"content": {"role": "model", "parts": [{"text": ev.text}]}}]
    elif isinstance(ev, EvThinkingDelta):
        part: dict[str, Any] = {"text": ev.text, "thought": True}
        if ev.signature is not None:
            part["thoughtSignature"] = ev.signature
        wire["candidates"] = [{"content": {"role": "model", "parts": [part]}}]
    elif isinstance(ev, EvToolCallStart):
        fc: dict[str, Any] = {}
        if ev.id:
            fc["id"] = ev.id
        fc["name"] = ev.name
        wire["candidates"] = [{"content": {"role": "model", "parts": [{"functionCall": fc}]}}]
    elif isinstance(ev, EvToolCallDelta):
        wire["candidates"] = [
            {
                "content": {
                    "role": "model",
                    "parts": [
                        {"functionCall": {"name": "", "args": _encode_args_delta(ev.arguments_delta)}}
                    ],
                }
            }
        ]
    elif isinstance(ev, EvUsage):
        wire["usageMetadata"] = _gem_usage_to_dict(ev.usage)
    else:
        wire["candidates"] = [{"finishReason": _gem_encode_finish(ev.finish_reason)}]
    return [(None, compact_json(wire))]


# ---------------------------------------------------------------------------
# Ollama Stream Codec
# ---------------------------------------------------------------------------


def _ol_decode_finish(reason: str | None, has_tool_use: bool) -> str:
    if reason in (None, "stop"):
        return "tool_calls" if has_tool_use else "stop"
    if reason == "length":
        return "length"
    if reason == "content_filter":
        return "content_filter"
    return reason


def _ol_encode_finish(reason: str) -> str:
    if reason in ("stop", "tool_calls"):
        return "stop"
    if reason == "length":
        return "length"
    if reason == "content_filter":
        return "content_filter"
    return reason


def decode_ollama_stream(event_name: str | None, data: str) -> list[StreamEvent]:
    del event_name
    trimmed = data.strip()
    if not trimmed:
        return []
    wire = _decode_json_str(trimmed)
    events: list[StreamEvent] = []
    done = bool(wire.get("done", False))
    msg = wire.get("message")
    p_eval = wire.get("prompt_eval_count")
    e_eval = wire.get("eval_count")

    if (
        not done
        and msg is None
        and p_eval is None
        and e_eval is None
        and (
            wire.get("model") is not None
            or wire.get("created_at") is not None
            or wire.get("id") is not None
        )
    ):
        cid = wire.get("id") if wire.get("id") is not None else (wire.get("created_at") or "")
        events.append(EvMessageStart(id=cid, model=wire.get("model") or ""))
        return events

    has_tool_use = False
    if isinstance(msg, dict):
        thinking = msg.get("thinking")
        if isinstance(thinking, str) and thinking:
            events.append(EvThinkingDelta(text=thinking, signature=None))
        content = msg.get("content", "")
        if isinstance(content, str) and content:
            events.append(EvTextDelta(text=content))
        for idx, tc in enumerate(msg.get("tool_calls") or []):
            has_tool_use = True
            fn = tc.get("function") or {}
            fn_name = fn.get("name", "")
            tc_id = tc.get("id")
            if not fn_name and tc_id is None:
                if "arguments" in fn and fn["arguments"] is not None:
                    events.append(
                        EvToolCallDelta(
                            index=idx, arguments_delta=_decode_args_delta(fn["arguments"])
                        )
                    )
            else:
                cid = tc_id if tc_id else fn_name
                events.append(EvToolCallStart(index=idx, id=cid, name=fn_name))
                if "arguments" in fn and fn["arguments"] is not None:
                    events.append(
                        EvToolCallDelta(
                            index=idx, arguments_delta=compact_json(fn["arguments"])
                        )
                    )

    if p_eval is not None or e_eval is not None:
        pt = int(p_eval or 0)
        ct = int(e_eval or 0)
        events.append(EvUsage(usage=Usage(pt, ct, _sat_add(pt, ct))))

    if done:
        events.append(EvDone(finish_reason=_ol_decode_finish(wire.get("done_reason"), has_tool_use)))
    return events


def encode_ollama_stream(ev: StreamEvent) -> list[tuple[str | None, str]]:
    wire: dict[str, Any] = {}
    if isinstance(ev, EvMessageStart):
        if ev.model:
            wire["model"] = ev.model
        if ev.id:
            wire["created_at"] = ev.id
        wire["done"] = False
    elif isinstance(ev, EvTextDelta):
        wire["message"] = {"role": "assistant", "content": ev.text}
        wire["done"] = False
    elif isinstance(ev, EvThinkingDelta):
        wire["message"] = {"role": "assistant", "content": "", "thinking": ev.text}
        wire["done"] = False
    elif isinstance(ev, EvToolCallStart):
        tc: dict[str, Any] = {}
        if ev.id:
            tc["id"] = ev.id
        tc["function"] = {"name": ev.name}
        wire["message"] = {"role": "assistant", "content": "", "tool_calls": [tc]}
        wire["done"] = False
    elif isinstance(ev, EvToolCallDelta):
        wire["message"] = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"function": {"name": "", "arguments": _encode_args_delta(ev.arguments_delta)}}
            ],
        }
        wire["done"] = False
    elif isinstance(ev, EvUsage):
        wire["done"] = False
        wire["prompt_eval_count"] = ev.usage.prompt_tokens
        wire["eval_count"] = ev.usage.completion_tokens
    else:
        wire["done"] = True
        wire["done_reason"] = _ol_encode_finish(ev.finish_reason)
    return [(None, compact_json(wire))]


# ---------------------------------------------------------------------------
# StreamTranslator & `parity-stream` entrypoint
# ---------------------------------------------------------------------------

_STREAM_DECODERS = {
    "openai": decode_openai_stream,
    "anthropic": decode_anthropic_stream,
    "gemini": decode_gemini_stream,
    "ollama": decode_ollama_stream,
}

_STREAM_ENCODERS = {
    "openai": encode_openai_stream,
    "gemini": encode_gemini_stream,
    "ollama": encode_ollama_stream,
}


class StreamTranslator:
    """Stateful SSE/NDJSON stream translator matching `kairem-gateway::pipeline::StreamTranslator`."""

    def __init__(self, ingress: str, egress: str) -> None:
        self.ingress = ingress
        self.egress = egress
        self.fast_path = ingress == egress
        self.decoder: SseDecoder | NdjsonDecoder | None = (
            None
            if self.fast_path
            else (NdjsonDecoder() if ingress == "ollama" else SseDecoder())
        )
        self.anthropic = AnthropicMessageStream() if (not self.fast_path and egress == "anthropic") else None
        self.usage: Usage | None = None
        self.observed_frames = 0
        self.saw_done = False
        self.sealed = False

    def _is_terminal_sse(self, sse: SseEvent) -> bool:
        if self.ingress in ("openai", "gemini"):
            return sse.data.strip() == "[DONE]"
        if self.ingress == "anthropic":
            return is_anthropic_terminal(sse.event, sse.data)
        return False

    def _finalize_egress(self, out: bytearray) -> None:
        if self.anthropic is not None:
            for ev_name, payload in self.anthropic.finish():
                out.extend(encode_sse_event(ev_name, payload))
        elif self.egress == "openai":
            if self.usage is not None:
                usage = self.usage
                self.usage = None
                for ev_name, payload in encode_openai_stream(EvUsage(usage=usage)):
                    out.extend(encode_sse_event(ev_name, payload))
            out.extend(encode_sse_event(None, "[DONE]"))

    def _process_frame(self, sse: SseEvent, out: bytearray) -> None:
        events = _STREAM_DECODERS[self.ingress](sse.event, sse.data)
        self.observed_frames += len(events)
        frame_done = False
        for ev in events:
            if isinstance(ev, EvDone):
                frame_done = True
                self.saw_done = True
            if self.anthropic is not None:
                frames = self.anthropic.push(ev)
            elif isinstance(ev, EvUsage):
                merged = (
                    merge_usage_pipeline(self.usage, ev.usage)
                    if self.usage is not None
                    else ev.usage
                )
                self.usage = merged
                if self.egress == "openai":
                    frames = []
                else:
                    frames = _STREAM_ENCODERS[self.egress](EvUsage(usage=merged))
            else:
                frames = _STREAM_ENCODERS[self.egress](ev)

            for ev_name, payload in frames:
                if self.egress == "ollama":
                    out.extend(payload.encode("utf-8"))
                    out.append(10)
                else:
                    out.extend(encode_sse_event(ev_name, payload))

        terminal = self._is_terminal_sse(sse) or (
            self.ingress in ("gemini", "ollama") and frame_done
        )
        if terminal:
            if not self.saw_done:
                raise OracleCodecError("invalid_request", "missing required field: finish_reason")
            self._finalize_egress(out)
            self.sealed = True

    def feed(self, chunk: bytes) -> bytes:
        if self.fast_path:
            return chunk
        if self.sealed:
            return b""
        assert self.decoder is not None
        out = bytearray()
        for frame in self.decoder.feed(chunk):
            if self.sealed:
                break
            self._process_frame(frame, out)
        return bytes(out)

    def finish(self) -> bytes:
        if self.fast_path or self.sealed:
            return b""
        assert self.decoder is not None
        out = bytearray()
        tail = self.decoder.finish()
        if tail is not None:
            self._process_frame(tail, out)
        if self.sealed or self.observed_frames == 0:
            return bytes(out)
        if not self.saw_done:
            raise OracleCodecError("invalid_request", "missing required field: finish_reason")
        if self.ingress in ("openai", "anthropic"):
            raise OracleCodecError("invalid_request", "missing required field: stream_terminator")
        self._finalize_egress(out)
        self.sealed = True
        return bytes(out)


def run_parity_stream(spec: dict[str, Any]) -> dict[str, Any]:
    """Execute a `parity-stream` request matching `oracle_harness parity-stream` 100%."""
    if not isinstance(spec, dict):
        return {"ok": False, "error_kind": "invalid_json"}
    ingress = spec.get("ingress")
    egress = spec.get("egress")
    chunk_size = spec.get("chunk_size")
    wire_hex = spec.get("wire_hex")
    if (
        not isinstance(ingress, str)
        or not isinstance(egress, str)
        or not (isinstance(chunk_size, int) and not isinstance(chunk_size, bool) and chunk_size >= 0)
        or not isinstance(wire_hex, str)
    ):
        return {"ok": False, "error_kind": "invalid_json"}

    if ingress not in SUPPORTED_DIALECTS or egress not in SUPPORTED_DIALECTS:
        return {"ok": False, "error_kind": "unsupported_dialect"}

    try:
        wire = bytes.fromhex(wire_hex) if len(wire_hex) % 2 == 0 else None
    except ValueError:
        wire = None
    if wire is None or len(wire_hex) != len(wire) * 2:
        return {"ok": False, "error_kind": "invalid_request"}

    step = max(1, chunk_size)
    translator = StreamTranslator(ingress, egress)
    out = bytearray()
    try:
        for offset in range(0, len(wire), step):
            out.extend(translator.feed(wire[offset : offset + step]))
        out.extend(translator.finish())
    except OracleCodecError as exc:
        return {"ok": False, "error_kind": exc.error_kind}

    return {"ok": True, "wire_hex": out.hex()}
