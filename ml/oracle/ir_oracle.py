"""Reference implementation of Canonical IR v1 request translation & lossless fast-path (I-05, I-06, I-19).

Speaks the exact JSON contract of `oracle_harness parity-ir` using pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any

SUPPORTED_DIALECTS: frozenset[str] = frozenset({"openai", "anthropic", "gemini", "ollama"})
ANTHROPIC_DEFAULT_MAX_TOKENS: int = 4096
U32_MAX: int = (1 << 32) - 1


class OracleCodecError(Exception):
    """Redacted protocol codec error mapping 1-to-1 to Rust `ProtocolError` error kinds."""

    def __init__(self, error_kind: str, detail: str = "") -> None:
        super().__init__(detail or error_kind)
        self.error_kind = error_kind


@dataclass(slots=True)
class TextBlock:
    text: str


@dataclass(slots=True)
class ThinkingBlock:
    text: str
    signature: str | None = None


@dataclass(slots=True)
class ToolUseBlock:
    id: str
    name: str
    input_raw: str


@dataclass(slots=True)
class ToolResultBlock:
    tool_call_id: str
    content: str
    is_error: bool = False


ContentBlock = TextBlock | ThinkingBlock | ToolUseBlock | ToolResultBlock


@dataclass(slots=True)
class CanonicalMessage:
    role: str
    content: list[ContentBlock] = field(default_factory=list)


@dataclass(slots=True)
class ToolDef:
    name: str
    description: str | None
    input_schema_raw: str


@dataclass(slots=True)
class CanonicalRequest:
    model: str
    system: str | None
    messages: list[CanonicalMessage]
    tools: list[ToolDef]
    max_tokens: int | None
    temperature: float | None
    stream: bool


def compact_json(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _expect_dict(val: Any, ctx: str) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise OracleCodecError("invalid_json", f"expected object for {ctx}")
    return val


def _expect_list(val: Any, ctx: str) -> list[Any]:
    if not isinstance(val, list):
        raise OracleCodecError("invalid_json", f"expected list for {ctx}")
    return val


def _expect_str(val: Any, ctx: str) -> str:
    if not isinstance(val, str):
        raise OracleCodecError("invalid_json", f"expected string for {ctx}")
    return val


def _opt_str(val: Any, ctx: str) -> str | None:
    return None if val is None else _expect_str(val, ctx)


def _parse_json_object(payload: str) -> dict[str, Any]:
    try:
        parsed = json.loads(payload)
    except ValueError as exc:
        raise OracleCodecError("invalid_json", str(exc)) from exc
    return _expect_dict(parsed, "root")


def _validate_raw_json_str(raw: str) -> str:
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise OracleCodecError("invalid_json", str(exc)) from exc
    return compact_json(parsed)


def _require_non_empty_str(val: Any, field_name: str) -> str:
    if val is None or (isinstance(val, str) and not val):
        raise OracleCodecError("invalid_request", f"missing required field: {field_name}")
    return _expect_str(val, field_name)


def _opt_u32(val: Any, field_name: str) -> int | None:
    if val is None:
        return None
    if not (isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= U32_MAX):
        raise OracleCodecError("invalid_json", f"invalid u32 field: {field_name}")
    return int(val)


def _opt_f32(val: Any, field_name: str) -> float | None:
    if val is None:
        return None
    if not (isinstance(val, (int, float)) and not isinstance(val, bool)):
        raise OracleCodecError("invalid_json", f"invalid float field: {field_name}")
    return float(val)


def _opt_bool(val: Any, default: bool, field_name: str) -> bool:
    if val is None:
        return default
    if not isinstance(val, bool):
        raise OracleCodecError("invalid_json", f"invalid bool field: {field_name}")
    return val


def is_fast_path_route(
    ingress: str,
    egress: str,
    profile_rewrite: bool,
    content_middleware: bool,
    stream_rewrite: bool,
) -> bool:
    """Lossless passthrough predicate matching `kairem_ir::Route::passthrough` (I-05)."""
    return (
        bool(ingress)
        and ingress == egress
        and not (profile_rewrite or content_middleware or stream_rewrite)
    )


# ---------------------------------------------------------------------------
# OpenAI Request Codec
# ---------------------------------------------------------------------------


def _extract_oai_content_text(content: Any) -> str | None:
    if content is None or isinstance(content, str):
        return content
    parts = _expect_list(content, "content")
    texts: list[str] = []
    for raw_part in parts:
        part = _expect_dict(raw_part, "content_part")
        kind = _expect_str(part.get("type"), "content_part.type")
        if kind != "text":
            raise OracleCodecError("protocol_error", f"content part type: {kind}")
        texts.append(_opt_str(part.get("text"), "content_part.text") or "")
    return "\n".join(texts)


def _decode_openai_role(role: str) -> str:
    if role in ("system", "developer"):
        return "system"
    if role in ("user", "assistant", "tool"):
        return role
    raise OracleCodecError("protocol_error", f"role: {role}")


def _decode_openai_message(raw_msg: Any) -> CanonicalMessage:
    msg = _expect_dict(raw_msg, "message")
    role = _decode_openai_role(_expect_str(msg.get("role"), "message.role"))
    content_raw = msg.get("content")
    if role == "tool":
        tool_call_id = _require_non_empty_str(msg.get("tool_call_id"), "tool_call_id")
        return CanonicalMessage(
            role="tool",
            content=[
                ToolResultBlock(
                    tool_call_id=tool_call_id,
                    content=_extract_oai_content_text(content_raw) or "",
                    is_error=False,
                )
            ],
        )

    reasoning = _opt_str(msg.get("reasoning_content"), "reasoning_content")
    raw_tool_calls = _expect_list(msg.get("tool_calls") or [], "tool_calls")
    blocks: list[ContentBlock] = []

    if reasoning is not None:
        blocks.append(ThinkingBlock(text=reasoning, signature=None))

    if isinstance(content_raw, str):
        if content_raw or (reasoning is None and not raw_tool_calls):
            blocks.append(TextBlock(text=content_raw))
    elif content_raw is not None:
        for raw_part in _expect_list(content_raw, "content"):
            part = _expect_dict(raw_part, "content_part")
            kind = _expect_str(part.get("type"), "content_part.type")
            if kind != "text":
                raise OracleCodecError("protocol_error", f"content part type: {kind}")
            blocks.append(TextBlock(text=_opt_str(part.get("text"), "content_part.text") or ""))

    for raw_tc in raw_tool_calls:
        tc = _expect_dict(raw_tc, "tool_call")
        tc_id = _expect_str(tc.get("id"), "tool_call.id")
        kind = _opt_str(tc.get("type"), "tool_call.type")
        if kind is not None and kind != "function":
            raise OracleCodecError("protocol_error", f"tool_call type: {kind}")
        fn = _expect_dict(tc.get("function"), "tool_call.function")
        validated_args = _validate_raw_json_str(_expect_str(fn.get("arguments"), "arguments"))
        blocks.append(
            ToolUseBlock(
                id=tc_id,
                name=_expect_str(fn.get("name"), "function.name"),
                input_raw=validated_args,
            )
        )

    return CanonicalMessage(role=role, content=blocks)


def decode_openai_request(payload: str) -> CanonicalRequest:
    wire = _parse_json_object(payload)
    n_int = _opt_u32(wire.get("n"), "n")
    if n_int is not None and n_int != 1:
        raise OracleCodecError("protocol_error", "OpenAI n must be one")
    model = _require_non_empty_str(wire.get("model"), "model")
    if wire.get("messages") is None:
        raise OracleCodecError("invalid_request", "missing required field: messages")
    raw_messages = _expect_list(wire.get("messages"), "messages")

    system_parts: list[str] = []
    messages: list[CanonicalMessage] = []
    leading = True
    for raw_msg in raw_messages:
        msg = _expect_dict(raw_msg, "message")
        role_str = _expect_str(msg.get("role"), "message.role")
        if leading and role_str in ("system", "developer"):
            text = _extract_oai_content_text(msg.get("content"))
            if text is not None:
                system_parts.append(text)
            continue
        leading = False
        messages.append(_decode_openai_message(msg))

    tools: list[ToolDef] = []
    for raw_tool in _expect_list(wire.get("tools") or [], "tools"):
        tool = _expect_dict(raw_tool, "tool")
        kind = _expect_str(tool.get("type"), "tool.type")
        if kind != "function":
            raise OracleCodecError("protocol_error", f"tool type: {kind}")
        fn = _expect_dict(tool.get("function"), "tool.function")
        params = fn.get("parameters")
        tools.append(
            ToolDef(
                name=_expect_str(fn.get("name"), "tool.function.name"),
                description=_opt_str(fn.get("description"), "tool.function.description"),
                input_schema_raw=compact_json(params) if params is not None else "{}",
            )
        )

    max_comp = _opt_u32(wire.get("max_completion_tokens"), "max_completion_tokens")
    max_tok = _opt_u32(wire.get("max_tokens"), "max_tokens")
    return CanonicalRequest(
        model=model,
        system="\n".join(system_parts) if system_parts else None,
        messages=messages,
        tools=tools,
        max_tokens=max_comp if max_comp is not None else max_tok,
        temperature=_opt_f32(wire.get("temperature"), "temperature"),
        stream=_opt_bool(wire.get("stream"), False, "stream"),
    )


def encode_openai_request(req: CanonicalRequest) -> str:
    out_messages: list[dict[str, Any]] = []
    if req.system is not None:
        out_messages.append({"role": "system", "content": req.system})

    for msg in req.messages:
        texts: list[str] = []
        thinking: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        tool_results: list[tuple[str, str]] = []
        for block in msg.content:
            if isinstance(block, TextBlock):
                texts.append(block.text)
            elif isinstance(block, ThinkingBlock):
                thinking.append(block.text)
            elif isinstance(block, ToolUseBlock):
                tool_calls.append(
                    {
                        "id": block.id,
                        "type": "function",
                        "function": {"name": block.name, "arguments": block.input_raw},
                    }
                )
            else:
                tool_results.append((block.tool_call_id, block.content))

        if msg.role == "tool":
            if not tool_results:
                raise OracleCodecError("invalid_request", "missing required field: tool_call_id")
            for tid, content in tool_results:
                out_messages.append({"role": "tool", "content": content, "tool_call_id": tid})
            continue

        if texts or thinking or tool_calls or not tool_results:
            entry: dict[str, Any] = {"role": msg.role}
            if texts:
                entry["content"] = "\n".join(texts)
            elif not thinking and not tool_calls:
                entry["content"] = ""
            if thinking:
                entry["reasoning_content"] = "\n".join(thinking)
            if tool_calls:
                entry["tool_calls"] = tool_calls
            out_messages.append(entry)

        for tid, content in tool_results:
            out_messages.append({"role": "tool", "content": content, "tool_call_id": tid})

    out: dict[str, Any] = {"model": req.model, "messages": out_messages}
    if req.tools:
        out["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    **({"description": t.description} if t.description is not None else {}),
                    "parameters": json.loads(t.input_schema_raw),
                },
            }
            for t in req.tools
        ]
    if req.max_tokens is not None:
        out["max_tokens"] = req.max_tokens
    if req.temperature is not None:
        out["temperature"] = req.temperature
    if req.stream:
        out["stream"] = True
    return compact_json(out)


# ---------------------------------------------------------------------------
# Anthropic Request Codec
# ---------------------------------------------------------------------------


def _decode_anthropic_content_block(raw_block: Any) -> ContentBlock:
    block = _expect_dict(raw_block, "content_block")
    kind = _expect_str(block.get("type"), "content_block.type")
    if kind == "text":
        if block.get("text") is None:
            raise OracleCodecError("invalid_request", "missing required field: text")
        return TextBlock(text=_expect_str(block["text"], "text"))
    if kind == "thinking":
        if block.get("thinking") is None:
            raise OracleCodecError("invalid_request", "missing required field: thinking")
        return ThinkingBlock(
            text=_expect_str(block["thinking"], "thinking"),
            signature=_opt_str(block.get("signature"), "signature"),
        )
    if kind == "tool_use":
        tid = _require_non_empty_str(block.get("id"), "id")
        name = _require_non_empty_str(block.get("name"), "name")
        if block.get("input") is None:
            raise OracleCodecError("invalid_request", "missing required field: input")
        return ToolUseBlock(id=tid, name=name, input_raw=compact_json(block["input"]))
    if kind == "tool_result":
        tid = _require_non_empty_str(block.get("tool_use_id"), "tool_use_id")
        raw_content = block.get("content")
        if raw_content is None:
            text = ""
        elif isinstance(raw_content, str):
            text = raw_content
        else:
            parts: list[str] = []
            for raw_p in _expect_list(raw_content, "tool_result.content"):
                p = _expect_dict(raw_p, "tool_result_part")
                if _expect_str(p.get("type"), "tool_result_part.type") != "text":
                    raise OracleCodecError("protocol_error", f"tool_result block type: {p['type']}")
                parts.append(_expect_str(p.get("text"), "tool_result_part.text"))
            text = "\n".join(parts)
        return ToolResultBlock(
            tool_call_id=tid,
            content=text,
            is_error=_opt_bool(block.get("is_error"), False, "is_error"),
        )
    raise OracleCodecError("protocol_error", f"content block type: {kind}")


def decode_anthropic_request(payload: str) -> CanonicalRequest:
    wire = _parse_json_object(payload)
    model = _require_non_empty_str(wire.get("model"), "model")
    if wire.get("messages") is None:
        raise OracleCodecError("invalid_request", "missing required field: messages")
    raw_messages = _expect_list(wire.get("messages"), "messages")

    raw_system = wire.get("system")
    if raw_system is None or isinstance(raw_system, str):
        system: str | None = raw_system
    else:
        sys_parts: list[str] = []
        for raw_blk in _expect_list(raw_system, "system"):
            blk = _expect_dict(raw_blk, "system_block")
            if _expect_str(blk.get("type"), "system.type") != "text":
                raise OracleCodecError("protocol_error", f"system block type: {blk['type']}")
            sys_parts.append(_expect_str(blk.get("text"), "system.text"))
        system = "\n".join(sys_parts)

    messages: list[CanonicalMessage] = []
    for raw_msg in raw_messages:
        msg = _expect_dict(raw_msg, "message")
        raw_role = _expect_str(msg.get("role"), "message.role")
        if "content" not in msg:
            raise OracleCodecError("invalid_json", "missing content")
        raw_content = msg["content"]
        if isinstance(raw_content, str):
            blocks: list[ContentBlock] = [TextBlock(text=raw_content)]
        else:
            blocks = [
                _decode_anthropic_content_block(b) for b in _expect_list(raw_content, "content")
            ]
        if raw_role == "user":
            role = (
                "tool"
                if blocks and all(isinstance(b, ToolResultBlock) for b in blocks)
                else "user"
            )
        elif raw_role == "assistant":
            role = "assistant"
        else:
            raise OracleCodecError("protocol_error", f"role: {raw_role}")
        messages.append(CanonicalMessage(role=role, content=blocks))

    tools: list[ToolDef] = []
    for raw_tool in _expect_list(wire.get("tools") or [], "tools"):
        tool = _expect_dict(raw_tool, "tool")
        if "input_schema" not in tool:
            raise OracleCodecError("invalid_json", "missing input_schema")
        tools.append(
            ToolDef(
                name=_expect_str(tool.get("name"), "tool.name"),
                description=_opt_str(tool.get("description"), "tool.description"),
                input_schema_raw=compact_json(tool["input_schema"]),
            )
        )

    return CanonicalRequest(
        model=model,
        system=system,
        messages=messages,
        tools=tools,
        max_tokens=_opt_u32(wire.get("max_tokens"), "max_tokens"),
        temperature=_opt_f32(wire.get("temperature"), "temperature"),
        stream=_opt_bool(wire.get("stream"), False, "stream"),
    )


def _encode_anthropic_block(block: ContentBlock) -> dict[str, Any]:
    if isinstance(block, TextBlock):
        return {"type": "text", "text": block.text}
    if isinstance(block, ThinkingBlock):
        return {
            "type": "thinking",
            "thinking": block.text,
            **({"signature": block.signature} if block.signature is not None else {}),
        }
    if isinstance(block, ToolUseBlock):
        return {
            "type": "tool_use",
            "id": block.id,
            "name": block.name,
            "input": json.loads(block.input_raw),
        }
    return {
        "type": "tool_result",
        "tool_use_id": block.tool_call_id,
        "content": block.content,
        **({"is_error": True} if block.is_error else {}),
    }


def encode_anthropic_request(req: CanonicalRequest) -> str:
    system_parts: list[str] = [req.system] if req.system is not None else []
    out_messages: list[dict[str, Any]] = []
    last_was_tool = False

    for msg in req.messages:
        if msg.role == "system":
            system_parts.extend(b.text for b in msg.content if isinstance(b, TextBlock))
            continue
        blocks = [_encode_anthropic_block(b) for b in msg.content]
        if msg.role == "tool":
            if last_was_tool and out_messages:
                out_messages[-1]["content"].extend(blocks)
                continue
            out_messages.append({"role": "user", "content": blocks})
            last_was_tool = True
        else:
            out_messages.append(
                {"role": "user" if msg.role == "user" else "assistant", "content": blocks}
            )
            last_was_tool = False

    out: dict[str, Any] = {"model": req.model}
    if system_parts:
        out["system"] = "\n".join(system_parts)
    out["messages"] = out_messages
    if req.tools:
        out["tools"] = [
            {
                "name": t.name,
                **({"description": t.description} if t.description is not None else {}),
                "input_schema": json.loads(t.input_schema_raw),
            }
            for t in req.tools
        ]
    out["max_tokens"] = (
        req.max_tokens if req.max_tokens is not None else ANTHROPIC_DEFAULT_MAX_TOKENS
    )
    if req.temperature is not None:
        out["temperature"] = req.temperature
    if req.stream:
        out["stream"] = True
    return compact_json(out)


# ---------------------------------------------------------------------------
# Gemini Request Codec
# ---------------------------------------------------------------------------


def _decode_gemini_part(raw_part: Any) -> ContentBlock:
    part = _expect_dict(raw_part, "part")
    if part.get("functionCall") is not None:
        fc = _expect_dict(part["functionCall"], "functionCall")
        name = _expect_str(fc.get("name"), "functionCall.name")
        raw_id = _opt_str(fc.get("id"), "functionCall.id")
        args = fc.get("args")
        return ToolUseBlock(
            id=raw_id or name,
            name=name,
            input_raw=compact_json(args) if args is not None else "{}",
        )

    if part.get("functionResponse") is not None:
        fr = _expect_dict(part["functionResponse"], "functionResponse")
        name = _expect_str(fr.get("name"), "functionResponse.name")
        raw_id = _opt_str(fr.get("id"), "functionResponse.id")
        if "response" not in fr:
            raise OracleCodecError("invalid_json", "missing functionResponse.response")
        resp_obj = fr["response"]
        if isinstance(resp_obj, dict) and isinstance(resp_obj.get("content"), str):
            text = resp_obj["content"]
            is_err = bool(resp_obj.get("is_error", False))
        elif isinstance(resp_obj, dict) and isinstance(resp_obj.get("error"), str):
            text = resp_obj["error"]
            is_err = bool(resp_obj.get("is_error", True))
        else:
            text = compact_json(resp_obj)
            is_err = bool(resp_obj.get("is_error", False)) if isinstance(resp_obj, dict) else False
        return ToolResultBlock(tool_call_id=raw_id or name, content=text, is_error=is_err)

    thought = _opt_bool(part.get("thought"), False, "thought")
    sig = _opt_str(part.get("thoughtSignature"), "thoughtSignature")
    text_val = _opt_str(part.get("text"), "text")
    if thought:
        return ThinkingBlock(text=text_val or "", signature=sig)
    if text_val is not None:
        return TextBlock(text=text_val)
    raise OracleCodecError("protocol_error", "unsupported Gemini content part")


def decode_gemini_request(payload: str) -> CanonicalRequest:
    wire = _parse_json_object(payload)
    raw_cfg = wire.get("generationConfig")
    if raw_cfg is None:
        raw_cfg = wire.get("generation_config")
    gen_cfg = _expect_dict(raw_cfg, "generationConfig") if raw_cfg is not None else None
    if gen_cfg is not None:
        cc = _opt_u32(
            gen_cfg.get("candidateCount")
            if gen_cfg.get("candidateCount") is not None
            else gen_cfg.get("candidate_count"),
            "candidateCount",
        )
        if cc is not None and cc != 1:
            raise OracleCodecError("protocol_error", "Gemini candidateCount must be one")

    if wire.get("contents") is None:
        raise OracleCodecError("invalid_request", "missing required field: contents")
    raw_contents = _expect_list(wire.get("contents"), "contents")

    system: str | None = None
    if wire.get("systemInstruction") is not None:
        sys_obj = _expect_dict(wire["systemInstruction"], "systemInstruction")
        texts = [
            p["text"]
            for p in (_expect_dict(x, "sys_part") for x in _expect_list(sys_obj.get("parts") or [], "parts"))
            if p.get("thought") is not True and isinstance(p.get("text"), str)
        ]
        if texts:
            system = "\n".join(texts)

    messages: list[CanonicalMessage] = []
    for raw_c in raw_contents:
        content = _expect_dict(raw_c, "content")
        blocks = [_decode_gemini_part(p) for p in _expect_list(content.get("parts") or [], "parts")]
        if blocks and all(isinstance(b, ToolResultBlock) for b in blocks):
            role = "tool"
        else:
            raw_role = content.get("role")
            if raw_role in (None, "", "user"):
                role = "user"
            elif raw_role in ("model", "assistant"):
                role = "assistant"
            elif raw_role in ("tool", "system"):
                role = raw_role
            else:
                raise OracleCodecError("protocol_error", f"unsupported Gemini role: {raw_role}")
        messages.append(CanonicalMessage(role=role, content=blocks))

    tools: list[ToolDef] = []
    for raw_grp in _expect_list(wire.get("tools") or [], "tools"):
        grp = _expect_dict(raw_grp, "tool_group")
        for raw_decl in _expect_list(grp.get("functionDeclarations") or [], "functionDeclarations"):
            decl = _expect_dict(raw_decl, "functionDeclaration")
            params = decl.get("parameters")
            tools.append(
                ToolDef(
                    name=_expect_str(decl.get("name"), "decl.name"),
                    description=_opt_str(decl.get("description"), "decl.description"),
                    input_schema_raw=compact_json(params) if params is not None else "{}",
                )
            )

    return CanonicalRequest(
        model=_opt_str(wire.get("model"), "model") or "",
        system=system,
        messages=messages,
        tools=tools,
        max_tokens=_opt_u32(gen_cfg.get("maxOutputTokens"), "maxOutputTokens") if gen_cfg else None,
        temperature=_opt_f32(gen_cfg.get("temperature"), "temperature") if gen_cfg else None,
        stream=_opt_bool(wire.get("stream"), False, "stream"),
    )


def _encode_gemini_block(block: ContentBlock, tool_names: dict[str, str]) -> dict[str, Any]:
    if isinstance(block, TextBlock):
        return {"text": block.text}
    if isinstance(block, ThinkingBlock):
        return {
            "text": block.text,
            "thought": True,
            **({"thoughtSignature": block.signature} if block.signature is not None else {}),
        }
    if isinstance(block, ToolUseBlock):
        fc: dict[str, Any] = {
            **({"id": block.id} if block.id else {}),
            "name": block.name,
            "args": json.loads(block.input_raw),
        }
        return {"functionCall": fc}
    resp_payload: dict[str, Any] = {
        "content": block.content,
        **({"is_error": True} if block.is_error else {}),
    }
    fr: dict[str, Any] = {
        **({"id": block.tool_call_id} if block.tool_call_id else {}),
        "name": tool_names.get(block.tool_call_id, block.tool_call_id),
        "response": resp_payload,
    }
    return {"functionResponse": fr}


def encode_gemini_request(req: CanonicalRequest) -> str:
    tool_names = {
        blk.id: blk.name
        for msg in req.messages
        for blk in msg.content
        if isinstance(blk, ToolUseBlock)
    }
    system_parts: list[dict[str, Any]] = [{"text": req.system}] if req.system is not None else []
    contents: list[dict[str, Any]] = []
    for msg in req.messages:
        if msg.role == "system":
            system_parts.extend({"text": b.text} for b in msg.content if isinstance(b, TextBlock))
            continue
        contents.append(
            {
                "role": "model" if msg.role == "assistant" else "user",
                "parts": [_encode_gemini_block(b, tool_names) for b in msg.content],
            }
        )

    out: dict[str, Any] = {}
    if req.model:
        out["model"] = req.model
    if system_parts:
        out["systemInstruction"] = {"parts": system_parts}
    out["contents"] = contents
    if req.tools:
        out["tools"] = [
            {
                "functionDeclarations": [
                    {
                        "name": t.name,
                        **({"description": t.description} if t.description is not None else {}),
                        "parameters": json.loads(t.input_schema_raw),
                    }
                    for t in req.tools
                ]
            }
        ]
    if req.max_tokens is not None or req.temperature is not None:
        cfg: dict[str, Any] = {}
        if req.max_tokens is not None:
            cfg["maxOutputTokens"] = req.max_tokens
        if req.temperature is not None:
            cfg["temperature"] = req.temperature
        out["generationConfig"] = cfg
    if req.stream:
        out["stream"] = True
    return compact_json(out)


# ---------------------------------------------------------------------------
# Ollama Request Codec
# ---------------------------------------------------------------------------


def _decode_ollama_message(raw_msg: Any, default_role: str) -> CanonicalMessage:
    msg = _expect_dict(raw_msg, "message")
    raw_role = _expect_str(msg.get("role", ""), "message.role")
    role = default_role if not raw_role else raw_role
    if role not in ("system", "user", "assistant", "tool"):
        raise OracleCodecError("protocol_error", f"unsupported Ollama role: {role}")
    raw_content = _expect_str(msg.get("content", ""), "message.content")

    if role == "tool":
        tid = _opt_str(msg.get("tool_call_id"), "tool_call_id") or ""
        tname = _opt_str(msg.get("tool_name"), "tool_name") or ""
        return CanonicalMessage(
            role="tool",
            content=[ToolResultBlock(tool_call_id=tid or tname, content=raw_content, is_error=False)],
        )

    blocks: list[ContentBlock] = []
    thinking = _opt_str(msg.get("thinking"), "thinking")
    if thinking:
        blocks.append(ThinkingBlock(text=thinking, signature=None))
    if raw_content:
        blocks.append(TextBlock(text=raw_content))

    for raw_tc in _expect_list(msg.get("tool_calls") or [], "tool_calls"):
        tc = _expect_dict(raw_tc, "tool_call")
        fn = _expect_dict(tc.get("function"), "tool_call.function")
        fn_name = _expect_str(fn.get("name", ""), "function.name")
        tc_id = _opt_str(tc.get("id"), "tool_call.id")
        args = fn.get("arguments")
        blocks.append(
            ToolUseBlock(
                id=tc_id or fn_name,
                name=fn_name,
                input_raw=compact_json(args) if args is not None else "{}",
            )
        )
    return CanonicalMessage(role=role, content=blocks)


def decode_ollama_request(payload: str) -> CanonicalRequest:
    wire = _parse_json_object(payload)
    model = _require_non_empty_str(wire.get("model"), "model")
    if wire.get("messages") is None:
        raise OracleCodecError("invalid_request", "missing required field: messages")
    raw_messages = _expect_list(wire.get("messages"), "messages")

    system_parts: list[str] = []
    idx = 0
    while idx < len(raw_messages):
        m = _expect_dict(raw_messages[idx], "message")
        if m.get("role") == "system":
            system_parts.append(_expect_str(m.get("content", ""), "message.content"))
            idx += 1
        else:
            break

    messages = [_decode_ollama_message(m, "user") for m in raw_messages[idx:]]

    tools: list[ToolDef] = []
    for raw_tool in _expect_list(wire.get("tools") or [], "tools"):
        tool = _expect_dict(raw_tool, "tool")
        kind = _expect_str(tool.get("type"), "tool.type")
        if kind != "function":
            raise OracleCodecError("protocol_error", f"unsupported Ollama tool type: {kind}")
        fn = _expect_dict(tool.get("function"), "tool.function")
        params = fn.get("parameters")
        tools.append(
            ToolDef(
                name=_expect_str(fn.get("name"), "tool.function.name"),
                description=_opt_str(fn.get("description"), "tool.function.description"),
                input_schema_raw=compact_json(params) if params is not None else "{}",
            )
        )

    max_tokens: int | None = None
    temperature: float | None = None
    if wire.get("options") is not None:
        opts = _expect_dict(wire["options"], "options")
        np = opts.get("num_predict")
        if np is not None:
            if not (isinstance(np, int) and not isinstance(np, bool)):
                raise OracleCodecError("invalid_json", "num_predict must be integer")
            if 0 <= np <= U32_MAX:
                max_tokens = int(np)
        temperature = _opt_f32(opts.get("temperature"), "temperature")

    return CanonicalRequest(
        model=model,
        system="\n".join(system_parts) if system_parts else None,
        messages=messages,
        tools=tools,
        max_tokens=max_tokens,
        temperature=temperature,
        stream=_opt_bool(wire.get("stream"), False, "stream"),
    )


def _encode_ollama_message(msg: CanonicalMessage, tool_names: dict[str, str]) -> list[dict[str, Any]]:
    all_tool_results = bool(msg.content) and all(
        isinstance(b, ToolResultBlock) for b in msg.content
    )
    if msg.role == "tool" or all_tool_results:
        out_list = [
            {
                "role": "tool",
                "content": blk.content,
                **({"tool_call_id": blk.tool_call_id} if blk.tool_call_id else {}),
                **(
                    {"tool_name": tool_names[blk.tool_call_id]}
                    if blk.tool_call_id in tool_names
                    else {}
                ),
            }
            for blk in msg.content
            if isinstance(blk, ToolResultBlock)
        ]
        return out_list or [{"role": "tool", "content": ""}]

    texts: list[str] = []
    thinkings: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for blk in msg.content:
        if isinstance(blk, TextBlock):
            texts.append(blk.text)
        elif isinstance(blk, ThinkingBlock):
            thinkings.append(blk.text)
        elif isinstance(blk, ToolUseBlock):
            tool_calls.append(
                {
                    **({"id": blk.id} if blk.id else {}),
                    "function": {"name": blk.name, "arguments": json.loads(blk.input_raw)},
                }
            )
        else:
            texts.append(blk.content)

    res: dict[str, Any] = {"role": msg.role, "content": "\n".join(texts)}
    if thinkings:
        res["thinking"] = "\n".join(thinkings)
    if tool_calls:
        res["tool_calls"] = tool_calls
    return [res]


def encode_ollama_request(req: CanonicalRequest) -> str:
    tool_names = {
        blk.id: blk.name
        for msg in req.messages
        for blk in msg.content
        if isinstance(blk, ToolUseBlock)
    }
    out_messages: list[dict[str, Any]] = []
    if req.system is not None:
        out_messages.append({"role": "system", "content": req.system})
    for msg in req.messages:
        out_messages.extend(_encode_ollama_message(msg, tool_names))

    out: dict[str, Any] = {"model": req.model, "messages": out_messages}
    if req.tools:
        out["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    **({"description": t.description} if t.description is not None else {}),
                    "parameters": json.loads(t.input_schema_raw),
                },
            }
            for t in req.tools
        ]
    if req.max_tokens is not None or req.temperature is not None:
        opts: dict[str, Any] = {}
        if req.max_tokens is not None:
            opts["num_predict"] = req.max_tokens
        if req.temperature is not None:
            opts["temperature"] = req.temperature
        out["options"] = opts
    out["stream"] = req.stream
    return compact_json(out)


# ---------------------------------------------------------------------------
# Dispatcher matching `oracle_harness parity-ir`
# ---------------------------------------------------------------------------

_DECODERS = {
    "openai": decode_openai_request,
    "anthropic": decode_anthropic_request,
    "gemini": decode_gemini_request,
    "ollama": decode_ollama_request,
}

_ENCODERS = {
    "openai": encode_openai_request,
    "anthropic": encode_anthropic_request,
    "gemini": encode_gemini_request,
    "ollama": encode_ollama_request,
}


def run_parity_ir(spec: dict[str, Any]) -> dict[str, Any]:
    """Execute a `parity-ir` request matching `oracle_harness parity-ir` 100%."""
    if not isinstance(spec, dict):
        return {"ok": False, "error_kind": "invalid_json"}
    ingress = spec.get("ingress")
    egress = spec.get("egress")
    profile_rewrite = spec.get("profile_rewrite")
    content_middleware = spec.get("content_middleware")
    stream_rewrite = spec.get("stream_rewrite")
    payload = spec.get("payload")
    if (
        not isinstance(ingress, str)
        or not isinstance(egress, str)
        or not isinstance(profile_rewrite, bool)
        or not isinstance(content_middleware, bool)
        or not isinstance(stream_rewrite, bool)
        or not isinstance(payload, str)
    ):
        return {"ok": False, "error_kind": "invalid_json"}

    if ingress not in SUPPORTED_DIALECTS or egress not in SUPPORTED_DIALECTS:
        return {"ok": False, "error_kind": "unsupported_dialect"}

    if is_fast_path_route(ingress, egress, profile_rewrite, content_middleware, stream_rewrite):
        return {"ok": True, "fast_path": True, "output": payload}

    try:
        canonical = _DECODERS[ingress](payload)
        encoded = _ENCODERS[egress](canonical)
    except OracleCodecError as exc:
        return {"ok": False, "error_kind": exc.error_kind}

    return {"ok": True, "fast_path": False, "output": encoded}
