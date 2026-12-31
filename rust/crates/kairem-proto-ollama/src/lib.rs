//! Ollama `/api/chat` wire protocol codec for Canonical IR v1.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use kairem_ir::{
    CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
};
use serde::{Deserialize, Serialize};

/// Bidirectional codec translating between Ollama `/api/chat` JSON/stream frames and Canonical IR v1.
#[derive(Clone, Copy, Debug, Default)]
pub struct OllamaCodec;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OllamaRequest {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    messages: Option<Vec<OllamaMessage>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tools: Vec<OllamaTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    options: Option<OllamaOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OllamaOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    num_predict: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OllamaTool {
    #[serde(rename = "type")]
    kind: String,
    function: OllamaFunctionDef,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OllamaFunctionDef {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parameters: Option<RawJson>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OllamaMessage {
    #[serde(default)]
    role: String,
    #[serde(default)]
    content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thinking: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<OllamaToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OllamaToolCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    function: OllamaFunctionCall,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OllamaFunctionCall {
    #[serde(default)]
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    arguments: Option<RawJson>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OllamaResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<OllamaMessage>,
    #[serde(default)]
    done: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    done_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prompt_eval_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eval_count: Option<u64>,
}

fn opt_non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

fn empty_json_object() -> Result<RawJson, CodecError> {
    RawJson::from_json_str("{}").map_err(|e| CodecError::InvalidJson(e.to_string()))
}

fn parse_utf8_json<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, CodecError> {
    let text = std::str::from_utf8(payload).map_err(|_| CodecError::InvalidUtf8)?;
    serde_json::from_str(text).map_err(|e| CodecError::InvalidJson(e.to_string()))
}

fn decode_role(role: &str, default_role: Role) -> Result<Role, CodecError> {
    match role {
        "" => Ok(default_role),
        "system" => Ok(Role::System),
        "user" => Ok(Role::User),
        "assistant" => Ok(Role::Assistant),
        "tool" => Ok(Role::Tool),
        other => Err(CodecError::UnsupportedFeature(format!(
            "unsupported Ollama role: {other}"
        ))),
    }
}

fn encode_role(role: Role) -> String {
    match role {
        Role::System => String::from("system"),
        Role::User => String::from("user"),
        Role::Assistant => String::from("assistant"),
        Role::Tool => String::from("tool"),
    }
}

fn decode_message(msg: OllamaMessage, default_role: Role) -> Result<Message, CodecError> {
    let role = decode_role(&msg.role, default_role)?;
    let mut blocks = Vec::new();

    if role == Role::Tool {
        let tool_call_id = msg
            .tool_call_id
            .filter(|s| !s.is_empty())
            .or_else(|| msg.tool_name.filter(|s| !s.is_empty()))
            .unwrap_or_default();
        blocks.push(ContentBlock::ToolResult {
            tool_call_id,
            content: msg.content,
            is_error: false,
        });
        return Ok(Message {
            role,
            content: blocks,
        });
    }

    if let Some(thinking) = msg.thinking
        && !thinking.is_empty()
    {
        blocks.push(ContentBlock::Thinking {
            text: thinking,
            signature: None,
        });
    }

    if !msg.content.is_empty() {
        blocks.push(ContentBlock::Text { text: msg.content });
    }

    for tc in msg.tool_calls {
        let id = tc
            .id
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| tc.function.name.clone());
        let input = match tc.function.arguments {
            Some(args) => args,
            None => empty_json_object()?,
        };
        blocks.push(ContentBlock::ToolUse {
            id,
            name: tc.function.name,
            input,
        });
    }

    Ok(Message {
        role,
        content: blocks,
    })
}

fn encode_message(msg: &Message, tool_names: &HashMap<&str, &str>) -> Vec<OllamaMessage> {
    let all_tool_results = !msg.content.is_empty()
        && msg
            .content
            .iter()
            .all(|b| matches!(b, ContentBlock::ToolResult { .. }));

    if msg.role == Role::Tool || all_tool_results {
        let mut out = Vec::new();
        for block in &msg.content {
            if let ContentBlock::ToolResult {
                tool_call_id,
                content,
                ..
            } = block
            {
                let tool_name = tool_names
                    .get(tool_call_id.as_str())
                    .map(|s| (*s).to_owned());
                out.push(OllamaMessage {
                    role: String::from("tool"),
                    content: content.clone(),
                    tool_call_id: opt_non_empty(tool_call_id),
                    tool_name,
                    ..OllamaMessage::default()
                });
            }
        }
        if out.is_empty() {
            out.push(OllamaMessage {
                role: String::from("tool"),
                ..OllamaMessage::default()
            });
        }
        return out;
    }

    let mut texts = Vec::new();
    let mut thinkings = Vec::new();
    let mut tool_calls = Vec::new();

    for block in &msg.content {
        match block {
            ContentBlock::Text { text } => texts.push(text.as_str()),
            ContentBlock::Thinking { text, .. } => thinkings.push(text.as_str()),
            ContentBlock::ToolUse { id, name, input } => {
                tool_calls.push(OllamaToolCall {
                    id: opt_non_empty(id),
                    function: OllamaFunctionCall {
                        name: name.clone(),
                        arguments: Some(input.clone()),
                    },
                });
            }
            ContentBlock::ToolResult { content, .. } => texts.push(content.as_str()),
        }
    }

    let thinking = if thinkings.is_empty() {
        None
    } else {
        Some(thinkings.join("\n"))
    };

    vec![OllamaMessage {
        role: encode_role(msg.role),
        content: texts.join("\n"),
        thinking,
        tool_calls,
        tool_call_id: None,
        tool_name: None,
    }]
}

fn decode_finish_reason(reason: Option<String>, has_tool_use: bool) -> FinishReason {
    match reason.as_deref() {
        Some("stop") | None => {
            if has_tool_use {
                FinishReason::ToolCalls
            } else {
                FinishReason::Stop
            }
        }
        Some("length") => FinishReason::Length,
        Some("content_filter") => FinishReason::ContentFilter,
        Some(other) => FinishReason::Other(other.to_owned()),
    }
}

fn encode_finish_reason(reason: &FinishReason) -> String {
    match reason {
        FinishReason::Stop | FinishReason::ToolCalls => String::from("stop"),
        FinishReason::Length => String::from("length"),
        FinishReason::ContentFilter => String::from("content_filter"),
        FinishReason::Other(other) => other.clone(),
    }
}

fn decode_usage(prompt: Option<u64>, eval: Option<u64>) -> Usage {
    let prompt_tokens = prompt.unwrap_or(0);
    let completion_tokens = eval.unwrap_or(0);
    Usage {
        prompt_tokens,
        completion_tokens,
        total_tokens: prompt_tokens.saturating_add(completion_tokens),
        reasoning_tokens: None,
        cache_read_tokens: None,
    }
}

fn encode_arguments_delta(delta: &str) -> Result<RawJson, CodecError> {
    if let Ok(raw) = RawJson::from_json_str(delta) {
        return Ok(raw);
    }
    let quoted =
        serde_json::to_string(delta).map_err(|e| CodecError::InvalidJson(e.to_string()))?;
    RawJson::from_json_str(&quoted).map_err(|e| CodecError::InvalidJson(e.to_string()))
}

fn decode_arguments_delta(raw: &RawJson) -> String {
    let s = raw.as_str();
    if s.starts_with('"')
        && let Ok(unquoted) = serde_json::from_str::<String>(s)
    {
        return unquoted;
    }
    s.to_owned()
}

impl ProtocolCodec for OllamaCodec {
    fn dialect(&self) -> Dialect {
        Dialect::Ollama
    }

    fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError> {
        let wire: OllamaRequest = parse_utf8_json(payload)?;
        let model = wire
            .model
            .filter(|m| !m.is_empty())
            .ok_or(CodecError::MissingField("model"))?;
        let raw_messages = wire.messages.ok_or(CodecError::MissingField("messages"))?;

        let mut system_parts = Vec::new();
        let mut iter = raw_messages.into_iter().peekable();
        while let Some(next) = iter.peek() {
            if next.role == "system" {
                let sys = iter.next().expect("peeked system message");
                system_parts.push(sys.content);
            } else {
                break;
            }
        }
        let system = if system_parts.is_empty() {
            None
        } else {
            Some(system_parts.join("\n"))
        };

        let messages = iter
            .map(|m| decode_message(m, Role::User))
            .collect::<Result<Vec<_>, _>>()?;

        let mut tools = Vec::with_capacity(wire.tools.len());
        for tool in wire.tools {
            if tool.kind != "function" {
                return Err(CodecError::UnsupportedFeature(format!(
                    "unsupported Ollama tool type: {}",
                    tool.kind
                )));
            }
            let input_schema = match tool.function.parameters {
                Some(raw) => raw,
                None => empty_json_object()?,
            };
            tools.push(ToolDef {
                name: tool.function.name,
                description: tool.function.description,
                input_schema,
            });
        }

        let (max_tokens, temperature) = match wire.options {
            Some(opts) => (
                opts.num_predict.and_then(|v| u32::try_from(v).ok()),
                opts.temperature,
            ),
            None => (None, None),
        };

        Ok(CanonicalRequest {
            model,
            system,
            messages,
            tools,
            max_tokens,
            temperature,
            stream: wire.stream.unwrap_or(false),
        })
    }

    fn encode_request(&self, req: &CanonicalRequest) -> Result<Vec<u8>, CodecError> {
        let mut tool_names: HashMap<&str, &str> = HashMap::new();
        for msg in &req.messages {
            for block in &msg.content {
                if let ContentBlock::ToolUse { id, name, .. } = block {
                    tool_names.insert(id.as_str(), name.as_str());
                }
            }
        }

        let mut messages =
            Vec::with_capacity(req.messages.len() + usize::from(req.system.is_some()));
        if let Some(sys) = &req.system {
            messages.push(OllamaMessage {
                role: String::from("system"),
                content: sys.clone(),
                ..OllamaMessage::default()
            });
        }
        for msg in &req.messages {
            messages.extend(encode_message(msg, &tool_names));
        }

        let tools = req
            .tools
            .iter()
            .map(|t| OllamaTool {
                kind: String::from("function"),
                function: OllamaFunctionDef {
                    name: t.name.clone(),
                    description: t.description.clone(),
                    parameters: Some(t.input_schema.clone()),
                },
            })
            .collect();

        let options = if req.max_tokens.is_some() || req.temperature.is_some() {
            Some(OllamaOptions {
                num_predict: req.max_tokens.map(i64::from),
                temperature: req.temperature,
            })
        } else {
            None
        };

        let wire = OllamaRequest {
            model: Some(req.model.clone()),
            messages: Some(messages),
            tools,
            options,
            stream: Some(req.stream),
        };

        serde_json::to_vec(&wire).map_err(|e| CodecError::InvalidJson(e.to_string()))
    }

    fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError> {
        let wire: OllamaResponse = parse_utf8_json(payload)?;
        let model = wire
            .model
            .filter(|m| !m.is_empty())
            .ok_or(CodecError::MissingField("model"))?;
        let raw_message = wire.message.ok_or(CodecError::MissingField("message"))?;

        let id = wire
            .id
            .filter(|s| !s.is_empty())
            .or_else(|| wire.created_at.filter(|s| !s.is_empty()))
            .unwrap_or_else(|| format!("ollama-{model}"));

        let message = decode_message(raw_message, Role::Assistant)?;
        let has_tool_use = message
            .content
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolUse { .. }));
        let finish_reason = decode_finish_reason(wire.done_reason, has_tool_use);
        let usage = decode_usage(wire.prompt_eval_count, wire.eval_count);

        Ok(CanonicalResponse {
            id,
            model,
            message,
            finish_reason,
            usage,
        })
    }

    fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError> {
        let empty_names = HashMap::new();
        let message = encode_message(&resp.message, &empty_names)
            .into_iter()
            .next()
            .unwrap_or_else(|| OllamaMessage {
                role: String::from("assistant"),
                ..OllamaMessage::default()
            });

        let wire = OllamaResponse {
            id: None,
            model: Some(resp.model.clone()),
            created_at: opt_non_empty(&resp.id),
            message: Some(message),
            done: true,
            done_reason: Some(encode_finish_reason(&resp.finish_reason)),
            prompt_eval_count: Some(resp.usage.prompt_tokens),
            eval_count: Some(resp.usage.completion_tokens),
        };

        serde_json::to_vec(&wire).map_err(|e| CodecError::InvalidJson(e.to_string()))
    }

    fn decode_stream_event(
        &self,
        _event_name: Option<&str>,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, CodecError> {
        let text = std::str::from_utf8(data).map_err(|_| CodecError::InvalidUtf8)?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }

        let wire: OllamaResponse =
            serde_json::from_str(trimmed).map_err(|e| CodecError::InvalidJson(e.to_string()))?;
        let mut events = Vec::new();

        if !wire.done
            && wire.message.is_none()
            && wire.prompt_eval_count.is_none()
            && wire.eval_count.is_none()
            && (wire.model.is_some() || wire.created_at.is_some() || wire.id.is_some())
        {
            events.push(StreamEvent::MessageStart {
                id: wire.id.or(wire.created_at).unwrap_or_default(),
                model: wire.model.unwrap_or_default(),
            });
            return Ok(events);
        }

        let mut has_tool_use = false;

        if let Some(msg) = wire.message {
            if let Some(thinking) = msg.thinking
                && !thinking.is_empty()
            {
                events.push(StreamEvent::ThinkingDelta {
                    text: thinking,
                    signature: None,
                });
            }

            if !msg.content.is_empty() {
                events.push(StreamEvent::TextDelta { text: msg.content });
            }

            for (idx, tc) in msg.tool_calls.into_iter().enumerate() {
                has_tool_use = true;
                if tc.function.name.is_empty() && tc.id.is_none() {
                    if let Some(args) = tc.function.arguments {
                        events.push(StreamEvent::ToolCallDelta {
                            index: idx,
                            arguments_delta: decode_arguments_delta(&args),
                        });
                    }
                } else {
                    let id = tc
                        .id
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| tc.function.name.clone());
                    events.push(StreamEvent::ToolCallStart {
                        index: idx,
                        id,
                        name: tc.function.name,
                    });
                    if let Some(args) = tc.function.arguments {
                        events.push(StreamEvent::ToolCallDelta {
                            index: idx,
                            arguments_delta: args.as_str().to_owned(),
                        });
                    }
                }
            }
        }

        if wire.prompt_eval_count.is_some() || wire.eval_count.is_some() {
            events.push(StreamEvent::Usage {
                usage: decode_usage(wire.prompt_eval_count, wire.eval_count),
            });
        }

        if wire.done {
            events.push(StreamEvent::Done {
                finish_reason: decode_finish_reason(wire.done_reason, has_tool_use),
            });
        }

        Ok(events)
    }

    fn encode_stream_event(
        &self,
        event: &StreamEvent,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
        let wire = match event {
            StreamEvent::MessageStart { id, model } => OllamaResponse {
                model: opt_non_empty(model),
                created_at: opt_non_empty(id),
                done: false,
                ..OllamaResponse::default()
            },
            StreamEvent::TextDelta { text } => OllamaResponse {
                message: Some(OllamaMessage {
                    role: String::from("assistant"),
                    content: text.clone(),
                    ..OllamaMessage::default()
                }),
                done: false,
                ..OllamaResponse::default()
            },
            StreamEvent::ThinkingDelta { text, .. } => OllamaResponse {
                message: Some(OllamaMessage {
                    role: String::from("assistant"),
                    thinking: Some(text.clone()),
                    ..OllamaMessage::default()
                }),
                done: false,
                ..OllamaResponse::default()
            },
            StreamEvent::ToolCallStart { index: _, id, name } => OllamaResponse {
                message: Some(OllamaMessage {
                    role: String::from("assistant"),
                    tool_calls: vec![OllamaToolCall {
                        id: opt_non_empty(id),
                        function: OllamaFunctionCall {
                            name: name.clone(),
                            arguments: None,
                        },
                    }],
                    ..OllamaMessage::default()
                }),
                done: false,
                ..OllamaResponse::default()
            },
            StreamEvent::ToolCallDelta {
                index: _,
                arguments_delta,
            } => OllamaResponse {
                message: Some(OllamaMessage {
                    role: String::from("assistant"),
                    tool_calls: vec![OllamaToolCall {
                        id: None,
                        function: OllamaFunctionCall {
                            name: String::new(),
                            arguments: Some(encode_arguments_delta(arguments_delta)?),
                        },
                    }],
                    ..OllamaMessage::default()
                }),
                done: false,
                ..OllamaResponse::default()
            },
            StreamEvent::Usage { usage } => OllamaResponse {
                done: false,
                prompt_eval_count: Some(usage.prompt_tokens),
                eval_count: Some(usage.completion_tokens),
                ..OllamaResponse::default()
            },
            StreamEvent::Done { finish_reason } => OllamaResponse {
                done: true,
                done_reason: Some(encode_finish_reason(finish_reason)),
                ..OllamaResponse::default()
            },
        };

        let json =
            serde_json::to_string(&wire).map_err(|e| CodecError::InvalidJson(e.to_string()))?;
        Ok(vec![(None, json)])
    }
}

#[cfg(test)]
mod tests {
    use super::OllamaCodec;
    use kairem_ir::{
        CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason,
        Message, ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
    };
    use kairem_sse::{SseDecoder, encode_sse_event};

    #[test]
    fn request_round_trip_preserves_system_thinking_tool_call_id_and_raw_schema() {
        let codec = OllamaCodec;
        assert_eq!(codec.dialect(), Dialect::Ollama);

        let raw_schema = r#"{"type":"object","properties":{"city":{"type":"string"}},"x_ollama":{"strict":true}}"#;
        let raw_args = r#"{"city":"Hanoi","units":"metric"}"#;

        let req = CanonicalRequest {
            model: String::from("qwen3:14b"),
            system: Some(String::from("Be concise.")),
            messages: vec![
                Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: String::from("Weather in Hanoi?"),
                    }],
                },
                Message {
                    role: Role::Assistant,
                    content: vec![
                        ContentBlock::Thinking {
                            text: String::from("Should call weather tool"),
                            signature: None,
                        },
                        ContentBlock::ToolUse {
                            id: String::from("call_ol_1"),
                            name: String::from("get_weather"),
                            input: RawJson::from_json_str(raw_args).expect("args"),
                        },
                    ],
                },
                Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        tool_call_id: String::from("call_ol_1"),
                        content: String::from("28C"),
                        is_error: false,
                    }],
                },
            ],
            tools: vec![ToolDef {
                name: String::from("get_weather"),
                description: Some(String::from("Fetch weather")),
                input_schema: RawJson::from_json_str(raw_schema).expect("schema"),
            }],
            max_tokens: Some(512),
            temperature: Some(0.5),
            stream: true,
        };

        let wire = codec.encode_request(&req).expect("encode request");
        let wire_str = std::str::from_utf8(&wire).expect("utf8");
        assert!(wire_str.contains(raw_schema));
        assert!(wire_str.contains(raw_args));
        assert!(wire_str.contains(r#""role":"system""#));
        assert!(wire_str.contains(r#""num_predict":512"#));
        assert!(wire_str.contains(r#""tool_name":"get_weather""#));

        let decoded = codec.decode_request(&wire).expect("decode request");
        assert_eq!(decoded, req);
    }

    #[test]
    fn decode_request_extracts_leading_system_and_handles_tool_name_fallback() {
        let codec = OllamaCodec;
        let payload = br#"{
            "model": "llama3.3",
            "options": {"num_predict": -1, "temperature": 0.0},
            "messages": [
                {"role": "system", "content": "Rule 1."},
                {"role": "system", "content": "Rule 2."},
                {"role": "user", "content": "Ping"},
                {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "ping", "arguments": {"n": 1}}}]},
                {"role": "tool", "tool_name": "ping", "content": "pong"}
            ],
            "tools": [{"type": "function", "function": {"name": "ping"}}]
        }"#;

        let req = codec.decode_request(payload).expect("decode");
        assert_eq!(req.system.as_deref(), Some("Rule 1.\nRule 2."));
        assert_eq!(req.max_tokens, None);
        assert_eq!(req.temperature, Some(0.0));
        assert!(!req.stream);
        assert_eq!(req.tools[0].input_schema.as_str(), "{}");
        assert_eq!(
            req.messages[1].content[0],
            ContentBlock::ToolUse {
                id: String::from("ping"),
                name: String::from("ping"),
                input: RawJson::from_json_str(r#"{"n": 1}"#).expect("args"),
            }
        );
        assert_eq!(
            req.messages[2].content[0],
            ContentBlock::ToolResult {
                tool_call_id: String::from("ping"),
                content: String::from("pong"),
                is_error: false,
            }
        );
    }

    #[test]
    fn response_round_trip_and_tool_calls_finish_reason_normalization() {
        let codec = OllamaCodec;
        let wire_resp = br#"{
            "model": "qwen3:14b",
            "created_at": "2026-01-01T00:00:00Z",
            "message": {
                "role": "assistant",
                "content": "",
                "thinking": "Need weather lookup",
                "tool_calls": [
                    {"id": "tc_1", "function": {"name": "get_weather", "arguments": {"city": "Hanoi"}}}
                ]
            },
            "done": true,
            "done_reason": "stop",
            "prompt_eval_count": 21,
            "eval_count": 9
        }"#;

        let decoded = codec.decode_response(wire_resp).expect("decode");
        assert_eq!(decoded.id, "2026-01-01T00:00:00Z");
        assert_eq!(decoded.model, "qwen3:14b");
        assert_eq!(decoded.finish_reason, FinishReason::ToolCalls);
        assert_eq!(
            decoded.usage,
            Usage {
                prompt_tokens: 21,
                completion_tokens: 9,
                total_tokens: 30,
                reasoning_tokens: None,
                cache_read_tokens: None,
            }
        );

        let reencoded = codec.encode_response(&decoded).expect("reencode");
        let round_tripped = codec.decode_response(&reencoded).expect("round-trip");
        assert_eq!(round_tripped, decoded);

        for (wire_reason, expected) in [
            ("stop", FinishReason::Stop),
            ("length", FinishReason::Length),
            ("content_filter", FinishReason::ContentFilter),
            ("load", FinishReason::Other(String::from("load"))),
        ] {
            let body = format!(
                r#"{{"model":"llama3","message":{{"role":"assistant","content":"hi"}},"done":true,"done_reason":"{wire_reason}"}}"#
            );
            let resp = codec.decode_response(body.as_bytes()).expect("decode");
            assert_eq!(resp.id, "ollama-llama3");
            assert_eq!(resp.finish_reason, expected);
        }
    }

    #[test]
    fn streaming_round_trip_one_byte_sse_decoder_and_multibyte_utf8() {
        let codec = OllamaCodec;
        let expected_events = vec![
            StreamEvent::MessageStart {
                id: String::from("2026-01-01T00:00:00Z"),
                model: String::from("qwen3:14b"),
            },
            StreamEvent::ThinkingDelta {
                text: String::from("Đang suy nghĩ 🌊"),
                signature: None,
            },
            StreamEvent::TextDelta {
                text: String::from("Xin chào 中文 🌊"),
            },
            StreamEvent::ToolCallStart {
                index: 0,
                id: String::from("call_1"),
                name: String::from("get_weather"),
            },
            StreamEvent::ToolCallDelta {
                index: 0,
                arguments_delta: String::from(r#"{"city":"Hà Nội"}"#),
            },
            StreamEvent::ToolCallDelta {
                index: 0,
                arguments_delta: String::from(r#"{"partial":"#),
            },
            StreamEvent::Usage {
                usage: Usage {
                    prompt_tokens: 14,
                    completion_tokens: 6,
                    total_tokens: 20,
                    reasoning_tokens: None,
                    cache_read_tokens: None,
                },
            },
            StreamEvent::Done {
                finish_reason: FinishReason::Stop,
            },
        ];

        let mut wire = Vec::new();
        for ev in &expected_events {
            let frames = codec.encode_stream_event(ev).expect("encode event");
            for (name, data) in frames {
                assert_eq!(name, None);
                wire.extend_from_slice(&encode_sse_event(name, &data).expect("encode sse"));
            }
        }

        let mut decoder = SseDecoder::new();
        let mut decoded_events = Vec::new();
        for byte in wire.chunks(1) {
            for frame in decoder.feed(byte).expect("feed byte") {
                decoded_events.extend(
                    codec
                        .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                        .expect("decode stream event"),
                );
            }
        }
        if let Some(frame) = decoder.finish().expect("finish") {
            decoded_events.extend(
                codec
                    .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                    .expect("decode trailing"),
            );
        }

        assert_eq!(decoded_events, expected_events);

        // Real Ollama final stream frame with tool_calls + usage + done: true.
        let final_frame = br#"{"model":"qwen3","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"lookup","arguments":{"q":"rust"}}}]},"done":true,"done_reason":"stop","prompt_eval_count":10,"eval_count":5}"#;
        let events = codec
            .decode_stream_event(None, final_frame)
            .expect("decode final frame");
        assert_eq!(
            events,
            vec![
                StreamEvent::ToolCallStart {
                    index: 0,
                    id: String::from("lookup"),
                    name: String::from("lookup"),
                },
                StreamEvent::ToolCallDelta {
                    index: 0,
                    arguments_delta: String::from(r#"{"q":"rust"}"#),
                },
                StreamEvent::Usage {
                    usage: Usage {
                        prompt_tokens: 10,
                        completion_tokens: 5,
                        total_tokens: 15,
                        reasoning_tokens: None,
                        cache_read_tokens: None,
                    },
                },
                StreamEvent::Done {
                    finish_reason: FinishReason::ToolCalls,
                },
            ]
        );
    }

    #[test]
    fn errors_on_invalid_utf8_json_missing_fields_and_unsupported_values() {
        let codec = OllamaCodec;
        assert_eq!(
            codec.decode_request(&[0xff]).expect_err("utf8"),
            CodecError::InvalidUtf8
        );
        assert_eq!(
            codec.decode_stream_event(None, &[0xfe]).expect_err("utf8"),
            CodecError::InvalidUtf8
        );
        assert!(matches!(
            codec.decode_request(b"{bad").expect_err("json"),
            CodecError::InvalidJson(_)
        ));
        assert_eq!(
            codec
                .decode_request(br#"{"messages":[]}"#)
                .expect_err("missing model"),
            CodecError::MissingField("model")
        );
        assert_eq!(
            codec
                .decode_request(br#"{"model":"llama3"}"#)
                .expect_err("missing messages"),
            CodecError::MissingField("messages")
        );
        assert_eq!(
            codec
                .decode_response(br#"{"model":"llama3"}"#)
                .expect_err("missing message"),
            CodecError::MissingField("message")
        );
        assert!(matches!(
            codec
                .decode_request(
                    br#"{"model":"llama3","messages":[{"role":"moderator","content":"x"}]}"#
                )
                .expect_err("unsupported role"),
            CodecError::UnsupportedFeature(_)
        ));
        assert!(matches!(
            codec
                .decode_request(
                    br#"{"model":"llama3","messages":[],"tools":[{"type":"code","function":{"name":"x"}}]}"#
                )
                .expect_err("unsupported tool type"),
            CodecError::UnsupportedFeature(_)
        ));

        let resp = CanonicalResponse {
            id: String::from("2026-01-01T00:00:00Z"),
            model: String::from("llama3"),
            message: Message {
                role: Role::Assistant,
                content: vec![ContentBlock::Text {
                    text: String::from("hello"),
                }],
            },
            finish_reason: FinishReason::Length,
            usage: Usage {
                prompt_tokens: 4,
                completion_tokens: 6,
                total_tokens: 10,
                reasoning_tokens: None,
                cache_read_tokens: None,
            },
        };
        let encoded = codec.encode_response(&resp).expect("encode");
        assert_eq!(codec.decode_response(&encoded).expect("decode"), resp);
    }
}
