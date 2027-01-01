//! Anthropic Messages API wire protocol codec for Canonical IR v1 (ADR-002, #120).

#![forbid(unsafe_code)]

use kairem_ir::{
    CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
};
use serde::{Deserialize, Serialize};

mod stream;
pub use stream::MessageStream;

const DEFAULT_MAX_TOKENS: u32 = 4096;

/// Bidirectional codec translating Anthropic Messages JSON/SSE to and from Canonical IR v1.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnthropicCodec;

impl ProtocolCodec for AnthropicCodec {
    fn dialect(&self) -> Dialect {
        Dialect::Anthropic
    }

    fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError> {
        let wire: AnthRequestDe = serde_json::from_slice(payload).map_err(json_err)?;
        let model = require_non_empty(wire.model, "model")?;
        let raw_messages = wire.messages.ok_or(CodecError::MissingField("messages"))?;

        let system = wire.system.map(extract_system).transpose()?;
        let messages = raw_messages
            .into_iter()
            .map(decode_message)
            .collect::<Result<Vec<_>, _>>()?;
        let tools = wire
            .tools
            .into_iter()
            .map(|t| ToolDef {
                name: t.name,
                description: t.description,
                input_schema: t.input_schema,
            })
            .collect();

        Ok(CanonicalRequest {
            model,
            system,
            messages,
            tools,
            max_tokens: wire.max_tokens,
            temperature: wire.temperature,
            stream: wire.stream,
        })
    }

    fn encode_request(&self, req: &CanonicalRequest) -> Result<Vec<u8>, CodecError> {
        let mut system_parts = Vec::new();
        if let Some(sys) = &req.system {
            system_parts.push(sys.clone());
        }

        let mut messages: Vec<AnthMessageSer> = Vec::with_capacity(req.messages.len());
        let mut last_was_tool = false;

        for msg in &req.messages {
            if msg.role == Role::System {
                for block in &msg.content {
                    if let ContentBlock::Text { text } = block {
                        system_parts.push(text.clone());
                    }
                }
                continue;
            }

            let blocks = msg
                .content
                .iter()
                .map(encode_content_block)
                .collect::<Vec<_>>();

            if msg.role == Role::Tool {
                if last_was_tool && let Some(prev) = messages.last_mut() {
                    prev.content.extend(blocks);
                    continue;
                }
                messages.push(AnthMessageSer {
                    role: "user",
                    content: blocks,
                });
                last_was_tool = true;
            } else {
                let role = match msg.role {
                    Role::User => "user",
                    Role::Assistant => "assistant",
                    Role::System | Role::Tool => unreachable!(),
                };
                messages.push(AnthMessageSer {
                    role,
                    content: blocks,
                });
                last_was_tool = false;
            }
        }

        let system = (!system_parts.is_empty()).then(|| system_parts.join("\n"));
        let tools = req
            .tools
            .iter()
            .map(|t| AnthToolSer {
                name: &t.name,
                description: t.description.as_deref(),
                input_schema: &t.input_schema,
            })
            .collect::<Vec<_>>();

        let wire = AnthRequestSer {
            model: &req.model,
            system: system.as_deref(),
            messages,
            tools: (!tools.is_empty()).then_some(tools),
            max_tokens: req.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS),
            temperature: req.temperature,
            stream: req.stream.then_some(true),
        };
        serde_json::to_vec(&wire).map_err(json_err)
    }

    fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError> {
        let wire: AnthResponseDe = serde_json::from_slice(payload).map_err(json_err)?;
        let id = require_non_empty(wire.id, "id")?;
        let model = require_non_empty(wire.model, "model")?;
        let raw_content = wire.content.ok_or(CodecError::MissingField("content"))?;

        let role = match wire.role.as_deref().unwrap_or("assistant") {
            "assistant" => Role::Assistant,
            "user" => Role::User,
            other => return Err(CodecError::UnsupportedFeature(format!("role: {other}"))),
        };
        let content = raw_content
            .into_iter()
            .map(decode_content_block)
            .collect::<Result<Vec<_>, _>>()?;
        let finish_reason = wire
            .stop_reason
            .as_deref()
            .map_or(FinishReason::Stop, decode_stop_reason);
        let usage = wire
            .usage
            .map_or_else(Usage::default, AnthUsage::into_canonical);

        Ok(CanonicalResponse {
            id,
            model,
            message: Message { role, content },
            finish_reason,
            usage,
        })
    }

    fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError> {
        let content = resp
            .message
            .content
            .iter()
            .map(encode_content_block)
            .collect();
        let wire = AnthResponseSer {
            id: &resp.id,
            kind: "message",
            role: "assistant",
            model: &resp.model,
            content,
            stop_reason: encode_stop_reason(&resp.finish_reason),
            usage: AnthUsage::from_canonical(resp.usage),
        };
        serde_json::to_vec(&wire).map_err(json_err)
    }

    fn decode_stream_event(
        &self,
        event_name: Option<&str>,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, CodecError> {
        let text = std::str::from_utf8(data).map_err(|_| CodecError::InvalidUtf8)?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }

        let detected_kind = match event_name {
            Some(name) => name.to_owned(),
            None => {
                let envelope: AnthStreamTypeProbe =
                    serde_json::from_str(trimmed).map_err(json_err)?;
                envelope.kind.ok_or(CodecError::MissingField("type"))?
            }
        };

        match detected_kind.as_str() {
            "ping" | "content_block_stop" | "message_stop" => {
                RawJson::from_json_str(trimmed).map_err(json_err)?;
                Ok(Vec::new())
            }
            "message_start" => {
                let ev: AnthMessageStartDe = serde_json::from_str(trimmed).map_err(json_err)?;
                let mut out = vec![StreamEvent::MessageStart {
                    id: ev.message.id,
                    model: ev.message.model,
                }];
                if let Some(usage) = ev.message.usage {
                    out.push(StreamEvent::Usage {
                        usage: usage.into_canonical(),
                    });
                }
                Ok(out)
            }
            "content_block_start" => {
                let ev: AnthContentBlockStartDe =
                    serde_json::from_str(trimmed).map_err(json_err)?;
                let mut out = Vec::new();
                match ev.content_block {
                    AnthStreamStartBlockDe::ToolUse { id, name } => {
                        out.push(StreamEvent::ToolCallStart {
                            index: ev.index,
                            id,
                            name,
                        });
                    }
                    AnthStreamStartBlockDe::Text { text } => {
                        if !text.is_empty() {
                            out.push(StreamEvent::TextDelta { text });
                        }
                    }
                    AnthStreamStartBlockDe::Thinking {
                        thinking,
                        signature,
                    } => {
                        if !thinking.is_empty() || signature.is_some() {
                            out.push(StreamEvent::ThinkingDelta {
                                text: thinking,
                                signature,
                            });
                        }
                    }
                }
                Ok(out)
            }
            "content_block_delta" => {
                let ev: AnthContentBlockDeltaDe =
                    serde_json::from_str(trimmed).map_err(json_err)?;
                let event = match ev.delta {
                    AnthStreamDeltaDe::Text { text } => StreamEvent::TextDelta { text },
                    AnthStreamDeltaDe::Thinking { thinking } => StreamEvent::ThinkingDelta {
                        text: thinking,
                        signature: None,
                    },
                    AnthStreamDeltaDe::Signature { signature } => StreamEvent::ThinkingDelta {
                        text: String::new(),
                        signature: Some(signature),
                    },
                    AnthStreamDeltaDe::InputJson { partial_json } => StreamEvent::ToolCallDelta {
                        index: ev.index,
                        arguments_delta: partial_json,
                    },
                };
                Ok(vec![event])
            }
            "message_delta" => {
                let ev: AnthMessageDeltaDe = serde_json::from_str(trimmed).map_err(json_err)?;
                let mut out = Vec::new();
                if let Some(usage) = ev.usage {
                    out.push(StreamEvent::Usage {
                        usage: usage.into_canonical(),
                    });
                }
                if let Some(reason) = ev.delta.stop_reason {
                    out.push(StreamEvent::Done {
                        finish_reason: decode_stop_reason(&reason),
                    });
                }
                Ok(out)
            }
            other => Err(CodecError::UnsupportedFeature(format!(
                "stream event: {other}"
            ))),
        }
    }

    fn encode_stream_event(
        &self,
        event: &StreamEvent,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
        Self::encode_at(event, None, None)
    }
}

impl AnthropicCodec {
    /// Returns `true` when an SSE frame is the terminal Anthropic `message_stop` event.
    #[must_use]
    pub fn is_terminal_frame(event_name: Option<&str>, data: &[u8]) -> bool {
        if event_name == Some("message_stop") {
            return true;
        }
        if event_name.is_some() {
            return false;
        }
        let Ok(text) = std::str::from_utf8(data) else {
            return false;
        };
        serde_json::from_str::<AnthStreamTypeProbe>(text.trim())
            .ok()
            .and_then(|probe| probe.kind)
            .is_some_and(|kind| kind == "message_stop")
    }

    fn encode_at(
        event: &StreamEvent,
        block_index: Option<usize>,
        start_usage: Option<Usage>,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
        match event {
            StreamEvent::MessageStart { id, model } => {
                let payload = AnthMessageStartSer {
                    kind: "message_start",
                    message: AnthMessageStartBodySer {
                        id,
                        kind: "message",
                        role: "assistant",
                        model,
                        content: [],
                        usage: start_usage.map(AnthUsage::from_canonical),
                    },
                };
                Ok(vec![(
                    Some("message_start"),
                    serde_json::to_string(&payload).map_err(json_err)?,
                )])
            }
            StreamEvent::TextDelta { text } => {
                let payload = AnthContentBlockDeltaSer {
                    kind: "content_block_delta",
                    index: block_index.unwrap_or_default(),
                    delta: AnthStreamDeltaSer::Text { text },
                };
                Ok(vec![(
                    Some("content_block_delta"),
                    serde_json::to_string(&payload).map_err(json_err)?,
                )])
            }
            StreamEvent::ThinkingDelta { text, signature } => {
                let mut out = Vec::with_capacity(2);
                if !text.is_empty() || signature.is_none() {
                    let payload = AnthContentBlockDeltaSer {
                        kind: "content_block_delta",
                        index: block_index.unwrap_or_default(),
                        delta: AnthStreamDeltaSer::Thinking { thinking: text },
                    };
                    out.push((
                        Some("content_block_delta"),
                        serde_json::to_string(&payload).map_err(json_err)?,
                    ));
                }
                if let Some(sig) = signature {
                    let payload = AnthContentBlockDeltaSer {
                        kind: "content_block_delta",
                        index: block_index.unwrap_or_default(),
                        delta: AnthStreamDeltaSer::Signature { signature: sig },
                    };
                    out.push((
                        Some("content_block_delta"),
                        serde_json::to_string(&payload).map_err(json_err)?,
                    ));
                }
                Ok(out)
            }
            StreamEvent::ToolCallStart { index, id, name } => {
                let payload = AnthContentBlockStartSer {
                    kind: "content_block_start",
                    index: block_index.unwrap_or(*index),
                    content_block: AnthStreamStartToolUseSer {
                        kind: "tool_use",
                        id,
                        name,
                        input: EmptyObject {},
                    },
                };
                Ok(vec![(
                    Some("content_block_start"),
                    serde_json::to_string(&payload).map_err(json_err)?,
                )])
            }
            StreamEvent::ToolCallDelta {
                index,
                arguments_delta,
            } => {
                let payload = AnthContentBlockDeltaSer {
                    kind: "content_block_delta",
                    index: block_index.unwrap_or(*index),
                    delta: AnthStreamDeltaSer::InputJson {
                        partial_json: arguments_delta,
                    },
                };
                Ok(vec![(
                    Some("content_block_delta"),
                    serde_json::to_string(&payload).map_err(json_err)?,
                )])
            }
            StreamEvent::Usage { usage } => {
                let payload = AnthMessageDeltaSer {
                    kind: "message_delta",
                    delta: AnthMessageDeltaBodySer { stop_reason: None },
                    usage: Some(AnthUsage::from_canonical(*usage)),
                };
                Ok(vec![(
                    Some("message_delta"),
                    serde_json::to_string(&payload).map_err(json_err)?,
                )])
            }
            StreamEvent::Done { finish_reason } => {
                let payload = AnthMessageDeltaSer {
                    kind: "message_delta",
                    delta: AnthMessageDeltaBodySer {
                        stop_reason: Some(encode_stop_reason(finish_reason)),
                    },
                    usage: None,
                };
                Ok(vec![(
                    Some("message_delta"),
                    serde_json::to_string(&payload).map_err(json_err)?,
                )])
            }
        }
    }
}

fn json_err(err: serde_json::Error) -> CodecError {
    CodecError::InvalidJson(err.to_string())
}

fn require_non_empty(value: Option<String>, field: &'static str) -> Result<String, CodecError> {
    match value {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(CodecError::MissingField(field)),
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn extract_system(sys: AnthSystemDe) -> Result<String, CodecError> {
    match sys {
        AnthSystemDe::Text(s) => Ok(s),
        AnthSystemDe::Blocks(blocks) => {
            let mut parts = Vec::with_capacity(blocks.len());
            for block in blocks {
                if block.kind != "text" {
                    return Err(CodecError::UnsupportedFeature(format!(
                        "system block type: {}",
                        block.kind
                    )));
                }
                parts.push(block.text);
            }
            Ok(parts.join("\n"))
        }
    }
}

fn decode_message(msg: AnthMessageDe) -> Result<Message, CodecError> {
    let raw = msg.content.as_str().trim();
    let blocks = if raw.starts_with('"') {
        let text: String = serde_json::from_str(raw).map_err(json_err)?;
        vec![ContentBlock::Text { text }]
    } else if raw.starts_with('[') {
        let parsed: Vec<AnthContentBlockDe> = serde_json::from_str(raw).map_err(json_err)?;
        parsed
            .into_iter()
            .map(decode_content_block)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        return Err(CodecError::InvalidJson(String::from(
            "message content must be a string or array of content blocks",
        )));
    };

    let role = match msg.role.as_str() {
        "user" => {
            if !blocks.is_empty()
                && blocks
                    .iter()
                    .all(|b| matches!(b, ContentBlock::ToolResult { .. }))
            {
                Role::Tool
            } else {
                Role::User
            }
        }
        "assistant" => Role::Assistant,
        other => return Err(CodecError::UnsupportedFeature(format!("role: {other}"))),
    };

    Ok(Message {
        role,
        content: blocks,
    })
}

fn decode_content_block(block: AnthContentBlockDe) -> Result<ContentBlock, CodecError> {
    match block.kind.as_str() {
        "text" => Ok(ContentBlock::Text {
            text: block.text.ok_or(CodecError::MissingField("text"))?,
        }),
        "thinking" => Ok(ContentBlock::Thinking {
            text: block.thinking.ok_or(CodecError::MissingField("thinking"))?,
            signature: block.signature,
        }),
        "tool_use" => Ok(ContentBlock::ToolUse {
            id: require_non_empty(block.id, "id")?,
            name: require_non_empty(block.name, "name")?,
            input: block.input.ok_or(CodecError::MissingField("input"))?,
        }),
        "tool_result" => {
            let tool_call_id = require_non_empty(block.tool_use_id, "tool_use_id")?;
            let text = match block.content {
                None => String::new(),
                Some(AnthToolResultContentDe::Text(s)) => s,
                Some(AnthToolResultContentDe::Blocks(parts)) => {
                    let mut texts = Vec::with_capacity(parts.len());
                    for part in parts {
                        if part.kind != "text" {
                            return Err(CodecError::UnsupportedFeature(format!(
                                "tool_result block type: {}",
                                part.kind
                            )));
                        }
                        texts.push(part.text);
                    }
                    texts.join("\n")
                }
            };
            Ok(ContentBlock::ToolResult {
                tool_call_id,
                content: text,
                is_error: block.is_error,
            })
        }
        other => Err(CodecError::UnsupportedFeature(format!(
            "content block type: {other}"
        ))),
    }
}

fn encode_content_block(block: &ContentBlock) -> AnthContentBlockSer<'_> {
    match block {
        ContentBlock::Text { text } => AnthContentBlockSer::Text { text },
        ContentBlock::Thinking { text, signature } => AnthContentBlockSer::Thinking {
            thinking: text,
            signature: signature.as_deref(),
        },
        ContentBlock::ToolUse { id, name, input } => {
            AnthContentBlockSer::ToolUse { id, name, input }
        }
        ContentBlock::ToolResult {
            tool_call_id,
            content,
            is_error,
        } => AnthContentBlockSer::ToolResult {
            tool_use_id: tool_call_id,
            content,
            is_error: *is_error,
        },
    }
}

fn decode_stop_reason(reason: &str) -> FinishReason {
    match reason {
        "end_turn" | "stop_sequence" => FinishReason::Stop,
        "max_tokens" => FinishReason::Length,
        "tool_use" => FinishReason::ToolCalls,
        "refusal" => FinishReason::ContentFilter,
        other => FinishReason::Other(other.to_owned()),
    }
}

fn encode_stop_reason(reason: &FinishReason) -> &str {
    match reason {
        FinishReason::Stop => "end_turn",
        FinishReason::Length => "max_tokens",
        FinishReason::ToolCalls => "tool_use",
        FinishReason::ContentFilter => "refusal",
        FinishReason::Other(s) => s.as_str(),
    }
}

#[derive(Deserialize)]
struct AnthRequestDe {
    model: Option<String>,
    #[serde(default)]
    system: Option<AnthSystemDe>,
    messages: Option<Vec<AnthMessageDe>>,
    #[serde(default)]
    tools: Vec<AnthToolDe>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    stream: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AnthSystemDe {
    Text(String),
    Blocks(Vec<AnthTextBlockDe>),
}

#[derive(Deserialize)]
struct AnthTextBlockDe {
    #[serde(rename = "type")]
    kind: String,
    text: String,
}

#[derive(Serialize)]
struct AnthRequestSer<'a> {
    model: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<&'a str>,
    messages: Vec<AnthMessageSer<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<AnthToolSer<'a>>>,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
}

#[derive(Deserialize)]
struct AnthMessageDe {
    role: String,
    content: RawJson,
}

#[derive(Deserialize)]
struct AnthContentBlockDe {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    thinking: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    input: Option<RawJson>,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    content: Option<AnthToolResultContentDe>,
    #[serde(default)]
    is_error: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AnthToolResultContentDe {
    Text(String),
    Blocks(Vec<AnthTextBlockDe>),
}

#[derive(Serialize)]
struct AnthMessageSer<'a> {
    role: &'static str,
    content: Vec<AnthContentBlockSer<'a>>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnthContentBlockSer<'a> {
    Text {
        text: &'a str,
    },
    Thinking {
        thinking: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<&'a str>,
    },
    ToolUse {
        id: &'a str,
        name: &'a str,
        input: &'a RawJson,
    },
    ToolResult {
        tool_use_id: &'a str,
        content: &'a str,
        #[serde(skip_serializing_if = "is_false")]
        is_error: bool,
    },
}

#[derive(Deserialize)]
struct AnthToolDe {
    name: String,
    #[serde(default)]
    description: Option<String>,
    input_schema: RawJson,
}

#[derive(Serialize)]
struct AnthToolSer<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    input_schema: &'a RawJson,
}

#[derive(Deserialize)]
struct AnthResponseDe {
    id: Option<String>,
    model: Option<String>,
    #[serde(default)]
    role: Option<String>,
    content: Option<Vec<AnthContentBlockDe>>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    usage: Option<AnthUsage>,
}

#[derive(Serialize)]
struct AnthResponseSer<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    role: &'static str,
    model: &'a str,
    content: Vec<AnthContentBlockSer<'a>>,
    stop_reason: &'a str,
    usage: AnthUsage,
}

#[derive(Default, Deserialize, Serialize)]
struct AnthUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cache_read_input_tokens: Option<u64>,
}

impl AnthUsage {
    fn into_canonical(self) -> Usage {
        Usage {
            prompt_tokens: self.input_tokens,
            completion_tokens: self.output_tokens,
            total_tokens: self.input_tokens.saturating_add(self.output_tokens),
            reasoning_tokens: None,
            cache_read_tokens: self.cache_read_input_tokens,
        }
    }

    fn from_canonical(usage: Usage) -> Self {
        Self {
            input_tokens: usage.prompt_tokens,
            output_tokens: usage.completion_tokens,
            cache_read_input_tokens: usage.cache_read_tokens,
        }
    }
}

#[derive(Deserialize)]
struct AnthStreamTypeProbe {
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
struct AnthMessageStartDe {
    message: AnthMessageStartBodyDe,
}

#[derive(Deserialize)]
struct AnthMessageStartBodyDe {
    id: String,
    model: String,
    #[serde(default)]
    usage: Option<AnthUsage>,
}

#[derive(Deserialize)]
struct AnthContentBlockStartDe {
    index: usize,
    content_block: AnthStreamStartBlockDe,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnthStreamStartBlockDe {
    Text {
        #[serde(default)]
        text: String,
    },
    Thinking {
        #[serde(default)]
        thinking: String,
        #[serde(default)]
        signature: Option<String>,
    },
    ToolUse {
        id: String,
        name: String,
    },
}

#[derive(Deserialize)]
struct AnthContentBlockDeltaDe {
    index: usize,
    delta: AnthStreamDeltaDe,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum AnthStreamDeltaDe {
    #[serde(rename = "text_delta")]
    Text { text: String },
    #[serde(rename = "thinking_delta")]
    Thinking { thinking: String },
    #[serde(rename = "signature_delta")]
    Signature { signature: String },
    #[serde(rename = "input_json_delta")]
    InputJson { partial_json: String },
}

#[derive(Deserialize)]
struct AnthMessageDeltaDe {
    #[serde(default)]
    delta: AnthMessageDeltaBodyDe,
    #[serde(default)]
    usage: Option<AnthUsage>,
}

#[derive(Default, Deserialize)]
struct AnthMessageDeltaBodyDe {
    #[serde(default)]
    stop_reason: Option<String>,
}

#[derive(Serialize)]
struct AnthMessageStartSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    message: AnthMessageStartBodySer<'a>,
}

#[derive(Serialize)]
struct AnthMessageStartBodySer<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    role: &'static str,
    model: &'a str,
    content: [(); 0],
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<AnthUsage>,
}

#[derive(Serialize)]
struct AnthContentBlockStartSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    index: usize,
    content_block: AnthStreamStartToolUseSer<'a>,
}

#[derive(Serialize)]
struct AnthStreamStartToolUseSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: &'a str,
    name: &'a str,
    input: EmptyObject,
}

#[derive(Serialize)]
struct EmptyObject {}

#[derive(Serialize)]
struct AnthContentBlockDeltaSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    index: usize,
    delta: AnthStreamDeltaSer<'a>,
}

#[derive(Serialize)]
#[serde(tag = "type")]
enum AnthStreamDeltaSer<'a> {
    #[serde(rename = "text_delta")]
    Text { text: &'a str },
    #[serde(rename = "thinking_delta")]
    Thinking { thinking: &'a str },
    #[serde(rename = "signature_delta")]
    Signature { signature: &'a str },
    #[serde(rename = "input_json_delta")]
    InputJson { partial_json: &'a str },
}

#[derive(Serialize)]
struct AnthMessageDeltaSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    delta: AnthMessageDeltaBodySer<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<AnthUsage>,
}

#[derive(Serialize)]
struct AnthMessageDeltaBodySer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_reason: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::AnthropicCodec;
    use kairem_ir::{
        CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason,
        Message, ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
    };
    use kairem_sse::{SseDecoder, encode_sse_event};

    #[test]
    fn request_round_trip_preserves_thinking_signature_tool_result_and_raw_schema() {
        let codec = AnthropicCodec;
        assert_eq!(codec.dialect(), Dialect::Anthropic);

        let schema = r#"{"type":"object","properties":{"city":{"type":"string"}},"additionalProperties":false}"#;
        let tool_input = r#"{"city":"Hanoi","units":"metric"}"#;
        let payload = format!(
            r#"{{
                "model": "claude-sonnet-4-5",
                "system": "Be concise.",
                "max_tokens": 1024,
                "temperature": 0.5,
                "stream": true,
                "messages": [
                    {{"role": "user", "content": "Weather in Hanoi?"}},
                    {{
                        "role": "assistant",
                        "content": [
                            {{"type": "thinking", "thinking": "Call weather tool.", "signature": "sig_xyz_99"}},
                            {{"type": "tool_use", "id": "toolu_01", "name": "get_weather", "input": {tool_input}}}
                        ]
                    }},
                    {{
                        "role": "user",
                        "content": [
                            {{"type": "tool_result", "tool_use_id": "toolu_01", "content": "28C sunny", "is_error": false}}
                        ]
                    }}
                ],
                "tools": [{{
                    "name": "get_weather",
                    "description": "Fetch weather",
                    "input_schema": {schema}
                }}]
            }}"#
        );

        let canonical = codec
            .decode_request(payload.as_bytes())
            .expect("decode request");
        assert_eq!(canonical.model, "claude-sonnet-4-5");
        assert_eq!(canonical.system.as_deref(), Some("Be concise."));
        assert_eq!(canonical.max_tokens, Some(1024));
        assert_eq!(canonical.temperature, Some(0.5));
        assert!(canonical.stream);
        assert_eq!(canonical.tools.len(), 1);
        assert_eq!(canonical.tools[0].input_schema.as_str(), schema);
        assert_eq!(canonical.messages[0].role, Role::User);
        assert_eq!(
            canonical.messages[1],
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::Thinking {
                        text: String::from("Call weather tool."),
                        signature: Some(String::from("sig_xyz_99")),
                    },
                    ContentBlock::ToolUse {
                        id: String::from("toolu_01"),
                        name: String::from("get_weather"),
                        input: RawJson::from_json_str(tool_input).expect("valid json"),
                    },
                ],
            }
        );
        assert_eq!(
            canonical.messages[2],
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    tool_call_id: String::from("toolu_01"),
                    content: String::from("28C sunny"),
                    is_error: false,
                }],
            }
        );

        let encoded = codec.encode_request(&canonical).expect("encode request");
        let encoded_str = std::str::from_utf8(&encoded).expect("utf-8");
        assert!(
            encoded_str.contains(schema),
            "input_schema preserved verbatim"
        );
        assert!(
            encoded_str.contains(tool_input),
            "tool input preserved verbatim"
        );
        assert!(encoded_str.contains(r#""tool_use_id":"toolu_01""#));

        let round_tripped = codec.decode_request(&encoded).expect("re-decode request");
        assert_eq!(round_tripped, canonical);
    }

    #[test]
    fn encode_request_defaults_max_tokens_and_merges_consecutive_tool_messages() {
        let codec = AnthropicCodec;
        let req = CanonicalRequest {
            model: String::from("claude-sonnet-4-5"),
            system: None,
            messages: vec![
                Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: String::from("Run two tools"),
                    }],
                },
                Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        tool_call_id: String::from("call_1"),
                        content: String::from("one"),
                        is_error: false,
                    }],
                },
                Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        tool_call_id: String::from("call_2"),
                        content: String::from("err"),
                        is_error: true,
                    }],
                },
            ],
            tools: vec![ToolDef {
                name: String::from("t1"),
                description: None,
                input_schema: RawJson::from_json_str(r#"{"type":"object"}"#).expect("schema"),
            }],
            max_tokens: None,
            temperature: None,
            stream: false,
        };

        let encoded = codec.encode_request(&req).expect("encode");
        let decoded = codec.decode_request(&encoded).expect("decode");
        assert_eq!(decoded.max_tokens, Some(4096));
        assert_eq!(decoded.messages.len(), 2);
        assert_eq!(decoded.messages[1].role, Role::Tool);
        assert_eq!(decoded.messages[1].content.len(), 2);
        assert_eq!(
            decoded.messages[1].content[1],
            ContentBlock::ToolResult {
                tool_call_id: String::from("call_2"),
                content: String::from("err"),
                is_error: true,
            }
        );
    }

    #[test]
    fn response_round_trip_covers_stop_reasons_thinking_signature_and_usage() {
        let codec = AnthropicCodec;
        let cases = [
            ("end_turn", FinishReason::Stop, "end_turn"),
            ("stop_sequence", FinishReason::Stop, "end_turn"),
            ("max_tokens", FinishReason::Length, "max_tokens"),
            ("tool_use", FinishReason::ToolCalls, "tool_use"),
            ("refusal", FinishReason::ContentFilter, "refusal"),
            (
                "pause_turn",
                FinishReason::Other(String::from("pause_turn")),
                "pause_turn",
            ),
        ];

        for (wire_reason, expected_reason, reencoded_reason) in cases {
            let wire = format!(
                r#"{{
                    "id": "msg_01ABC",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4-5",
                    "content": [
                        {{"type": "thinking", "thinking": "Reasoning step", "signature": "sig_123"}},
                        {{"type": "text", "text": "Answer"}},
                        {{"type": "tool_use", "id": "toolu_9", "name": "ping", "input": {{"host":"local"}}}}
                    ],
                    "stop_reason": "{wire_reason}",
                    "usage": {{
                        "input_tokens": 120,
                        "output_tokens": 35,
                        "cache_read_input_tokens": 80
                    }}
                }}"#
            );

            let resp = codec
                .decode_response(wire.as_bytes())
                .expect("decode response");
            assert_eq!(resp.id, "msg_01ABC");
            assert_eq!(resp.model, "claude-sonnet-4-5");
            assert_eq!(resp.finish_reason, expected_reason);
            assert_eq!(
                resp.usage,
                Usage {
                    prompt_tokens: 120,
                    completion_tokens: 35,
                    total_tokens: 155,
                    reasoning_tokens: None,
                    cache_read_tokens: Some(80),
                }
            );

            let encoded = codec.encode_response(&resp).expect("encode response");
            let encoded_str = std::str::from_utf8(&encoded).expect("utf-8");
            assert!(encoded_str.contains(&format!(r#""stop_reason":"{reencoded_reason}""#)));

            let back: CanonicalResponse =
                codec.decode_response(&encoded).expect("re-decode response");
            assert_eq!(back, resp);
        }
    }

    #[test]
    fn streaming_round_trip_through_one_byte_sse_decoder_preserves_named_events_and_signatures() {
        let codec = AnthropicCodec;
        let input_events = vec![
            StreamEvent::MessageStart {
                id: String::from("msg_stream_1"),
                model: String::from("claude-sonnet-4-5"),
            },
            StreamEvent::ThinkingDelta {
                text: String::from("Suy nghĩ 中文 🌊"),
                signature: None,
            },
            StreamEvent::ThinkingDelta {
                text: String::new(),
                signature: Some(String::from("sig_delta_777")),
            },
            StreamEvent::TextDelta {
                text: String::from("Xin chào 🌊"),
            },
            StreamEvent::ToolCallStart {
                index: 1,
                id: String::from("toolu_42"),
                name: String::from("get_weather"),
            },
            StreamEvent::ToolCallDelta {
                index: 1,
                arguments_delta: String::from(r#"{"city":"Hanoi"}"#),
            },
            StreamEvent::Usage {
                usage: Usage {
                    prompt_tokens: 50,
                    completion_tokens: 25,
                    total_tokens: 75,
                    reasoning_tokens: None,
                    cache_read_tokens: Some(16),
                },
            },
            StreamEvent::Done {
                finish_reason: FinishReason::ToolCalls,
            },
        ];

        let mut wire = Vec::new();
        for ev in &input_events {
            let frames = codec.encode_stream_event(ev).expect("encode stream event");
            for (event_name, json) in frames {
                assert!(event_name.is_some(), "Anthropic SSE frames must be named");
                RawJson::from_json_str(&json).expect("Anthropic SSE frame must be valid JSON");
                wire.extend(encode_sse_event(event_name, &json).expect("encode sse"));
            }
        }
        // Interleave Anthropic control frames that must decode to empty Vec.
        for control in ["ping", "content_block_stop", "message_stop"] {
            let data = format!(r#"{{"type":"{control}"}}"#);
            wire.extend(encode_sse_event(Some(control), &data).expect("encode control"));
        }

        let mut decoder = SseDecoder::new();
        let mut decoded_events = Vec::new();
        for byte in wire.chunks(1) {
            for sse in decoder.feed(byte).expect("feed sse") {
                decoded_events.extend(
                    codec
                        .decode_stream_event(sse.event.as_deref(), sse.data.as_bytes())
                        .expect("decode stream event"),
                );
            }
        }
        if let Some(sse) = decoder.finish().expect("finish sse") {
            decoded_events.extend(
                codec
                    .decode_stream_event(sse.event.as_deref(), sse.data.as_bytes())
                    .expect("decode tail"),
            );
        }

        assert_eq!(decoded_events, input_events);

        // message_start with embedded initial usage emits both MessageStart and Usage.
        let start_with_usage = br#"{"type":"message_start","message":{"id":"m1","model":"claude","usage":{"input_tokens":12,"output_tokens":0,"cache_read_input_tokens":5}}}"#;
        assert_eq!(
            codec
                .decode_stream_event(Some("message_start"), start_with_usage)
                .expect("decode message_start"),
            vec![
                StreamEvent::MessageStart {
                    id: String::from("m1"),
                    model: String::from("claude"),
                },
                StreamEvent::Usage {
                    usage: Usage {
                        prompt_tokens: 12,
                        completion_tokens: 0,
                        total_tokens: 12,
                        reasoning_tokens: None,
                        cache_read_tokens: Some(5),
                    },
                },
            ]
        );
    }

    #[test]
    fn validation_errors_are_fail_closed() {
        let codec = AnthropicCodec;

        assert_eq!(
            codec
                .decode_request(br#"{"messages":[]}"#)
                .expect_err("missing model"),
            CodecError::MissingField("model")
        );
        assert_eq!(
            codec
                .decode_request(br#"{"model":"claude"}"#)
                .expect_err("missing messages"),
            CodecError::MissingField("messages")
        );
        assert_eq!(
            codec
                .decode_response(br#"{"id":"m1","model":"claude"}"#)
                .expect_err("missing content"),
            CodecError::MissingField("content")
        );
        assert_eq!(
            codec
                .decode_stream_event(Some("ping"), b"\xff")
                .expect_err("invalid utf8"),
            CodecError::InvalidUtf8
        );
        assert!(matches!(
            codec
                .decode_stream_event(Some("ping"), b"{bad")
                .expect_err("malformed json"),
            CodecError::InvalidJson(_)
        ));
        assert!(matches!(
            codec
                .decode_stream_event(Some("unknown_evt"), br#"{"type":"unknown_evt"}"#)
                .expect_err("unknown stream event"),
            CodecError::UnsupportedFeature(_)
        ));
    }

    #[test]
    fn block_system_prompt_combined_thinking_signature_and_event_name_fallback() {
        let codec = AnthropicCodec;
        let req = codec
            .decode_request(
                br#"{
                    "model": "claude-sonnet-4-5",
                    "system": [
                        {"type": "text", "text": "Line 1"},
                        {"type": "text", "text": "Line 2"}
                    ],
                    "messages": [
                        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "ok"}]}]}
                    ]
                }"#,
            )
            .expect("decode");
        assert_eq!(req.system.as_deref(), Some("Line 1\nLine 2"));
        assert_eq!(req.messages[0].role, Role::Tool);
        assert_eq!(
            req.messages[0].content[0],
            ContentBlock::ToolResult {
                tool_call_id: String::from("t1"),
                content: String::from("ok"),
                is_error: false,
            }
        );

        // Encoding ThinkingDelta with both text and signature produces two content_block_delta frames.
        let both = StreamEvent::ThinkingDelta {
            text: String::from("thought"),
            signature: Some(String::from("sig_both")),
        };
        let frames = codec.encode_stream_event(&both).expect("encode both");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, Some("content_block_delta"));
        assert_eq!(frames[1].0, Some("content_block_delta"));

        // Decoding with event_name: None falls back to JSON "type".
        let mut decoded = Vec::new();
        for (_, data) in &frames {
            decoded.extend(
                codec
                    .decode_stream_event(None, data.as_bytes())
                    .expect("decode via type probe"),
            );
        }
        assert_eq!(
            decoded,
            vec![
                StreamEvent::ThinkingDelta {
                    text: String::from("thought"),
                    signature: None,
                },
                StreamEvent::ThinkingDelta {
                    text: String::new(),
                    signature: Some(String::from("sig_both")),
                },
            ]
        );
    }
}
