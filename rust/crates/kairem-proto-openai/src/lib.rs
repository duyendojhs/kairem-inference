//! OpenAI Chat Completions wire protocol codec for Canonical IR v1 (ADR-002, #120).

#![forbid(unsafe_code)]

use kairem_ir::{
    CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
};
use serde::{Deserialize, Serialize};

/// Bidirectional codec translating OpenAI Chat Completions JSON/SSE to and from Canonical IR v1.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenAiCodec;

impl ProtocolCodec for OpenAiCodec {
    fn dialect(&self) -> Dialect {
        Dialect::OpenAi
    }

    fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError> {
        let wire: OaiRequestDe = serde_json::from_slice(payload).map_err(json_err)?;
        if wire.n.is_some_and(|n| n != 1) {
            return Err(CodecError::UnsupportedFeature(
                "OpenAI n must be one".into(),
            ));
        }
        let model = require_non_empty(wire.model, "model")?;
        let raw_messages = wire.messages.ok_or(CodecError::MissingField("messages"))?;

        let mut system_parts = Vec::new();
        let mut messages = Vec::with_capacity(raw_messages.len());
        let mut leading = true;

        for msg in raw_messages {
            let is_sys = matches!(msg.role.as_str(), "system" | "developer");
            if leading && is_sys {
                if let Some(text) = extract_content_text(msg.content)? {
                    system_parts.push(text);
                }
                continue;
            }
            leading = false;
            messages.push(decode_message(msg)?);
        }

        let tools = wire
            .tools
            .into_iter()
            .map(decode_tool)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(CanonicalRequest {
            model,
            system: (!system_parts.is_empty()).then(|| system_parts.join("\n")),
            messages,
            tools,
            max_tokens: wire.max_completion_tokens.or(wire.max_tokens),
            temperature: wire.temperature,
            stream: wire.stream,
        })
    }

    fn encode_request(&self, req: &CanonicalRequest) -> Result<Vec<u8>, CodecError> {
        let mut messages =
            Vec::with_capacity(req.messages.len() + usize::from(req.system.is_some()));
        if let Some(sys) = &req.system {
            messages.push(OaiMessageSer {
                role: "system",
                content: Some(sys.clone()),
                reasoning_content: None,
                tool_calls: None,
                tool_call_id: None,
            });
        }
        for msg in &req.messages {
            encode_message(msg, &mut messages)?;
        }

        let tools = req
            .tools
            .iter()
            .map(|t| OaiToolSer {
                kind: "function",
                function: OaiFunctionDefSer {
                    name: &t.name,
                    description: t.description.as_deref(),
                    parameters: &t.input_schema,
                },
            })
            .collect::<Vec<_>>();

        let wire = OaiRequestSer {
            model: &req.model,
            messages,
            tools: (!tools.is_empty()).then_some(tools),
            max_tokens: req.max_tokens,
            temperature: req.temperature,
            stream: req.stream.then_some(true),
        };
        serde_json::to_vec(&wire).map_err(json_err)
    }

    fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError> {
        let wire: OaiResponseDe = serde_json::from_slice(payload).map_err(json_err)?;
        let id = require_non_empty(wire.id, "id")?;
        let model = require_non_empty(wire.model, "model")?;
        let mut choices = wire.choices.unwrap_or_default();
        let choice = choices.pop().ok_or(CodecError::MissingField("choices"))?;
        if !choices.is_empty() || choice.index != 0 {
            return Err(CodecError::UnsupportedFeature(
                "multiple OpenAI choices".into(),
            ));
        }

        let message = decode_message(choice.message)?;
        let finish_reason = choice
            .finish_reason
            .as_deref()
            .map_or(FinishReason::Stop, decode_finish_reason);
        let usage = wire
            .usage
            .map_or_else(Usage::default, OaiUsageDe::into_canonical);

        Ok(CanonicalResponse {
            id,
            model,
            message,
            finish_reason,
            usage,
        })
    }

    fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError> {
        let mut encoded = Vec::with_capacity(1);
        encode_message(&resp.message, &mut encoded)?;
        let message = encoded.pop().unwrap_or(OaiMessageSer {
            role: "assistant",
            content: Some(String::new()),
            reasoning_content: None,
            tool_calls: None,
            tool_call_id: None,
        });

        let wire = OaiResponseSer {
            id: &resp.id,
            object: "chat.completion",
            model: &resp.model,
            choices: [OaiChoiceSer {
                index: 0,
                message,
                finish_reason: encode_finish_reason(&resp.finish_reason),
            }],
            usage: OaiUsageSer::from_canonical(resp.usage),
        };
        serde_json::to_vec(&wire).map_err(json_err)
    }

    fn decode_stream_event(
        &self,
        _event_name: Option<&str>,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, CodecError> {
        let text = std::str::from_utf8(data).map_err(|_| CodecError::InvalidUtf8)?;
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return Ok(Vec::new());
        }

        let chunk: OaiStreamChunkDe = serde_json::from_str(trimmed).map_err(json_err)?;
        let mut events = Vec::new();

        let mut choices = chunk.choices;
        let finish_reason = if let Some(choice) = choices.pop() {
            if !choices.is_empty() || choice.index != 0 {
                return Err(CodecError::UnsupportedFeature(
                    "multiple OpenAI choices".into(),
                ));
            }
            if choice.delta.role.is_some() && (!chunk.id.is_empty() || !chunk.model.is_empty()) {
                events.push(StreamEvent::MessageStart {
                    id: chunk.id,
                    model: chunk.model,
                });
            }
            if let Some(reasoning) = choice.delta.reasoning_content
                && !reasoning.is_empty()
            {
                events.push(StreamEvent::ThinkingDelta {
                    text: reasoning,
                    signature: None,
                });
            }
            if let Some(content) = choice.delta.content
                && !content.is_empty()
            {
                events.push(StreamEvent::TextDelta { text: content });
            }
            if let Some(tool_calls) = choice.delta.tool_calls {
                for tc in tool_calls {
                    let (name, arguments) = match tc.function {
                        Some(f) => (f.name, f.arguments),
                        None => (None, None),
                    };
                    if tc.id.is_some() || name.is_some() {
                        events.push(StreamEvent::ToolCallStart {
                            index: tc.index,
                            id: tc.id.unwrap_or_default(),
                            name: name.unwrap_or_default(),
                        });
                    }
                    if let Some(args) = arguments
                        && !args.is_empty()
                    {
                        events.push(StreamEvent::ToolCallDelta {
                            index: tc.index,
                            arguments_delta: args,
                        });
                    }
                }
            }
            choice.finish_reason
        } else {
            None
        };

        if let Some(usage) = chunk.usage {
            events.push(StreamEvent::Usage {
                usage: usage.into_canonical(),
            });
        }

        if let Some(reason) = finish_reason {
            events.push(StreamEvent::Done {
                finish_reason: decode_finish_reason(&reason),
            });
        }

        Ok(events)
    }

    fn encode_stream_event(
        &self,
        event: &StreamEvent,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
        let chunk = match event {
            StreamEvent::MessageStart { id, model } => OaiStreamChunkSer {
                id,
                object: "chat.completion.chunk",
                model,
                choices: vec![OaiStreamChoiceSer {
                    index: 0,
                    delta: OaiDeltaSer {
                        role: Some("assistant"),
                        ..Default::default()
                    },
                    finish_reason: None,
                }],
                usage: None,
            },
            StreamEvent::TextDelta { text } => OaiStreamChunkSer {
                id: "",
                object: "chat.completion.chunk",
                model: "",
                choices: vec![OaiStreamChoiceSer {
                    index: 0,
                    delta: OaiDeltaSer {
                        content: Some(text.as_str()),
                        ..Default::default()
                    },
                    finish_reason: None,
                }],
                usage: None,
            },
            StreamEvent::ThinkingDelta { text, .. } => {
                if text.is_empty() {
                    return Ok(Vec::new());
                }
                OaiStreamChunkSer {
                    id: "",
                    object: "chat.completion.chunk",
                    model: "",
                    choices: vec![OaiStreamChoiceSer {
                        index: 0,
                        delta: OaiDeltaSer {
                            reasoning_content: Some(text.as_str()),
                            ..Default::default()
                        },
                        finish_reason: None,
                    }],
                    usage: None,
                }
            }
            StreamEvent::ToolCallStart { index, id, name } => OaiStreamChunkSer {
                id: "",
                object: "chat.completion.chunk",
                model: "",
                choices: vec![OaiStreamChoiceSer {
                    index: 0,
                    delta: OaiDeltaSer {
                        tool_calls: Some(vec![OaiDeltaToolCallSer {
                            index: *index,
                            id: Some(id.as_str()),
                            kind: Some("function"),
                            function: OaiDeltaFunctionSer {
                                name: Some(name.as_str()),
                                arguments: Some(""),
                            },
                        }]),
                        ..Default::default()
                    },
                    finish_reason: None,
                }],
                usage: None,
            },
            StreamEvent::ToolCallDelta {
                index,
                arguments_delta,
            } => OaiStreamChunkSer {
                id: "",
                object: "chat.completion.chunk",
                model: "",
                choices: vec![OaiStreamChoiceSer {
                    index: 0,
                    delta: OaiDeltaSer {
                        tool_calls: Some(vec![OaiDeltaToolCallSer {
                            index: *index,
                            id: None,
                            kind: None,
                            function: OaiDeltaFunctionSer {
                                name: None,
                                arguments: Some(arguments_delta.as_str()),
                            },
                        }]),
                        ..Default::default()
                    },
                    finish_reason: None,
                }],
                usage: None,
            },
            StreamEvent::Usage { usage } => OaiStreamChunkSer {
                id: "",
                object: "chat.completion.chunk",
                model: "",
                choices: Vec::new(),
                usage: Some(OaiUsageSer::from_canonical(*usage)),
            },
            StreamEvent::Done { finish_reason } => OaiStreamChunkSer {
                id: "",
                object: "chat.completion.chunk",
                model: "",
                choices: vec![OaiStreamChoiceSer {
                    index: 0,
                    delta: OaiDeltaSer::default(),
                    finish_reason: Some(encode_finish_reason(finish_reason)),
                }],
                usage: None,
            },
        };

        let payload = serde_json::to_string(&chunk).map_err(json_err)?;
        Ok(vec![(None, payload)])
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

fn decode_finish_reason(reason: &str) -> FinishReason {
    match reason {
        "stop" => FinishReason::Stop,
        "length" => FinishReason::Length,
        "tool_calls" | "function_call" => FinishReason::ToolCalls,
        "content_filter" => FinishReason::ContentFilter,
        other => FinishReason::Other(other.to_owned()),
    }
}

fn encode_finish_reason(reason: &FinishReason) -> &str {
    match reason {
        FinishReason::Stop => "stop",
        FinishReason::Length => "length",
        FinishReason::ToolCalls => "tool_calls",
        FinishReason::ContentFilter => "content_filter",
        FinishReason::Other(s) => s.as_str(),
    }
}

fn decode_role(role: &str) -> Result<Role, CodecError> {
    match role {
        "system" | "developer" => Ok(Role::System),
        "user" => Ok(Role::User),
        "assistant" => Ok(Role::Assistant),
        "tool" => Ok(Role::Tool),
        other => Err(CodecError::UnsupportedFeature(format!("role: {other}"))),
    }
}

fn encode_role(role: Role) -> &'static str {
    match role {
        Role::System => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    }
}

fn extract_content_text(content: Option<OaiContentDe>) -> Result<Option<String>, CodecError> {
    match content {
        None => Ok(None),
        Some(OaiContentDe::Text(s)) => Ok(Some(s)),
        Some(OaiContentDe::Parts(parts)) => {
            let mut texts = Vec::with_capacity(parts.len());
            for part in parts {
                if part.kind != "text" {
                    return Err(CodecError::UnsupportedFeature(format!(
                        "content part type: {}",
                        part.kind
                    )));
                }
                texts.push(part.text.unwrap_or_default());
            }
            Ok(Some(texts.join("\n")))
        }
    }
}

fn decode_message(msg: OaiMessageDe) -> Result<Message, CodecError> {
    let role = decode_role(&msg.role)?;
    if role == Role::Tool {
        let tool_call_id = require_non_empty(msg.tool_call_id, "tool_call_id")?;
        let content = extract_content_text(msg.content)?.unwrap_or_default();
        return Ok(Message {
            role: Role::Tool,
            content: vec![ContentBlock::ToolResult {
                tool_call_id,
                content,
                is_error: false,
            }],
        });
    }

    let mut blocks = Vec::new();
    let has_reasoning = msg.reasoning_content.is_some();
    let has_tools = !msg.tool_calls.is_empty();

    if let Some(thinking) = msg.reasoning_content {
        blocks.push(ContentBlock::Thinking {
            text: thinking,
            signature: None,
        });
    }

    match msg.content {
        None => {}
        Some(OaiContentDe::Text(text)) => {
            if !text.is_empty() || (!has_reasoning && !has_tools) {
                blocks.push(ContentBlock::Text { text });
            }
        }
        Some(OaiContentDe::Parts(parts)) => {
            for part in parts {
                if part.kind != "text" {
                    return Err(CodecError::UnsupportedFeature(format!(
                        "content part type: {}",
                        part.kind
                    )));
                }
                blocks.push(ContentBlock::Text {
                    text: part.text.unwrap_or_default(),
                });
            }
        }
    }

    for tc in msg.tool_calls {
        if let Some(kind) = tc.kind.as_deref()
            && kind != "function"
        {
            return Err(CodecError::UnsupportedFeature(format!(
                "tool_call type: {kind}"
            )));
        }
        let input = RawJson::from_json_str(&tc.function.arguments).map_err(json_err)?;
        blocks.push(ContentBlock::ToolUse {
            id: tc.id,
            name: tc.function.name,
            input,
        });
    }

    Ok(Message {
        role,
        content: blocks,
    })
}

fn encode_message(msg: &Message, out: &mut Vec<OaiMessageSer>) -> Result<(), CodecError> {
    let mut texts = Vec::new();
    let mut thinking = Vec::new();
    let mut tool_calls = Vec::new();
    let mut tool_results = Vec::new();

    for block in &msg.content {
        match block {
            ContentBlock::Text { text } => texts.push(text.as_str()),
            ContentBlock::Thinking { text, .. } => thinking.push(text.as_str()),
            ContentBlock::ToolUse { id, name, input } => {
                tool_calls.push(OaiToolCallSer {
                    id: id.clone(),
                    kind: "function",
                    function: OaiFunctionCallSer {
                        name: name.clone(),
                        arguments: input.as_str().to_owned(),
                    },
                });
            }
            ContentBlock::ToolResult {
                tool_call_id,
                content,
                ..
            } => {
                tool_results.push((tool_call_id.as_str(), content.as_str()));
            }
        }
    }

    if msg.role == Role::Tool {
        if tool_results.is_empty() {
            return Err(CodecError::MissingField("tool_call_id"));
        }
        for (tool_call_id, content) in tool_results {
            out.push(OaiMessageSer {
                role: "tool",
                content: Some(content.to_owned()),
                reasoning_content: None,
                tool_calls: None,
                tool_call_id: Some(tool_call_id.to_owned()),
            });
        }
        return Ok(());
    }

    let has_non_result = !texts.is_empty() || !thinking.is_empty() || !tool_calls.is_empty();
    if has_non_result || tool_results.is_empty() {
        let content = if !texts.is_empty() {
            Some(texts.join("\n"))
        } else if thinking.is_empty() && tool_calls.is_empty() {
            Some(String::new())
        } else {
            None
        };
        let reasoning_content = (!thinking.is_empty()).then(|| thinking.join("\n"));
        let tool_calls = (!tool_calls.is_empty()).then_some(tool_calls);

        out.push(OaiMessageSer {
            role: encode_role(msg.role),
            content,
            reasoning_content,
            tool_calls,
            tool_call_id: None,
        });
    }

    for (tool_call_id, content) in tool_results {
        out.push(OaiMessageSer {
            role: "tool",
            content: Some(content.to_owned()),
            reasoning_content: None,
            tool_calls: None,
            tool_call_id: Some(tool_call_id.to_owned()),
        });
    }

    Ok(())
}

fn decode_tool(tool: OaiToolDe) -> Result<ToolDef, CodecError> {
    if tool.kind != "function" {
        return Err(CodecError::UnsupportedFeature(format!(
            "tool type: {}",
            tool.kind
        )));
    }
    let input_schema = match tool.function.parameters {
        Some(raw) => raw,
        None => RawJson::from_json_str("{}").map_err(json_err)?,
    };
    Ok(ToolDef {
        name: tool.function.name,
        description: tool.function.description,
        input_schema,
    })
}

#[derive(Deserialize)]
struct OaiRequestDe {
    n: Option<u32>,
    model: Option<String>,
    messages: Option<Vec<OaiMessageDe>>,
    #[serde(default)]
    tools: Vec<OaiToolDe>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    max_completion_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    stream: bool,
}

#[derive(Serialize)]
struct OaiRequestSer<'a> {
    model: &'a str,
    messages: Vec<OaiMessageSer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<OaiToolSer<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
}

#[derive(Deserialize)]
struct OaiMessageDe {
    role: String,
    #[serde(default)]
    content: Option<OaiContentDe>,
    #[serde(default)]
    reasoning_content: Option<String>,
    #[serde(default)]
    tool_calls: Vec<OaiToolCallDe>,
    #[serde(default)]
    tool_call_id: Option<String>,
}

#[derive(Serialize)]
struct OaiMessageSer {
    role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<Vec<OaiToolCallSer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OaiContentDe {
    Text(String),
    Parts(Vec<OaiContentPartDe>),
}

#[derive(Deserialize)]
struct OaiContentPartDe {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize)]
struct OaiToolCallDe {
    id: String,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    function: OaiFunctionCallDe,
}

#[derive(Deserialize)]
struct OaiFunctionCallDe {
    name: String,
    arguments: String,
}

#[derive(Serialize)]
struct OaiToolCallSer {
    id: String,
    #[serde(rename = "type")]
    kind: &'static str,
    function: OaiFunctionCallSer,
}

#[derive(Serialize)]
struct OaiFunctionCallSer {
    name: String,
    arguments: String,
}

#[derive(Deserialize)]
struct OaiToolDe {
    #[serde(rename = "type")]
    kind: String,
    function: OaiFunctionDefDe,
}

#[derive(Deserialize)]
struct OaiFunctionDefDe {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    parameters: Option<RawJson>,
}

#[derive(Serialize)]
struct OaiToolSer<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    function: OaiFunctionDefSer<'a>,
}

#[derive(Serialize)]
struct OaiFunctionDefSer<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    parameters: &'a RawJson,
}

#[derive(Deserialize)]
struct OaiResponseDe {
    id: Option<String>,
    model: Option<String>,
    choices: Option<Vec<OaiChoiceDe>>,
    #[serde(default)]
    usage: Option<OaiUsageDe>,
}

#[derive(Deserialize)]
struct OaiChoiceDe {
    #[serde(default)]
    index: u32,
    message: OaiMessageDe,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Serialize)]
struct OaiResponseSer<'a> {
    id: &'a str,
    object: &'static str,
    model: &'a str,
    choices: [OaiChoiceSer<'a>; 1],
    usage: OaiUsageSer,
}

#[derive(Serialize)]
struct OaiChoiceSer<'a> {
    index: usize,
    message: OaiMessageSer,
    finish_reason: &'a str,
}

#[derive(Deserialize)]
struct OaiUsageDe {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
    #[serde(default)]
    total_tokens: u64,
    #[serde(default)]
    completion_tokens_details: Option<OaiCompletionTokensDetails>,
    #[serde(default)]
    prompt_tokens_details: Option<OaiPromptTokensDetails>,
}

impl OaiUsageDe {
    fn into_canonical(self) -> Usage {
        let total = if self.total_tokens == 0 {
            self.prompt_tokens.saturating_add(self.completion_tokens)
        } else {
            self.total_tokens
        };
        Usage {
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            total_tokens: total,
            reasoning_tokens: self
                .completion_tokens_details
                .and_then(|d| d.reasoning_tokens),
            cache_read_tokens: self.prompt_tokens_details.and_then(|d| d.cached_tokens),
        }
    }
}

#[derive(Serialize)]
struct OaiUsageSer {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion_tokens_details: Option<OaiCompletionTokensDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt_tokens_details: Option<OaiPromptTokensDetails>,
}

impl OaiUsageSer {
    fn from_canonical(usage: Usage) -> Self {
        Self {
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            total_tokens: usage.total_tokens,
            completion_tokens_details: usage.reasoning_tokens.map(|reasoning_tokens| {
                OaiCompletionTokensDetails {
                    reasoning_tokens: Some(reasoning_tokens),
                }
            }),
            prompt_tokens_details: usage.cache_read_tokens.map(|cached_tokens| {
                OaiPromptTokensDetails {
                    cached_tokens: Some(cached_tokens),
                }
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct OaiCompletionTokensDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reasoning_tokens: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct OaiPromptTokensDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cached_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct OaiStreamChunkDe {
    #[serde(default)]
    id: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    choices: Vec<OaiStreamChoiceDe>,
    #[serde(default)]
    usage: Option<OaiUsageDe>,
}

#[derive(Deserialize)]
struct OaiStreamChoiceDe {
    #[serde(default)]
    index: u32,
    #[serde(default)]
    delta: OaiDeltaDe,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Default, Deserialize)]
struct OaiDeltaDe {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    reasoning_content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<OaiDeltaToolCallDe>>,
}

#[derive(Deserialize)]
struct OaiDeltaToolCallDe {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    function: Option<OaiDeltaFunctionDe>,
}

#[derive(Deserialize)]
struct OaiDeltaFunctionDe {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

#[derive(Serialize)]
struct OaiStreamChunkSer<'a> {
    id: &'a str,
    object: &'static str,
    model: &'a str,
    choices: Vec<OaiStreamChoiceSer<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<OaiUsageSer>,
}

#[derive(Serialize)]
struct OaiStreamChoiceSer<'a> {
    index: usize,
    delta: OaiDeltaSer<'a>,
    finish_reason: Option<&'a str>,
}

#[derive(Default, Serialize)]
struct OaiDeltaSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<Vec<OaiDeltaToolCallSer<'a>>>,
}

#[derive(Serialize)]
struct OaiDeltaToolCallSer<'a> {
    index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
    function: OaiDeltaFunctionSer<'a>,
}

#[derive(Serialize)]
struct OaiDeltaFunctionSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::OpenAiCodec;
    use kairem_ir::{
        CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason,
        Message, ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
    };
    use kairem_sse::{SseDecoder, encode_sse_event};

    #[test]
    fn request_round_trip_preserves_system_thinking_tools_and_raw_schema() {
        let codec = OpenAiCodec;
        assert_eq!(codec.dialect(), Dialect::OpenAi);

        let schema = r#"{"type":"object","properties":{"city":{"type":"string"}},"x_vendor":{"strict":true}}"#;
        let payload = format!(
            r#"{{
                "model": "gpt-5",
                "max_completion_tokens": 512,
                "temperature": 0.25,
                "stream": true,
                "messages": [
                    {{"role": "developer", "content": "Be concise."}},
                    {{"role": "user", "content": [{{"type": "text", "text": "Weather in Hanoi?"}}]}},
                    {{
                        "role": "assistant",
                        "content": null,
                        "reasoning_content": "Need to check weather API.",
                        "tool_calls": [{{
                            "id": "call_weather_1",
                            "type": "function",
                            "function": {{"name": "get_weather", "arguments": "{{\"city\":\"Hanoi\"}}"}}
                        }}]
                    }},
                    {{"role": "tool", "tool_call_id": "call_weather_1", "content": "28C sunny"}}
                ],
                "tools": [{{
                    "type": "function",
                    "function": {{
                        "name": "get_weather",
                        "description": "Fetch weather",
                        "parameters": {schema}
                    }}
                }}]
            }}"#
        );

        let canonical = codec
            .decode_request(payload.as_bytes())
            .expect("decode request");
        assert_eq!(canonical.model, "gpt-5");
        assert_eq!(canonical.system.as_deref(), Some("Be concise."));
        assert_eq!(canonical.max_tokens, Some(512));
        assert_eq!(canonical.temperature, Some(0.25));
        assert!(canonical.stream);
        assert_eq!(canonical.tools.len(), 1);
        assert_eq!(canonical.tools[0].input_schema.as_str(), schema);
        assert_eq!(canonical.messages.len(), 3);
        assert_eq!(
            canonical.messages[1],
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::Thinking {
                        text: String::from("Need to check weather API."),
                        signature: None,
                    },
                    ContentBlock::ToolUse {
                        id: String::from("call_weather_1"),
                        name: String::from("get_weather"),
                        input: RawJson::from_json_str(r#"{"city":"Hanoi"}"#).expect("valid json"),
                    },
                ],
            }
        );
        assert_eq!(
            canonical.messages[2],
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    tool_call_id: String::from("call_weather_1"),
                    content: String::from("28C sunny"),
                    is_error: false,
                }],
            }
        );

        let encoded = codec.encode_request(&canonical).expect("encode request");
        let encoded_str = std::str::from_utf8(&encoded).expect("utf-8");
        assert!(
            encoded_str.contains(schema),
            "raw JSON schema must be preserved verbatim"
        );
        assert!(encoded_str.contains(r#""role":"system""#));
        assert!(encoded_str.contains(r#""arguments":"{\"city\":\"Hanoi\"}""#));

        let round_tripped = codec.decode_request(&encoded).expect("re-decode request");
        assert_eq!(round_tripped, canonical);
    }

    #[test]
    fn canonical_multi_tool_result_and_thinking_signature_encode_cleanly() {
        let codec = OpenAiCodec;
        let req = CanonicalRequest {
            model: String::from("gpt-5"),
            system: Some(String::from("System prompt")),
            messages: vec![
                Message {
                    role: Role::Assistant,
                    content: vec![
                        ContentBlock::Thinking {
                            text: String::from("step by step"),
                            signature: Some(String::from("sig_anthropic_abc")),
                        },
                        ContentBlock::ToolUse {
                            id: String::from("call_1"),
                            name: String::from("a"),
                            input: RawJson::from_json_str(r#"{"x":1}"#).expect("json"),
                        },
                        ContentBlock::ToolUse {
                            id: String::from("call_2"),
                            name: String::from("b"),
                            input: RawJson::from_json_str(r#"{"y":2}"#).expect("json"),
                        },
                    ],
                },
                Message {
                    role: Role::Tool,
                    content: vec![
                        ContentBlock::ToolResult {
                            tool_call_id: String::from("call_1"),
                            content: String::from("res_1"),
                            is_error: false,
                        },
                        ContentBlock::ToolResult {
                            tool_call_id: String::from("call_2"),
                            content: String::from("res_2"),
                            is_error: true,
                        },
                    ],
                },
            ],
            tools: vec![ToolDef {
                name: String::from("a"),
                description: None,
                input_schema: RawJson::from_json_str(r#"{"type":"object"}"#).expect("schema"),
            }],
            max_tokens: Some(256),
            temperature: None,
            stream: false,
        };

        let encoded = codec.encode_request(&req).expect("encode");
        let decoded = codec.decode_request(&encoded).expect("decode");
        assert_eq!(decoded.messages.len(), 3);
        assert_eq!(decoded.messages[1].role, Role::Tool);
        assert_eq!(decoded.messages[2].role, Role::Tool);
        assert_eq!(
            decoded.messages[0].content[0],
            ContentBlock::Thinking {
                text: String::from("step by step"),
                signature: None,
            }
        );
    }

    #[test]
    fn response_round_trip_covers_finish_reasons_reasoning_and_usage_details() {
        let codec = OpenAiCodec;
        let cases = [
            ("stop", FinishReason::Stop),
            ("length", FinishReason::Length),
            ("tool_calls", FinishReason::ToolCalls),
            ("content_filter", FinishReason::ContentFilter),
            (
                "vendor_pause",
                FinishReason::Other(String::from("vendor_pause")),
            ),
        ];

        for (wire_reason, canonical_reason) in cases {
            let wire = format!(
                r#"{{
                    "id": "chatcmpl_123",
                    "object": "chat.completion",
                    "model": "gpt-5",
                    "choices": [{{
                        "index": 0,
                        "message": {{
                            "role": "assistant",
                            "reasoning_content": "Let me think.",
                            "content": "It is 28C.",
                            "tool_calls": [{{
                                "id": "call_9",
                                "type": "function",
                                "function": {{"name": "notify", "arguments": "{{\"ok\":true}}"}}
                            }}]
                        }},
                        "finish_reason": "{wire_reason}"
                    }}],
                    "usage": {{
                        "prompt_tokens": 100,
                        "completion_tokens": 40,
                        "total_tokens": 140,
                        "completion_tokens_details": {{"reasoning_tokens": 12}},
                        "prompt_tokens_details": {{"cached_tokens": 64}}
                    }}
                }}"#
            );

            let resp = codec
                .decode_response(wire.as_bytes())
                .expect("decode response");
            assert_eq!(resp.id, "chatcmpl_123");
            assert_eq!(resp.model, "gpt-5");
            assert_eq!(resp.finish_reason, canonical_reason);
            assert_eq!(
                resp.usage,
                Usage {
                    prompt_tokens: 100,
                    completion_tokens: 40,
                    total_tokens: 140,
                    reasoning_tokens: Some(12),
                    cache_read_tokens: Some(64),
                }
            );

            let encoded = codec.encode_response(&resp).expect("encode response");
            let back: CanonicalResponse =
                codec.decode_response(&encoded).expect("re-decode response");
            assert_eq!(back, resp);
        }
    }

    #[test]
    fn streaming_round_trip_through_one_byte_sse_decoder_and_done_sentinel() {
        let codec = OpenAiCodec;
        let input_events = vec![
            StreamEvent::MessageStart {
                id: String::from("chatcmpl_stream_1"),
                model: String::from("gpt-5"),
            },
            StreamEvent::ThinkingDelta {
                text: String::from("Checking Hà Nội 🌊"),
                signature: None,
            },
            StreamEvent::TextDelta {
                text: String::from("Hello 中文"),
            },
            StreamEvent::ToolCallStart {
                index: 0,
                id: String::from("call_1"),
                name: String::from("get_weather"),
            },
            StreamEvent::ToolCallDelta {
                index: 0,
                arguments_delta: String::from(r#"{"city":"Hanoi"}"#),
            },
            StreamEvent::Usage {
                usage: Usage {
                    prompt_tokens: 20,
                    completion_tokens: 10,
                    total_tokens: 30,
                    reasoning_tokens: Some(4),
                    cache_read_tokens: Some(8),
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
                assert_eq!(event_name, None, "OpenAI SSE frames must be unnamed");
                RawJson::from_json_str(&json).expect("OpenAI SSE frame must be valid JSON");
                wire.extend(encode_sse_event(event_name, &json).expect("encode sse"));
            }
        }
        // Append OpenAI wire `[DONE]` sentinel to verify it is cleanly ignored.
        wire.extend(encode_sse_event(None, "[DONE]").expect("encode DONE"));

        // Feed 1 byte at a time through SseDecoder (splitting multi-byte UTF-8).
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

        // Signature-only thinking delta is cleanly skipped on OpenAI wire.
        let sig_only = StreamEvent::ThinkingDelta {
            text: String::new(),
            signature: Some(String::from("sig_only")),
        };
        assert!(
            codec
                .encode_stream_event(&sig_only)
                .expect("skip empty thinking")
                .is_empty()
        );
    }

    #[test]
    fn validation_errors_are_fail_closed() {
        let codec = OpenAiCodec;

        assert_eq!(
            codec
                .decode_request(br#"{"messages":[]}"#)
                .expect_err("missing model"),
            CodecError::MissingField("model")
        );
        assert_eq!(
            codec
                .decode_request(br#"{"model":"gpt-5"}"#)
                .expect_err("missing messages"),
            CodecError::MissingField("messages")
        );
        assert_eq!(
            codec
                .decode_request(br#"{"model":"gpt-5","messages":[{"role":"tool","content":"ok"}]}"#)
                .expect_err("missing tool_call_id"),
            CodecError::MissingField("tool_call_id")
        );
        assert!(matches!(
            codec
                .decode_request(
                    br#"{"model":"gpt-5","messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{not-json"}}]}]}"#
                )
                .expect_err("invalid tool arguments json"),
            CodecError::InvalidJson(_)
        ));
        assert_eq!(
            codec
                .decode_stream_event(None, b"\xff\xfe")
                .expect_err("invalid utf8"),
            CodecError::InvalidUtf8
        );
        assert_eq!(
            codec.decode_stream_event(None, b"[DONE]").expect("done"),
            Vec::<StreamEvent>::new()
        );
        assert!(matches!(
            codec
                .decode_request(
                    br#"{"model":"gpt-5","messages":[{"role":"alien","content":"hi"}]}"#
                )
                .expect_err("unknown role"),
            CodecError::UnsupportedFeature(_)
        ));
        assert!(matches!(
            codec
                .decode_request(
                    br#"{"model":"gpt-5","messages":[{"role":"user","content":[{"type":"image_url"}]}]}"#
                )
                .expect_err("unsupported content part"),
            CodecError::UnsupportedFeature(_)
        ));
        assert!(matches!(
            codec
                .decode_request(
                    br#"{"model":"gpt-5","messages":[],"tools":[{"type":"code_interpreter","function":{"name":"py"}}]}"#
                )
                .expect_err("unsupported tool type"),
            CodecError::UnsupportedFeature(_)
        ));
        assert_eq!(
            codec
                .decode_response(br#"{"id":"x","model":"gpt-5","choices":[]}"#)
                .expect_err("empty choices"),
            CodecError::MissingField("choices")
        );
    }

    #[test]
    fn multiple_leading_system_messages_and_legacy_function_call_finish_reason() {
        let codec = OpenAiCodec;
        let req = codec
            .decode_request(
                br#"{
                    "model": "gpt-5",
                    "max_tokens": 128,
                    "messages": [
                        {"role": "system", "content": "Rule 1."},
                        {"role": "developer", "content": "Rule 2."},
                        {"role": "user", "content": "Hi"},
                        {"role": "system", "content": "Mid-turn note"}
                    ]
                }"#,
            )
            .expect("decode");
        assert_eq!(req.system.as_deref(), Some("Rule 1.\nRule 2."));
        assert_eq!(req.max_tokens, Some(128));
        assert_eq!(req.messages.len(), 2);
        assert_eq!(req.messages[1].role, Role::System);

        let resp = codec
            .decode_response(
                br#"{
                    "id": "cmpl_2",
                    "model": "gpt-5",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "function_call"
                    }],
                    "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 0}
                }"#,
            )
            .expect("decode");
        assert_eq!(resp.finish_reason, FinishReason::ToolCalls);
        assert_eq!(resp.usage.total_tokens, 10);
    }
}
