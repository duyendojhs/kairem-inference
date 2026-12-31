//! Google Gemini GenerateContent wire protocol codec for Canonical IR v1.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use kairem_ir::{
    CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
};
use serde::{Deserialize, Serialize};

/// Bidirectional codec translating between Gemini `generateContent` JSON/SSE and Canonical IR v1.
#[derive(Clone, Copy, Debug, Default)]
pub struct GeminiCodec;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system_instruction: Option<GeminiContent>,
    #[serde(default)]
    contents: Option<Vec<GeminiContent>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tools: Vec<GeminiTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(alias = "generation_config")]
    generation_config: Option<GeminiGenerationConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiGenerationConfig {
    #[serde(skip_serializing, alias = "candidate_count")]
    candidate_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiTool {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    function_declarations: Vec<GeminiFunctionDeclaration>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiFunctionDeclaration {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parameters: Option<RawJson>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiContent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    #[serde(default)]
    parts: Vec<GeminiPart>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiPart {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thought: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thought_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    function_call: Option<GeminiFunctionCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    function_response: Option<GeminiFunctionResponse>,
}

impl GeminiPart {
    fn text(text: String) -> Self {
        Self {
            text: Some(text),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GeminiFunctionCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    args: Option<RawJson>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GeminiFunctionResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    response: RawJson,
}

#[derive(Deserialize)]
struct GeminiToolResponseFields {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    is_error: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Serialize)]
struct GeminiToolResponsePayload<'a> {
    content: &'a str,
    #[serde(skip_serializing_if = "is_false")]
    is_error: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<GeminiCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    usage_metadata: Option<GeminiUsageMetadata>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiCandidate {
    #[serde(default, skip_serializing)]
    index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content: Option<GeminiContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finish_reason: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiUsageMetadata {
    #[serde(default)]
    prompt_token_count: u64,
    #[serde(default)]
    candidates_token_count: u64,
    #[serde(default)]
    total_token_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thoughts_token_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cached_content_token_count: Option<u64>,
}

const fn is_false(v: &bool) -> bool {
    !*v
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

fn decode_part(part: GeminiPart) -> Result<ContentBlock, CodecError> {
    if let Some(fc) = part.function_call {
        let id = fc
            .id
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fc.name.clone());
        let input = match fc.args {
            Some(args) => args,
            None => empty_json_object()?,
        };
        return Ok(ContentBlock::ToolUse {
            id,
            name: fc.name,
            input,
        });
    }

    if let Some(fr) = part.function_response {
        let tool_call_id = fr
            .id
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fr.name.clone());
        let (content, is_error) =
            match serde_json::from_str::<GeminiToolResponseFields>(fr.response.as_str()) {
                Ok(fields) => match (fields.content, fields.error) {
                    (Some(content), _) => (content, fields.is_error.unwrap_or(false)),
                    (None, Some(err)) => (err, fields.is_error.unwrap_or(true)),
                    (None, None) => (
                        fr.response.as_str().to_owned(),
                        fields.is_error.unwrap_or(false),
                    ),
                },
                Err(_) => (fr.response.as_str().to_owned(), false),
            };
        return Ok(ContentBlock::ToolResult {
            tool_call_id,
            content,
            is_error,
        });
    }

    if part.thought == Some(true) {
        return Ok(ContentBlock::Thinking {
            text: part.text.unwrap_or_default(),
            signature: part.thought_signature,
        });
    }

    if let Some(text) = part.text {
        return Ok(ContentBlock::Text { text });
    }

    Err(CodecError::UnsupportedFeature(String::from(
        "unsupported Gemini content part",
    )))
}

fn encode_block(
    block: &ContentBlock,
    tool_names: &HashMap<&str, &str>,
) -> Result<GeminiPart, CodecError> {
    match block {
        ContentBlock::Text { text } => Ok(GeminiPart::text(text.clone())),
        ContentBlock::Thinking { text, signature } => Ok(GeminiPart {
            text: Some(text.clone()),
            thought: Some(true),
            thought_signature: signature.clone(),
            ..GeminiPart::default()
        }),
        ContentBlock::ToolUse { id, name, input } => Ok(GeminiPart {
            function_call: Some(GeminiFunctionCall {
                id: opt_non_empty(id),
                name: name.clone(),
                args: Some(input.clone()),
            }),
            ..GeminiPart::default()
        }),
        ContentBlock::ToolResult {
            tool_call_id,
            content,
            is_error,
        } => {
            let name = tool_names
                .get(tool_call_id.as_str())
                .copied()
                .unwrap_or(tool_call_id.as_str())
                .to_owned();
            let raw_str = serde_json::to_string(&GeminiToolResponsePayload {
                content,
                is_error: *is_error,
            })
            .map_err(|e| CodecError::InvalidJson(e.to_string()))?;
            let response = RawJson::from_json_str(&raw_str)
                .map_err(|e| CodecError::InvalidJson(e.to_string()))?;
            Ok(GeminiPart {
                function_response: Some(GeminiFunctionResponse {
                    id: opt_non_empty(tool_call_id),
                    name,
                    response,
                }),
                ..GeminiPart::default()
            })
        }
    }
}

fn decode_content(content: GeminiContent) -> Result<Message, CodecError> {
    let blocks = content
        .parts
        .into_iter()
        .map(decode_part)
        .collect::<Result<Vec<_>, _>>()?;

    let only_tool_results = !blocks.is_empty()
        && blocks
            .iter()
            .all(|b| matches!(b, ContentBlock::ToolResult { .. }));

    let role = if only_tool_results {
        Role::Tool
    } else {
        match content.role.as_deref() {
            Some("user") | Some("") | None => Role::User,
            Some("model") | Some("assistant") => Role::Assistant,
            Some("tool") => Role::Tool,
            Some("system") => Role::System,
            Some(other) => {
                return Err(CodecError::UnsupportedFeature(format!(
                    "unsupported Gemini role: {other}"
                )));
            }
        }
    };

    Ok(Message {
        role,
        content: blocks,
    })
}

fn decode_finish_reason(reason: Option<String>, has_tool_use: bool) -> FinishReason {
    match reason.as_deref() {
        Some("STOP") | None => {
            if has_tool_use {
                FinishReason::ToolCalls
            } else {
                FinishReason::Stop
            }
        }
        Some("MAX_TOKENS") => FinishReason::Length,
        Some("SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII") => {
            FinishReason::ContentFilter
        }
        Some(other) => FinishReason::Other(other.to_owned()),
    }
}

fn encode_finish_reason(reason: &FinishReason) -> String {
    match reason {
        FinishReason::Stop | FinishReason::ToolCalls => String::from("STOP"),
        FinishReason::Length => String::from("MAX_TOKENS"),
        FinishReason::ContentFilter => String::from("SAFETY"),
        FinishReason::Other(other) => other.clone(),
    }
}

fn decode_usage(meta: GeminiUsageMetadata) -> Usage {
    let total_tokens = if meta.total_token_count > 0 {
        meta.total_token_count
    } else {
        meta.prompt_token_count
            .saturating_add(meta.candidates_token_count)
    };
    Usage {
        prompt_tokens: meta.prompt_token_count,
        completion_tokens: meta.candidates_token_count,
        total_tokens,
        reasoning_tokens: meta.thoughts_token_count,
        cache_read_tokens: meta.cached_content_token_count,
    }
}

fn encode_usage(usage: &Usage) -> GeminiUsageMetadata {
    GeminiUsageMetadata {
        prompt_token_count: usage.prompt_tokens,
        candidates_token_count: usage.completion_tokens,
        total_token_count: usage.total_tokens,
        thoughts_token_count: usage.reasoning_tokens,
        cached_content_token_count: usage.cache_read_tokens,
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

fn single_candidate(
    mut candidates: Vec<GeminiCandidate>,
) -> Result<Option<GeminiCandidate>, CodecError> {
    let candidate = candidates.pop();
    if !candidates.is_empty() || candidate.as_ref().is_some_and(|c| c.index != 0) {
        return Err(CodecError::UnsupportedFeature(
            "multiple Gemini candidates".into(),
        ));
    }
    Ok(candidate)
}

impl ProtocolCodec for GeminiCodec {
    fn dialect(&self) -> Dialect {
        Dialect::Gemini
    }

    fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError> {
        let wire: GeminiRequest = parse_utf8_json(payload)?;
        if wire
            .generation_config
            .as_ref()
            .and_then(|config| config.candidate_count)
            .is_some_and(|n| n != 1)
        {
            return Err(CodecError::UnsupportedFeature(
                "Gemini candidateCount must be one".into(),
            ));
        }
        let raw_contents = wire.contents.ok_or(CodecError::MissingField("contents"))?;

        let system = wire.system_instruction.and_then(|sys| {
            let texts: Vec<String> = sys
                .parts
                .into_iter()
                .filter(|p| p.thought != Some(true))
                .filter_map(|p| p.text)
                .collect();
            if texts.is_empty() {
                None
            } else {
                Some(texts.join("\n"))
            }
        });

        let messages = raw_contents
            .into_iter()
            .map(decode_content)
            .collect::<Result<Vec<_>, _>>()?;

        let mut tools = Vec::new();
        for group in wire.tools {
            for decl in group.function_declarations {
                let input_schema = match decl.parameters {
                    Some(raw) => raw,
                    None => empty_json_object()?,
                };
                tools.push(ToolDef {
                    name: decl.name,
                    description: decl.description,
                    input_schema,
                });
            }
        }

        let (max_tokens, temperature) = match wire.generation_config {
            Some(cfg) => (cfg.max_output_tokens, cfg.temperature),
            None => (None, None),
        };

        Ok(CanonicalRequest {
            model: wire.model.unwrap_or_default(),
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

        let mut system_parts = Vec::new();
        if let Some(sys) = &req.system {
            system_parts.push(GeminiPart::text(sys.clone()));
        }

        let mut contents = Vec::with_capacity(req.messages.len());
        for msg in &req.messages {
            if msg.role == Role::System {
                for block in &msg.content {
                    if let ContentBlock::Text { text } = block {
                        system_parts.push(GeminiPart::text(text.clone()));
                    }
                }
                continue;
            }
            let role = match msg.role {
                Role::Assistant => String::from("model"),
                Role::User | Role::Tool => String::from("user"),
                Role::System => unreachable!(),
            };
            let parts = msg
                .content
                .iter()
                .map(|b| encode_block(b, &tool_names))
                .collect::<Result<Vec<_>, _>>()?;
            contents.push(GeminiContent {
                role: Some(role),
                parts,
            });
        }

        let system_instruction = if system_parts.is_empty() {
            None
        } else {
            Some(GeminiContent {
                role: None,
                parts: system_parts,
            })
        };

        let tools = if req.tools.is_empty() {
            Vec::new()
        } else {
            vec![GeminiTool {
                function_declarations: req
                    .tools
                    .iter()
                    .map(|t| GeminiFunctionDeclaration {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        parameters: Some(t.input_schema.clone()),
                    })
                    .collect(),
            }]
        };

        let generation_config = if req.max_tokens.is_some() || req.temperature.is_some() {
            Some(GeminiGenerationConfig {
                candidate_count: None,
                max_output_tokens: req.max_tokens,
                temperature: req.temperature,
            })
        } else {
            None
        };

        let wire = GeminiRequest {
            model: opt_non_empty(&req.model),
            system_instruction,
            contents: Some(contents),
            tools,
            generation_config,
            stream: if req.stream { Some(true) } else { None },
        };

        serde_json::to_vec(&wire).map_err(|e| CodecError::InvalidJson(e.to_string()))
    }

    fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError> {
        let wire: GeminiResponse = parse_utf8_json(payload)?;
        let candidate =
            single_candidate(wire.candidates)?.ok_or(CodecError::MissingField("candidates"))?;

        let parts = candidate.content.map(|c| c.parts).unwrap_or_default();
        let blocks = parts
            .into_iter()
            .map(decode_part)
            .collect::<Result<Vec<_>, _>>()?;

        let has_tool_use = blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolUse { .. }));
        let finish_reason = decode_finish_reason(candidate.finish_reason, has_tool_use);
        let usage = wire.usage_metadata.map(decode_usage).unwrap_or_default();

        Ok(CanonicalResponse {
            id: wire.response_id.unwrap_or_default(),
            model: wire.model_version.unwrap_or_default(),
            message: Message {
                role: Role::Assistant,
                content: blocks,
            },
            finish_reason,
            usage,
        })
    }

    fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError> {
        let empty_names = HashMap::new();
        let parts = resp
            .message
            .content
            .iter()
            .map(|b| encode_block(b, &empty_names))
            .collect::<Result<Vec<_>, _>>()?;

        let wire = GeminiResponse {
            response_id: opt_non_empty(&resp.id),
            model_version: opt_non_empty(&resp.model),
            candidates: vec![GeminiCandidate {
                index: 0,
                content: Some(GeminiContent {
                    role: Some(String::from("model")),
                    parts,
                }),
                finish_reason: Some(encode_finish_reason(&resp.finish_reason)),
            }],
            usage_metadata: Some(encode_usage(&resp.usage)),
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
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return Ok(Vec::new());
        }

        let wire: GeminiResponse =
            serde_json::from_str(trimmed).map_err(|e| CodecError::InvalidJson(e.to_string()))?;
        let mut events = Vec::new();

        let candidate = single_candidate(wire.candidates)?;
        let (parts, finish_reason) = match candidate {
            Some(cand) => (
                cand.content.map(|c| c.parts).unwrap_or_default(),
                cand.finish_reason,
            ),
            None => (Vec::new(), None),
        };

        if (wire.response_id.is_some() || wire.model_version.is_some())
            && parts.is_empty()
            && finish_reason.is_none()
            && wire.usage_metadata.is_none()
        {
            events.push(StreamEvent::MessageStart {
                id: wire.response_id.unwrap_or_default(),
                model: wire.model_version.unwrap_or_default(),
            });
            return Ok(events);
        }

        let mut tool_index = 0usize;
        let mut has_tool_use = false;

        for part in parts {
            if let Some(fc) = part.function_call {
                has_tool_use = true;
                if fc.name.is_empty() && fc.id.is_none() {
                    if let Some(args) = fc.args {
                        events.push(StreamEvent::ToolCallDelta {
                            index: tool_index,
                            arguments_delta: decode_arguments_delta(&args),
                        });
                    }
                } else {
                    let id = fc
                        .id
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| fc.name.clone());
                    events.push(StreamEvent::ToolCallStart {
                        index: tool_index,
                        id,
                        name: fc.name,
                    });
                    if let Some(args) = fc.args {
                        events.push(StreamEvent::ToolCallDelta {
                            index: tool_index,
                            arguments_delta: args.as_str().to_owned(),
                        });
                    }
                }
                tool_index += 1;
            } else if part.thought == Some(true) {
                events.push(StreamEvent::ThinkingDelta {
                    text: part.text.unwrap_or_default(),
                    signature: part.thought_signature,
                });
            } else if let Some(text) = part.text {
                if !(text.is_empty() && finish_reason.is_some()) {
                    events.push(StreamEvent::TextDelta { text });
                }
            } else {
                return Err(CodecError::UnsupportedFeature(String::from(
                    "unsupported Gemini stream part",
                )));
            }
        }

        if let Some(meta) = wire.usage_metadata {
            events.push(StreamEvent::Usage {
                usage: decode_usage(meta),
            });
        }

        if let Some(reason) = finish_reason {
            events.push(StreamEvent::Done {
                finish_reason: decode_finish_reason(Some(reason), has_tool_use),
            });
        }

        Ok(events)
    }

    fn encode_stream_event(
        &self,
        event: &StreamEvent,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
        let wire = match event {
            StreamEvent::MessageStart { id, model } => GeminiResponse {
                response_id: opt_non_empty(id),
                model_version: opt_non_empty(model),
                candidates: Vec::new(),
                usage_metadata: None,
            },
            StreamEvent::TextDelta { text } => GeminiResponse {
                candidates: vec![GeminiCandidate {
                    index: 0,
                    content: Some(GeminiContent {
                        role: Some(String::from("model")),
                        parts: vec![GeminiPart::text(text.clone())],
                    }),
                    finish_reason: None,
                }],
                ..GeminiResponse::default()
            },
            StreamEvent::ThinkingDelta { text, signature } => GeminiResponse {
                candidates: vec![GeminiCandidate {
                    index: 0,
                    content: Some(GeminiContent {
                        role: Some(String::from("model")),
                        parts: vec![GeminiPart {
                            text: Some(text.clone()),
                            thought: Some(true),
                            thought_signature: signature.clone(),
                            ..GeminiPart::default()
                        }],
                    }),
                    finish_reason: None,
                }],
                ..GeminiResponse::default()
            },
            StreamEvent::ToolCallStart { index: _, id, name } => GeminiResponse {
                candidates: vec![GeminiCandidate {
                    index: 0,
                    content: Some(GeminiContent {
                        role: Some(String::from("model")),
                        parts: vec![GeminiPart {
                            function_call: Some(GeminiFunctionCall {
                                id: opt_non_empty(id),
                                name: name.clone(),
                                args: None,
                            }),
                            ..GeminiPart::default()
                        }],
                    }),
                    finish_reason: None,
                }],
                ..GeminiResponse::default()
            },
            StreamEvent::ToolCallDelta {
                index: _,
                arguments_delta,
            } => GeminiResponse {
                candidates: vec![GeminiCandidate {
                    index: 0,
                    content: Some(GeminiContent {
                        role: Some(String::from("model")),
                        parts: vec![GeminiPart {
                            function_call: Some(GeminiFunctionCall {
                                id: None,
                                name: String::new(),
                                args: Some(encode_arguments_delta(arguments_delta)?),
                            }),
                            ..GeminiPart::default()
                        }],
                    }),
                    finish_reason: None,
                }],
                ..GeminiResponse::default()
            },
            StreamEvent::Usage { usage } => GeminiResponse {
                usage_metadata: Some(encode_usage(usage)),
                ..GeminiResponse::default()
            },
            StreamEvent::Done { finish_reason } => GeminiResponse {
                candidates: vec![GeminiCandidate {
                    index: 0,
                    content: None,
                    finish_reason: Some(encode_finish_reason(finish_reason)),
                }],
                ..GeminiResponse::default()
            },
        };

        let json =
            serde_json::to_string(&wire).map_err(|e| CodecError::InvalidJson(e.to_string()))?;
        Ok(vec![(None, json)])
    }
}

#[cfg(test)]
mod tests {
    use super::GeminiCodec;
    use kairem_ir::{
        CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason,
        Message, ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
    };
    use kairem_sse::{SseDecoder, encode_sse_event};

    #[test]
    fn request_round_trip_preserves_thinking_signature_tool_call_id_and_raw_schema() {
        let codec = GeminiCodec;
        assert_eq!(codec.dialect(), Dialect::Gemini);

        let raw_schema = r#"{"type":"object","properties":{"city":{"type":"string"}},"x_vendor":{"strict":true}}"#;
        let raw_args = r#"{"city":"Hanoi","units":"metric"}"#;

        let req = CanonicalRequest {
            model: String::from("gemini-2.5-pro"),
            system: Some(String::from("Be precise.")),
            messages: vec![
                Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: String::from("Check weather in Hanoi"),
                    }],
                },
                Message {
                    role: Role::Assistant,
                    content: vec![
                        ContentBlock::Thinking {
                            text: String::from("Calling weather tool"),
                            signature: Some(String::from("sig_gemini_01")),
                        },
                        ContentBlock::ToolUse {
                            id: String::from("call_abc"),
                            name: String::from("get_weather"),
                            input: RawJson::from_json_str(raw_args).expect("args"),
                        },
                    ],
                },
                Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        tool_call_id: String::from("call_abc"),
                        content: String::from("29C sunny"),
                        is_error: false,
                    }],
                },
                Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        tool_call_id: String::from("call_err"),
                        content: String::from("timeout"),
                        is_error: true,
                    }],
                },
            ],
            tools: vec![ToolDef {
                name: String::from("get_weather"),
                description: Some(String::from("Fetch current weather")),
                input_schema: RawJson::from_json_str(raw_schema).expect("schema"),
            }],
            max_tokens: Some(1024),
            temperature: Some(0.25),
            stream: true,
        };

        let wire = codec.encode_request(&req).expect("encode request");
        let wire_str = std::str::from_utf8(&wire).expect("utf8");
        assert!(wire_str.contains(raw_schema));
        assert!(wire_str.contains(raw_args));
        assert!(wire_str.contains(r#""thoughtSignature":"sig_gemini_01""#));
        assert!(wire_str.contains(r#""role":"model""#));
        assert!(wire_str.contains(r#""name":"get_weather""#));

        let decoded = codec.decode_request(&wire).expect("decode request");
        assert_eq!(decoded, req);
    }

    #[test]
    fn decode_request_handles_omitted_model_and_deterministic_tool_id_fallback() {
        let codec = GeminiCodec;
        let payload = br#"{
            "contents": [
                {"role": "user", "parts": [{"text": "Hi"}]},
                {"role": "model", "parts": [{"functionCall": {"name": "lookup", "args": {"k": 1}}}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "lookup", "response": {"content": "ok"}}}]}
            ],
            "tools": [{"functionDeclarations": [{"name": "lookup"}]}]
        }"#;

        let req = codec.decode_request(payload).expect("decode");
        assert_eq!(req.model, "");
        assert!(!req.stream);
        assert_eq!(req.tools[0].input_schema.as_str(), "{}");
        assert_eq!(req.messages[1].role, Role::Assistant);
        assert_eq!(
            req.messages[1].content[0],
            ContentBlock::ToolUse {
                id: String::from("lookup"),
                name: String::from("lookup"),
                input: RawJson::from_json_str(r#"{"k": 1}"#).expect("args"),
            }
        );
        assert_eq!(req.messages[2].role, Role::Tool);
        assert_eq!(
            req.messages[2].content[0],
            ContentBlock::ToolResult {
                tool_call_id: String::from("lookup"),
                content: String::from("ok"),
                is_error: false,
            }
        );
    }

    #[test]
    fn response_round_trip_and_finish_reason_tool_call_normalization() {
        let codec = GeminiCodec;
        let wire_tool_resp = br#"{
            "responseId": "resp_gem_1",
            "modelVersion": "gemini-2.5-flash",
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": "Need tool", "thought": true, "thoughtSignature": "sig_t"},
                        {"functionCall": {"id": "fc_1", "name": "calc", "args": {"x": 2}}}
                    ]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 12,
                "candidatesTokenCount": 8,
                "totalTokenCount": 25,
                "thoughtsTokenCount": 5,
                "cachedContentTokenCount": 4
            }
        }"#;

        let decoded = codec.decode_response(wire_tool_resp).expect("decode");
        assert_eq!(decoded.id, "resp_gem_1");
        assert_eq!(decoded.model, "gemini-2.5-flash");
        assert_eq!(decoded.finish_reason, FinishReason::ToolCalls);
        assert_eq!(
            decoded.usage,
            Usage {
                prompt_tokens: 12,
                completion_tokens: 8,
                total_tokens: 25,
                reasoning_tokens: Some(5),
                cache_read_tokens: Some(4),
            }
        );

        let reencoded = codec.encode_response(&decoded).expect("reencode");
        let round_tripped = codec.decode_response(&reencoded).expect("round-trip");
        assert_eq!(round_tripped, decoded);

        for (wire_reason, expected) in [
            ("STOP", FinishReason::Stop),
            ("MAX_TOKENS", FinishReason::Length),
            ("SAFETY", FinishReason::ContentFilter),
            ("RECITATION", FinishReason::ContentFilter),
            ("BLOCKLIST", FinishReason::ContentFilter),
            (
                "MALFORMED_FUNCTION_CALL",
                FinishReason::Other(String::from("MALFORMED_FUNCTION_CALL")),
            ),
        ] {
            let body = format!(
                r#"{{"candidates":[{{"content":{{"role":"model","parts":[{{"text":"ok"}}]}},"finishReason":"{wire_reason}"}}]}}"#
            );
            let resp = codec
                .decode_response(body.as_bytes())
                .expect("decode finish reason");
            assert_eq!(resp.finish_reason, expected);
        }
    }

    #[test]
    fn streaming_round_trip_one_byte_sse_decoder_and_multibyte_utf8() {
        let codec = GeminiCodec;
        let expected_events = vec![
            StreamEvent::MessageStart {
                id: String::from("resp_stream_1"),
                model: String::from("gemini-2.5-pro"),
            },
            StreamEvent::ThinkingDelta {
                text: String::from("Đang suy nghĩ 🌊"),
                signature: Some(String::from("sig_stream")),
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
                    prompt_tokens: 10,
                    completion_tokens: 15,
                    total_tokens: 30,
                    reasoning_tokens: Some(5),
                    cache_read_tokens: Some(3),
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

        // Combined upstream chunk containing functionCall + usage + STOP normalizes to ToolCalls.
        let combined = br#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"ping","args":{"n":1}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"totalTokenCount":5}}"#;
        let combined_events = codec
            .decode_stream_event(None, combined)
            .expect("decode combined");
        assert_eq!(
            combined_events,
            vec![
                StreamEvent::ToolCallStart {
                    index: 0,
                    id: String::from("ping"),
                    name: String::from("ping"),
                },
                StreamEvent::ToolCallDelta {
                    index: 0,
                    arguments_delta: String::from(r#"{"n":1}"#),
                },
                StreamEvent::Usage {
                    usage: Usage {
                        prompt_tokens: 3,
                        completion_tokens: 2,
                        total_tokens: 5,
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
    fn errors_on_invalid_utf8_json_missing_fields_and_unsupported_parts() {
        let codec = GeminiCodec;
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
            codec.decode_request(b"{}").expect_err("missing contents"),
            CodecError::MissingField("contents")
        );
        assert_eq!(
            codec
                .decode_response(b"{}")
                .expect_err("missing candidates"),
            CodecError::MissingField("candidates")
        );
        assert!(matches!(
            codec
                .decode_request(br#"{"contents":[{"role":"user","parts":[{"inlineData":{}}]}]}"#)
                .expect_err("unsupported part"),
            CodecError::UnsupportedFeature(_)
        ));

        let resp = CanonicalResponse {
            id: String::from("id_1"),
            model: String::from("gemini-2.5-pro"),
            message: Message {
                role: Role::Assistant,
                content: vec![ContentBlock::Text {
                    text: String::from("ok"),
                }],
            },
            finish_reason: FinishReason::Length,
            usage: Usage::default(),
        };
        let encoded = codec.encode_response(&resp).expect("encode");
        assert_eq!(codec.decode_response(&encoded).expect("decode"), resp);
    }
}
