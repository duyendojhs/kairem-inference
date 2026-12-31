//! Canonical IR v1 types and protocol codec trait (ADR-002, I-05, I-06).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

/// Validated raw JSON payload preserved without full DOM expansion (ADR-002).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RawJson(Box<RawValue>);

impl RawJson {
    /// Validates `raw` as JSON syntax and stores it without building a DOM tree.
    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        RawValue::from_string(raw.to_owned()).map(Self)
    }

    /// Returns the underlying raw JSON string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.get()
    }

    /// Consumes the wrapper and returns the boxed `serde_json::value::RawValue`.
    #[must_use]
    pub fn into_inner(self) -> Box<RawValue> {
        self.0
    }
}

impl PartialEq for RawJson {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for RawJson {}

/// Supported wire protocol dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    OpenAi,
    Anthropic,
    Gemini,
    Ollama,
}

impl Dialect {
    /// Returns the canonical lowercase dialect identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
        }
    }

    /// Parses an exact lowercase dialect name.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "openai" => Some(Self::OpenAi),
            "anthropic" => Some(Self::Anthropic),
            "gemini" => Some(Self::Gemini),
            "ollama" => Some(Self::Ollama),
            _ => None,
        }
    }
}

/// Conversational role in a canonical message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

/// Typed content segment within a canonical message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Thinking {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    ToolUse {
        id: String,
        name: String,
        input: RawJson,
    },
    ToolResult {
        tool_call_id: String,
        content: String,
        #[serde(default)]
        is_error: bool,
    },
}

/// A single turn in a canonical conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: Vec<ContentBlock>,
}

/// Tool definition carrying an opaque JSON Schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: RawJson,
}

/// Normalized completion termination reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinishReason {
    Stop,
    Length,
    ToolCalls,
    ContentFilter,
    Other(String),
}

/// Token accounting metrics for a completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
}

/// Protocol-independent inference request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanonicalRequest {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<ToolDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub stream: bool,
}

/// Protocol-independent inference response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalResponse {
    pub id: String,
    pub model: String,
    pub message: Message,
    pub finish_reason: FinishReason,
    pub usage: Usage,
}

/// Protocol-independent incremental stream event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamEvent {
    MessageStart {
        id: String,
        model: String,
    },
    TextDelta {
        text: String,
    },
    ThinkingDelta {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    ToolCallStart {
        index: usize,
        id: String,
        name: String,
    },
    ToolCallDelta {
        index: usize,
        arguments_delta: String,
    },
    Usage {
        usage: Usage,
    },
    Done {
        finish_reason: FinishReason,
    },
}

/// Error returned when translating between wire protocols and Canonical IR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    InvalidJson(String),
    MissingField(&'static str),
    UnsupportedFeature(String),
    InvalidUtf8,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(msg) => write!(f, "invalid JSON: {msg}"),
            Self::MissingField(field) => write!(f, "missing required field: {field}"),
            Self::UnsupportedFeature(feat) => write!(f, "unsupported feature: {feat}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 sequence"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Bidirectional translator between a concrete wire dialect and Canonical IR v1.
pub trait ProtocolCodec {
    fn dialect(&self) -> Dialect;
    fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError>;
    fn encode_request(&self, req: &CanonicalRequest) -> Result<Vec<u8>, CodecError>;
    fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError>;
    fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError>;
    fn decode_stream_event(
        &self,
        event_name: Option<&str>,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, CodecError>;
    fn encode_stream_event(
        &self,
        event: &StreamEvent,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_json_validates_preserves_exact_text_and_compares_by_slice() {
        let schema = r#"{"type":"object","x_vendor":{"nested":[1,true,null]}}"#;
        let a = RawJson::from_json_str(schema).expect("valid JSON");
        let b = RawJson::from_json_str(schema).expect("valid JSON");
        let c = RawJson::from_json_str(r#"{"type": "object"}"#).expect("valid JSON");

        assert_eq!(a.as_str(), schema);
        assert_eq!(a, b);
        assert_ne!(a, c);

        let serialized = serde_json::to_string(&a).expect("serialize");
        assert_eq!(serialized, schema);
        let deserialized: RawJson = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(deserialized, a);
        assert_eq!(deserialized.into_inner().get(), schema);

        assert!(RawJson::from_json_str("{invalid").is_err());
        assert!(RawJson::from_json_str("").is_err());
    }

    #[test]
    fn dialect_round_trip_and_exact_lowercase_parsing() {
        let cases = [
            (Dialect::OpenAi, "openai"),
            (Dialect::Anthropic, "anthropic"),
            (Dialect::Gemini, "gemini"),
            (Dialect::Ollama, "ollama"),
        ];
        for (dialect, name) in cases {
            assert_eq!(dialect.as_str(), name);
            assert_eq!(Dialect::from_name(name), Some(dialect));
            let json = serde_json::to_string(&dialect).expect("serialize");
            assert_eq!(json, format!("\"{name}\""));
            let back: Dialect = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, dialect);
        }
        assert_eq!(Dialect::from_name("OpenAI"), None);
        assert_eq!(Dialect::from_name("OPENAI"), None);
        assert_eq!(Dialect::from_name(""), None);
        assert_eq!(Dialect::from_name("unknown"), None);
    }

    #[test]
    fn canonical_request_response_and_stream_events_round_trip() {
        let input_schema =
            RawJson::from_json_str(r#"{"type":"object","properties":{"city":{"type":"string"}}}"#)
                .expect("schema");
        let tool_input = RawJson::from_json_str(r#"{"city":"Hanoi"}"#).expect("input");

        let req = CanonicalRequest {
            model: String::from("gpt-5"),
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
                            text: String::from("Need weather tool"),
                            signature: Some(String::from("sig_123")),
                        },
                        ContentBlock::ToolUse {
                            id: String::from("call_1"),
                            name: String::from("get_weather"),
                            input: tool_input,
                        },
                    ],
                },
                Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        tool_call_id: String::from("call_1"),
                        content: String::from("28C"),
                        is_error: false,
                    }],
                },
            ],
            tools: vec![ToolDef {
                name: String::from("get_weather"),
                description: Some(String::from("Fetch weather")),
                input_schema,
            }],
            max_tokens: Some(512),
            temperature: Some(0.25),
            stream: true,
        };

        let req_json = serde_json::to_vec(&req).expect("serialize req");
        let req_back: CanonicalRequest = serde_json::from_slice(&req_json).expect("deserialize");
        assert_eq!(req_back, req);

        let resp = CanonicalResponse {
            id: String::from("resp_1"),
            model: String::from("gpt-5"),
            message: Message {
                role: Role::Assistant,
                content: vec![ContentBlock::Text {
                    text: String::from("It is 28C."),
                }],
            },
            finish_reason: FinishReason::Stop,
            usage: Usage {
                prompt_tokens: 10,
                completion_tokens: 5,
                total_tokens: 15,
                reasoning_tokens: Some(2),
                cache_read_tokens: Some(4),
            },
        };
        let resp_json = serde_json::to_vec(&resp).expect("serialize resp");
        let resp_back: CanonicalResponse = serde_json::from_slice(&resp_json).expect("deserialize");
        assert_eq!(resp_back, resp);
        assert_eq!(Usage::default().total_tokens, 0);

        let events = vec![
            StreamEvent::MessageStart {
                id: String::from("m1"),
                model: String::from("gpt-5"),
            },
            StreamEvent::ThinkingDelta {
                text: String::from("hmm"),
                signature: None,
            },
            StreamEvent::ToolCallStart {
                index: 0,
                id: String::from("c1"),
                name: String::from("get_weather"),
            },
            StreamEvent::ToolCallDelta {
                index: 0,
                arguments_delta: String::from(r#"{"city":"Hanoi"}"#),
            },
            StreamEvent::TextDelta {
                text: String::from("28C"),
            },
            StreamEvent::Usage { usage: resp.usage },
            StreamEvent::Done {
                finish_reason: FinishReason::Other(String::from("custom")),
            },
        ];
        let ev_json = serde_json::to_vec(&events).expect("serialize events");
        let ev_back: Vec<StreamEvent> = serde_json::from_slice(&ev_json).expect("deserialize");
        assert_eq!(ev_back, events);
    }

    #[test]
    fn codec_error_display_covers_all_variants() {
        assert_eq!(
            CodecError::InvalidJson(String::from("eof")).to_string(),
            "invalid JSON: eof"
        );
        assert_eq!(
            CodecError::MissingField("model").to_string(),
            "missing required field: model"
        );
        assert_eq!(
            CodecError::UnsupportedFeature(String::from("audio")).to_string(),
            "unsupported feature: audio"
        );
        assert_eq!(
            CodecError::InvalidUtf8.to_string(),
            "invalid UTF-8 sequence"
        );
    }

    #[test]
    fn protocol_codec_trait_is_implementable_and_object_safe() {
        struct EchoCodec;

        impl ProtocolCodec for EchoCodec {
            fn dialect(&self) -> Dialect {
                Dialect::OpenAi
            }
            fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError> {
                serde_json::from_slice(payload).map_err(|e| CodecError::InvalidJson(e.to_string()))
            }
            fn encode_request(&self, req: &CanonicalRequest) -> Result<Vec<u8>, CodecError> {
                serde_json::to_vec(req).map_err(|e| CodecError::InvalidJson(e.to_string()))
            }
            fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError> {
                serde_json::from_slice(payload).map_err(|e| CodecError::InvalidJson(e.to_string()))
            }
            fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError> {
                serde_json::to_vec(resp).map_err(|e| CodecError::InvalidJson(e.to_string()))
            }
            fn decode_stream_event(
                &self,
                _event_name: Option<&str>,
                data: &[u8],
            ) -> Result<Vec<StreamEvent>, CodecError> {
                let text = std::str::from_utf8(data).map_err(|_| CodecError::InvalidUtf8)?;
                Ok(vec![StreamEvent::TextDelta {
                    text: text.to_owned(),
                }])
            }
            fn encode_stream_event(
                &self,
                event: &StreamEvent,
            ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
                let encoded = serde_json::to_string(event)
                    .map_err(|e| CodecError::InvalidJson(e.to_string()))?;
                Ok(vec![(Some("message"), encoded)])
            }
        }

        let codec: &dyn ProtocolCodec = &EchoCodec;
        assert_eq!(codec.dialect(), Dialect::OpenAi);
        let decoded = codec
            .decode_stream_event(None, b"hi")
            .expect("decode stream");
        assert_eq!(
            decoded,
            vec![StreamEvent::TextDelta {
                text: String::from("hi")
            }]
        );
        let encoded = codec
            .encode_stream_event(&decoded[0])
            .expect("encode stream");
        assert_eq!(encoded.len(), 1);
        assert_eq!(encoded[0].0, Some("message"));
    }
}
