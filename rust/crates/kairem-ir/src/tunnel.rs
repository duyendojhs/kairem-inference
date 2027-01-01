//! Reverse-tunnel binary and JSON wire protocol frames for `kairem-node` (ADR-007, I-01, I-07).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Dialect, Usage};

/// Wire protocol version for tunnel frames.
pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;

/// Maximum permitted serialized tunnel frame size in bytes (1 MiB).
pub const MAX_TUNNEL_FRAME_BYTES: usize = 1_048_576;

/// Maximum number of local models a node may register in a single frame.
pub const MAX_REGISTERED_MODELS: usize = 64;

/// Maximum byte length of wire identifiers (`model_id`, `session_id`, `request_id`).
pub const MAX_ID_LEN: usize = 128;

/// Maximum byte length of wire error or revocation messages.
pub const MAX_ERROR_MESSAGE_LEN: usize = 256;

const TAG_REGISTER_MODELS: u8 = 0x01;
const TAG_ACK: u8 = 0x02;
const TAG_HEARTBEAT: u8 = 0x03;
const TAG_HEARTBEAT_ACK: u8 = 0x04;
const TAG_STREAM_OPEN: u8 = 0x05;
const TAG_STREAM_CHUNK: u8 = 0x06;
const TAG_STREAM_END: u8 = 0x07;
const TAG_STREAM_CANCEL: u8 = 0x08;
const TAG_STREAM_ERROR: u8 = 0x09;
const TAG_REVOKE: u8 = 0x0A;

const DIALECT_TAG_OPENAI: u8 = 1;
const DIALECT_TAG_ANTHROPIC: u8 = 2;
const DIALECT_TAG_GEMINI: u8 = 3;
const DIALECT_TAG_OLLAMA: u8 = 4;

const STREAM_OPEN_HEADER_LEN: usize = 7;
const STREAM_CHUNK_HEADER_LEN: usize = 4;

/// Local inference runtime dialect exposed by a `kairem-node` worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LocalBackendKind {
    Ollama,
    OpenAiCompatible,
}

impl LocalBackendKind {
    /// Returns the wire protocol dialect spoken by this local backend kind.
    #[must_use]
    pub const fn dialect(self) -> Dialect {
        match self {
            Self::Ollama => Dialect::Ollama,
            Self::OpenAiCompatible => Dialect::OpenAi,
        }
    }
}

/// Capability descriptor advertised by a remote node for a locally hosted model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalModelSpec {
    pub model_id: String,
    pub backend: LocalBackendKind,
    pub max_context_tokens: u32,
    pub supports_tools: bool,
    pub supports_vision: bool,
    pub supports_structured_json: bool,
}

impl LocalModelSpec {
    /// Validates identifier syntax and capability bounds.
    pub fn validate(&self) -> Result<(), TunnelFrameError> {
        validate_identifier(&self.model_id)?;
        if self.max_context_tokens == 0 {
            return Err(TunnelFrameError::InvalidModelSpec);
        }
        Ok(())
    }
}

/// Errors produced when validating, encoding, or decoding tunnel frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelFrameError {
    EmptyFrame,
    UnsupportedVersion(u8),
    UnknownFrameTag(u8),
    FrameTooLarge { len: usize, max: usize },
    TruncatedFrame,
    InvalidIdentifier,
    InvalidModelSpec,
    TooManyModels { count: usize, max: usize },
    DuplicateModelId,
    InvalidDialectTag(u8),
    InvalidMessage,
    InvalidJson,
    InvalidUtf8,
    ModelMismatch,
}

impl fmt::Display for TunnelFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => f.write_str("tunnel frame must not be empty"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported tunnel protocol version: {version}")
            }
            Self::UnknownFrameTag(tag) => write!(f, "unknown tunnel frame tag: 0x{tag:02x}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "tunnel frame size {len} exceeds maximum {max} bytes")
            }
            Self::TruncatedFrame => f.write_str("tunnel frame is truncated"),
            Self::InvalidIdentifier => f.write_str("invalid tunnel identifier"),
            Self::InvalidModelSpec => f.write_str("invalid local model specification"),
            Self::TooManyModels { count, max } => {
                write!(f, "registered model count {count} exceeds maximum {max}")
            }
            Self::DuplicateModelId => f.write_str("duplicate model identifier in registration"),
            Self::InvalidDialectTag(tag) => write!(f, "invalid tunnel dialect tag: {tag}"),
            Self::InvalidMessage => f.write_str("invalid tunnel control message field"),
            Self::InvalidJson => f.write_str("invalid tunnel frame JSON payload"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in tunnel frame identifier"),
            Self::ModelMismatch => f.write_str("payload model does not match target model"),
        }
    }
}

impl std::error::Error for TunnelFrameError {}

/// Reverse-tunnel control and streaming data frames exchanged between gateway and node.
///
/// `fmt::Debug` redacts raw `StreamOpen.payload` and `StreamChunk.chunk` bytes to
/// satisfy Zero-Payload-Retention (`I-01`) and secret redaction (`I-02`).
#[derive(Clone, PartialEq, Eq)]
pub enum TunnelFrame {
    RegisterModels {
        models: Vec<LocalModelSpec>,
    },
    Ack {
        session_id: String,
        heartbeat_interval_ms: u64,
        accepted_models: usize,
    },
    Heartbeat {
        seq: u64,
        timestamp_ms: u64,
    },
    HeartbeatAck {
        seq: u64,
    },
    StreamOpen {
        request_id: String,
        model_id: String,
        target_dialect: Dialect,
        payload: Vec<u8>,
    },
    StreamChunk {
        request_id: String,
        chunk: Vec<u8>,
    },
    StreamEnd {
        request_id: String,
        usage: Option<Usage>,
    },
    StreamCancel {
        request_id: String,
    },
    StreamError {
        request_id: String,
        status: u16,
        message: String,
    },
    Revoke {
        reason: String,
    },
}

struct RedactedBytes(usize);

impl fmt::Debug for RedactedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[redacted; {} bytes]", self.0)
    }
}

impl fmt::Debug for TunnelFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegisterModels { models } => f
                .debug_struct("RegisterModels")
                .field("models", models)
                .finish(),
            Self::Ack {
                session_id,
                heartbeat_interval_ms,
                accepted_models,
            } => f
                .debug_struct("Ack")
                .field("session_id", session_id)
                .field("heartbeat_interval_ms", heartbeat_interval_ms)
                .field("accepted_models", accepted_models)
                .finish(),
            Self::Heartbeat { seq, timestamp_ms } => f
                .debug_struct("Heartbeat")
                .field("seq", seq)
                .field("timestamp_ms", timestamp_ms)
                .finish(),
            Self::HeartbeatAck { seq } => f.debug_struct("HeartbeatAck").field("seq", seq).finish(),
            Self::StreamOpen {
                request_id,
                model_id,
                target_dialect,
                payload,
            } => f
                .debug_struct("StreamOpen")
                .field("request_id", request_id)
                .field("model_id", model_id)
                .field("target_dialect", target_dialect)
                .field("payload", &RedactedBytes(payload.len()))
                .finish(),
            Self::StreamChunk { request_id, chunk } => f
                .debug_struct("StreamChunk")
                .field("request_id", request_id)
                .field("chunk", &RedactedBytes(chunk.len()))
                .finish(),
            Self::StreamEnd { request_id, usage } => f
                .debug_struct("StreamEnd")
                .field("request_id", request_id)
                .field("usage", usage)
                .finish(),
            Self::StreamCancel { request_id } => f
                .debug_struct("StreamCancel")
                .field("request_id", request_id)
                .finish(),
            Self::StreamError {
                request_id,
                status,
                message,
            } => f
                .debug_struct("StreamError")
                .field("request_id", request_id)
                .field("status", status)
                .field("message", message)
                .finish(),
            Self::Revoke { reason } => f.debug_struct("Revoke").field("reason", reason).finish(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterModelsBody {
    models: Vec<LocalModelSpec>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBody {
    session_id: String,
    heartbeat_interval_ms: u64,
    accepted_models: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatBody {
    seq: u64,
    timestamp_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatAckBody {
    seq: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamEndBody {
    request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    usage: Option<Usage>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamCancelBody {
    request_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamErrorBody {
    request_id: String,
    status: u16,
    message: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    reason: String,
}

#[derive(Serialize)]
struct RegisterModelsBodyRef<'a> {
    models: &'a [LocalModelSpec],
}

#[derive(Serialize)]
struct AckBodyRef<'a> {
    session_id: &'a str,
    heartbeat_interval_ms: u64,
    accepted_models: usize,
}

#[derive(Serialize)]
struct StreamEndBodyRef<'a> {
    request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Usage>,
}

#[derive(Serialize)]
struct StreamCancelBodyRef<'a> {
    request_id: &'a str,
}

#[derive(Serialize)]
struct StreamErrorBodyRef<'a> {
    request_id: &'a str,
    status: u16,
    message: &'a str,
}

#[derive(Serialize)]
struct RevokeBodyRef<'a> {
    reason: &'a str,
}

impl TunnelFrame {
    /// Validates and serializes this frame into its versioned wire representation.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, TunnelFrameError> {
        self.validate()?;
        match self {
            Self::RegisterModels { models } => {
                encode_json_frame(TAG_REGISTER_MODELS, &RegisterModelsBodyRef { models })
            }
            Self::Ack {
                session_id,
                heartbeat_interval_ms,
                accepted_models,
            } => encode_json_frame(
                TAG_ACK,
                &AckBodyRef {
                    session_id,
                    heartbeat_interval_ms: *heartbeat_interval_ms,
                    accepted_models: *accepted_models,
                },
            ),
            Self::Heartbeat { seq, timestamp_ms } => encode_json_frame(
                TAG_HEARTBEAT,
                &HeartbeatBody {
                    seq: *seq,
                    timestamp_ms: *timestamp_ms,
                },
            ),
            Self::HeartbeatAck { seq } => {
                encode_json_frame(TAG_HEARTBEAT_ACK, &HeartbeatAckBody { seq: *seq })
            }
            Self::StreamOpen {
                request_id,
                model_id,
                target_dialect,
                payload,
            } => encode_stream_open(request_id, model_id, *target_dialect, payload),
            Self::StreamChunk { request_id, chunk } => encode_stream_chunk(request_id, chunk),
            Self::StreamEnd { request_id, usage } => encode_json_frame(
                TAG_STREAM_END,
                &StreamEndBodyRef {
                    request_id,
                    usage: *usage,
                },
            ),
            Self::StreamCancel { request_id } => {
                encode_json_frame(TAG_STREAM_CANCEL, &StreamCancelBodyRef { request_id })
            }
            Self::StreamError {
                request_id,
                status,
                message,
            } => encode_json_frame(
                TAG_STREAM_ERROR,
                &StreamErrorBodyRef {
                    request_id,
                    status: *status,
                    message,
                },
            ),
            Self::Revoke { reason } => encode_json_frame(TAG_REVOKE, &RevokeBodyRef { reason }),
        }
    }

    /// Decodes and validates a versioned tunnel wire frame.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, TunnelFrameError> {
        let tag = decode_header(bytes)?;
        let body = &bytes[2..];
        let frame = match tag {
            TAG_REGISTER_MODELS => {
                let parsed: RegisterModelsBody = decode_json_body(body)?;
                Self::RegisterModels {
                    models: parsed.models,
                }
            }
            TAG_ACK => {
                let parsed: AckBody = decode_json_body(body)?;
                Self::Ack {
                    session_id: parsed.session_id,
                    heartbeat_interval_ms: parsed.heartbeat_interval_ms,
                    accepted_models: parsed.accepted_models,
                }
            }
            TAG_HEARTBEAT => {
                let parsed: HeartbeatBody = decode_json_body(body)?;
                Self::Heartbeat {
                    seq: parsed.seq,
                    timestamp_ms: parsed.timestamp_ms,
                }
            }
            TAG_HEARTBEAT_ACK => {
                let parsed: HeartbeatAckBody = decode_json_body(body)?;
                Self::HeartbeatAck { seq: parsed.seq }
            }
            TAG_STREAM_OPEN => return decode_stream_open(bytes),
            TAG_STREAM_CHUNK => return decode_stream_chunk(bytes),
            TAG_STREAM_END => {
                let parsed: StreamEndBody = decode_json_body(body)?;
                Self::StreamEnd {
                    request_id: parsed.request_id,
                    usage: parsed.usage,
                }
            }
            TAG_STREAM_CANCEL => {
                let parsed: StreamCancelBody = decode_json_body(body)?;
                Self::StreamCancel {
                    request_id: parsed.request_id,
                }
            }
            TAG_STREAM_ERROR => {
                let parsed: StreamErrorBody = decode_json_body(body)?;
                Self::StreamError {
                    request_id: parsed.request_id,
                    status: parsed.status,
                    message: parsed.message,
                }
            }
            TAG_REVOKE => {
                let parsed: RevokeBody = decode_json_body(body)?;
                Self::Revoke {
                    reason: parsed.reason,
                }
            }
            unknown => return Err(TunnelFrameError::UnknownFrameTag(unknown)),
        };

        frame.validate()?;
        Ok(frame)
    }

    fn validate(&self) -> Result<(), TunnelFrameError> {
        match self {
            Self::RegisterModels { models } => {
                if models.len() > MAX_REGISTERED_MODELS {
                    return Err(TunnelFrameError::TooManyModels {
                        count: models.len(),
                        max: MAX_REGISTERED_MODELS,
                    });
                }
                let mut seen = BTreeSet::new();
                for spec in models {
                    spec.validate()?;
                    if !seen.insert(spec.model_id.as_str()) {
                        return Err(TunnelFrameError::DuplicateModelId);
                    }
                }
                Ok(())
            }
            Self::Ack {
                session_id,
                heartbeat_interval_ms,
                accepted_models,
            } => {
                validate_identifier(session_id)?;
                if *heartbeat_interval_ms == 0 {
                    return Err(TunnelFrameError::InvalidMessage);
                }
                if *accepted_models > MAX_REGISTERED_MODELS {
                    return Err(TunnelFrameError::TooManyModels {
                        count: *accepted_models,
                        max: MAX_REGISTERED_MODELS,
                    });
                }
                Ok(())
            }
            Self::Heartbeat { .. } | Self::HeartbeatAck { .. } => Ok(()),
            Self::StreamOpen {
                request_id,
                model_id,
                ..
            } => {
                validate_identifier(request_id)?;
                validate_identifier(model_id)?;
                Ok(())
            }
            Self::StreamChunk { request_id, .. }
            | Self::StreamEnd { request_id, .. }
            | Self::StreamCancel { request_id } => validate_identifier(request_id),
            Self::StreamError {
                request_id,
                status,
                message,
            } => {
                validate_identifier(request_id)?;
                if !(400..=599).contains(status) {
                    return Err(TunnelFrameError::InvalidMessage);
                }
                validate_message_text(message, false)
            }
            Self::Revoke { reason } => validate_message_text(reason, true),
        }
    }
}

#[inline]
fn decode_header(bytes: &[u8]) -> Result<u8, TunnelFrameError> {
    if bytes.is_empty() {
        return Err(TunnelFrameError::EmptyFrame);
    }
    validate_frame_len(bytes.len())?;
    if bytes[0] != TUNNEL_PROTOCOL_VERSION {
        return Err(TunnelFrameError::UnsupportedVersion(bytes[0]));
    }
    if bytes.len() < 2 {
        return Err(TunnelFrameError::TruncatedFrame);
    }
    Ok(bytes[1])
}

#[inline]
fn validate_frame_len(len: usize) -> Result<(), TunnelFrameError> {
    if len > MAX_TUNNEL_FRAME_BYTES {
        return Err(TunnelFrameError::FrameTooLarge {
            len,
            max: MAX_TUNNEL_FRAME_BYTES,
        });
    }
    Ok(())
}

fn validate_identifier_bytes(bytes: &[u8]) -> Result<(), TunnelFrameError> {
    if bytes.is_empty()
        || bytes.len() > MAX_ID_LEN
        || !bytes.iter().all(|b| (0x21..=0x7E).contains(b))
    {
        return Err(TunnelFrameError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_identifier(id: &str) -> Result<(), TunnelFrameError> {
    validate_identifier_bytes(id.as_bytes())
}

fn validate_message_text(text: &str, require_non_empty: bool) -> Result<(), TunnelFrameError> {
    if (require_non_empty && text.is_empty())
        || text.len() > MAX_ERROR_MESSAGE_LEN
        || text.chars().any(char::is_control)
    {
        return Err(TunnelFrameError::InvalidMessage);
    }
    Ok(())
}

const fn dialect_to_tag(dialect: Dialect) -> u8 {
    match dialect {
        Dialect::OpenAi => DIALECT_TAG_OPENAI,
        Dialect::Anthropic => DIALECT_TAG_ANTHROPIC,
        Dialect::Gemini => DIALECT_TAG_GEMINI,
        Dialect::Ollama => DIALECT_TAG_OLLAMA,
    }
}

const fn dialect_from_tag(tag: u8) -> Result<Dialect, TunnelFrameError> {
    match tag {
        DIALECT_TAG_OPENAI => Ok(Dialect::OpenAi),
        DIALECT_TAG_ANTHROPIC => Ok(Dialect::Anthropic),
        DIALECT_TAG_GEMINI => Ok(Dialect::Gemini),
        DIALECT_TAG_OLLAMA => Ok(Dialect::Ollama),
        other => Err(TunnelFrameError::InvalidDialectTag(other)),
    }
}

fn encode_json_frame<T: Serialize>(tag: u8, body: &T) -> Result<Vec<u8>, TunnelFrameError> {
    let mut out = Vec::with_capacity(64);
    out.push(TUNNEL_PROTOCOL_VERSION);
    out.push(tag);
    serde_json::to_writer(&mut out, body).map_err(|_| TunnelFrameError::InvalidJson)?;
    validate_frame_len(out.len())?;
    Ok(out)
}

fn decode_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, TunnelFrameError> {
    serde_json::from_slice(body).map_err(|_| TunnelFrameError::InvalidJson)
}

fn encode_stream_open(
    request_id: &str,
    model_id: &str,
    target_dialect: Dialect,
    payload: &[u8],
) -> Result<Vec<u8>, TunnelFrameError> {
    let total_len = STREAM_OPEN_HEADER_LEN
        .checked_add(request_id.len())
        .and_then(|n| n.checked_add(model_id.len()))
        .and_then(|n| n.checked_add(payload.len()))
        .unwrap_or(usize::MAX);
    validate_frame_len(total_len)?;

    let req_len =
        u16::try_from(request_id.len()).map_err(|_| TunnelFrameError::InvalidIdentifier)?;
    let model_len =
        u16::try_from(model_id.len()).map_err(|_| TunnelFrameError::InvalidIdentifier)?;

    let mut out = Vec::with_capacity(total_len);
    out.push(TUNNEL_PROTOCOL_VERSION);
    out.push(TAG_STREAM_OPEN);
    out.push(dialect_to_tag(target_dialect));
    out.extend_from_slice(&req_len.to_be_bytes());
    out.extend_from_slice(&model_len.to_be_bytes());
    out.extend_from_slice(request_id.as_bytes());
    out.extend_from_slice(model_id.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_stream_open(bytes: &[u8]) -> Result<TunnelFrame, TunnelFrameError> {
    if bytes.len() < STREAM_OPEN_HEADER_LEN {
        return Err(TunnelFrameError::TruncatedFrame);
    }
    let target_dialect = dialect_from_tag(bytes[2])?;
    let req_len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    let model_len = usize::from(u16::from_be_bytes([bytes[5], bytes[6]]));

    let req_end = STREAM_OPEN_HEADER_LEN
        .checked_add(req_len)
        .ok_or(TunnelFrameError::TruncatedFrame)?;
    let model_end = req_end
        .checked_add(model_len)
        .ok_or(TunnelFrameError::TruncatedFrame)?;
    if model_end > bytes.len() {
        return Err(TunnelFrameError::TruncatedFrame);
    }

    let request_id = std::str::from_utf8(&bytes[STREAM_OPEN_HEADER_LEN..req_end])
        .map_err(|_| TunnelFrameError::InvalidUtf8)?;
    validate_identifier(request_id)?;
    let model_id = std::str::from_utf8(&bytes[req_end..model_end])
        .map_err(|_| TunnelFrameError::InvalidUtf8)?;
    validate_identifier(model_id)?;

    Ok(TunnelFrame::StreamOpen {
        request_id: request_id.to_owned(),
        model_id: model_id.to_owned(),
        target_dialect,
        payload: bytes[model_end..].to_vec(),
    })
}

fn encode_stream_chunk_into(
    request_id: &str,
    chunk: &[u8],
    out: &mut [u8],
) -> Result<usize, TunnelFrameError> {
    let total_len = STREAM_CHUNK_HEADER_LEN
        .checked_add(request_id.len())
        .and_then(|n| n.checked_add(chunk.len()))
        .unwrap_or(usize::MAX);
    validate_frame_len(total_len)?;

    let req_len =
        u16::try_from(request_id.len()).map_err(|_| TunnelFrameError::InvalidIdentifier)?;
    if out.len() < total_len {
        return Err(TunnelFrameError::TruncatedFrame);
    }

    out[0] = TUNNEL_PROTOCOL_VERSION;
    out[1] = TAG_STREAM_CHUNK;
    let len_bytes = req_len.to_be_bytes();
    out[2] = len_bytes[0];
    out[3] = len_bytes[1];
    let req_end = STREAM_CHUNK_HEADER_LEN + request_id.len();
    out[STREAM_CHUNK_HEADER_LEN..req_end].copy_from_slice(request_id.as_bytes());
    out[req_end..total_len].copy_from_slice(chunk);
    Ok(total_len)
}

fn encode_stream_chunk(request_id: &str, chunk: &[u8]) -> Result<Vec<u8>, TunnelFrameError> {
    let total_len = STREAM_CHUNK_HEADER_LEN
        .checked_add(request_id.len())
        .and_then(|n| n.checked_add(chunk.len()))
        .unwrap_or(usize::MAX);
    validate_frame_len(total_len)?;

    let mut out = vec![0u8; total_len];
    let written = encode_stream_chunk_into(request_id, chunk, &mut out)?;
    debug_assert_eq!(written, total_len);
    Ok(out)
}

fn decode_stream_chunk_slices(bytes: &[u8]) -> Result<(&[u8], &[u8]), TunnelFrameError> {
    if bytes.len() < STREAM_CHUNK_HEADER_LEN {
        return Err(TunnelFrameError::TruncatedFrame);
    }
    let req_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    let req_end = STREAM_CHUNK_HEADER_LEN
        .checked_add(req_len)
        .ok_or(TunnelFrameError::TruncatedFrame)?;
    if req_end > bytes.len() {
        return Err(TunnelFrameError::TruncatedFrame);
    }

    Ok((&bytes[STREAM_CHUNK_HEADER_LEN..req_end], &bytes[req_end..]))
}

fn decode_stream_chunk(bytes: &[u8]) -> Result<TunnelFrame, TunnelFrameError> {
    let (req_bytes, chunk) = decode_stream_chunk_slices(bytes)?;
    let request_id = std::str::from_utf8(req_bytes).map_err(|_| TunnelFrameError::InvalidUtf8)?;
    validate_identifier(request_id)?;
    Ok(TunnelFrame::StreamChunk {
        request_id: request_id.to_owned(),
        chunk: chunk.to_vec(),
    })
}

enum ModelKey {
    Model,
    Other,
}

struct ModelKeyVisitor;

impl serde::de::Visitor<'_> for ModelKeyVisitor {
    type Value = ModelKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if value == "model" {
            Ok(ModelKey::Model)
        } else {
            Ok(ModelKey::Other)
        }
    }
}

impl<'de> Deserialize<'de> for ModelKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_str(ModelKeyVisitor)
    }
}

enum ExtractedModel {
    Single(String),
    Missing,
    Duplicate,
}

struct PayloadModelVisitor;

impl<'de> serde::de::Visitor<'de> for PayloadModelVisitor {
    type Value = ExtractedModel;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a top-level JSON object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut found: Option<String> = None;
        let mut duplicate = false;
        while let Some(key) = map.next_key::<ModelKey>()? {
            match key {
                ModelKey::Model => {
                    if found.is_some() {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        duplicate = true;
                    } else {
                        let value: String = map.next_value()?;
                        found = Some(value);
                    }
                }
                ModelKey::Other => {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        if duplicate {
            Ok(ExtractedModel::Duplicate)
        } else {
            match found {
                Some(model) => Ok(ExtractedModel::Single(model)),
                None => Ok(ExtractedModel::Missing),
            }
        }
    }
}

struct PayloadModelEnvelope(ExtractedModel);

impl<'de> Deserialize<'de> for PayloadModelEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_map(PayloadModelVisitor).map(Self)
    }
}

/// Extracts the single top-level `"model"` string field from a JSON object payload without
/// building a JSON DOM (`I-05`).
///
/// All non-`"model"` fields are skipped with [`serde::de::IgnoredAny`]. Rejects invalid JSON,
/// non-object JSON, non-string `"model"`, missing `"model"`, empty `"model"`, and duplicate
/// top-level `"model"` keys (defeating JSON duplicate-key smuggling).
pub fn extract_payload_model(payload: &[u8]) -> Result<String, TunnelFrameError> {
    let PayloadModelEnvelope(extracted) =
        serde_json::from_slice(payload).map_err(|_| TunnelFrameError::InvalidJson)?;
    match extracted {
        ExtractedModel::Single(model) if !model.is_empty() => Ok(model),
        ExtractedModel::Single(_) | ExtractedModel::Missing | ExtractedModel::Duplicate => {
            Err(TunnelFrameError::ModelMismatch)
        }
    }
}

/// Verifies that `payload` is a top-level JSON object whose single `"model"` string field
/// matches `expected_model_id` without mutating or building a DOM for `payload` (`I-05`).
pub fn verify_payload_model(
    payload: &[u8],
    expected_model_id: &str,
) -> Result<(), TunnelFrameError> {
    let actual = extract_payload_model(payload)?;
    if actual != expected_model_id {
        return Err(TunnelFrameError::ModelMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn sample_spec(id: &str) -> LocalModelSpec {
        LocalModelSpec {
            model_id: id.to_owned(),
            backend: LocalBackendKind::Ollama,
            max_context_tokens: 32_768,
            supports_tools: true,
            supports_vision: false,
            supports_structured_json: true,
        }
    }

    #[test]
    fn constants_and_backend_kind_dialects_match_spec() {
        assert_eq!(TUNNEL_PROTOCOL_VERSION, 1);
        assert_eq!(MAX_TUNNEL_FRAME_BYTES, 1_048_576);
        assert_eq!(MAX_REGISTERED_MODELS, 64);
        assert_eq!(MAX_ID_LEN, 128);
        assert_eq!(MAX_ERROR_MESSAGE_LEN, 256);

        assert_eq!(LocalBackendKind::Ollama.dialect(), Dialect::Ollama);
        assert_eq!(
            LocalBackendKind::OpenAiCompatible.dialect(),
            Dialect::OpenAi
        );
    }

    #[test]
    fn error_display_messages_are_distinct_and_secret_free() {
        let errors = [
            TunnelFrameError::EmptyFrame,
            TunnelFrameError::UnsupportedVersion(2),
            TunnelFrameError::UnknownFrameTag(0xFE),
            TunnelFrameError::FrameTooLarge {
                len: 2_000_000,
                max: MAX_TUNNEL_FRAME_BYTES,
            },
            TunnelFrameError::TruncatedFrame,
            TunnelFrameError::InvalidIdentifier,
            TunnelFrameError::InvalidModelSpec,
            TunnelFrameError::TooManyModels {
                count: 65,
                max: MAX_REGISTERED_MODELS,
            },
            TunnelFrameError::DuplicateModelId,
            TunnelFrameError::InvalidDialectTag(9),
            TunnelFrameError::InvalidMessage,
            TunnelFrameError::InvalidJson,
            TunnelFrameError::InvalidUtf8,
            TunnelFrameError::ModelMismatch,
        ];
        let mut rendered = HashSet::new();
        for err in errors {
            let msg = err.to_string();
            assert!(!msg.is_empty());
            assert!(rendered.insert(msg));
        }
    }

    #[test]
    fn local_model_spec_validates_identifier_boundaries_and_context_tokens() {
        assert_eq!(sample_spec("llama3.2:8b").validate(), Ok(()));
        assert_eq!(sample_spec("!~").validate(), Ok(()));
        assert_eq!(sample_spec(&"m".repeat(MAX_ID_LEN)).validate(), Ok(()));

        assert_eq!(
            sample_spec("").validate(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            sample_spec(&"m".repeat(MAX_ID_LEN + 1)).validate(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        for bad_id in [
            "has space",
            "tab\tid",
            "nl\nid",
            "cr\rid",
            "del\x7fid",
            "môdel",
        ] {
            assert_eq!(
                sample_spec(bad_id).validate(),
                Err(TunnelFrameError::InvalidIdentifier),
                "expected rejection for {bad_id:?}"
            );
        }

        let mut zero_ctx = sample_spec("qwen2.5:14b");
        zero_ctx.max_context_tokens = 0;
        assert_eq!(zero_ctx.validate(), Err(TunnelFrameError::InvalidModelSpec));

        let mut min_ctx = sample_spec("qwen2.5:14b");
        min_ctx.max_context_tokens = 1;
        assert_eq!(min_ctx.validate(), Ok(()));
    }

    #[test]
    fn all_ten_frame_variants_round_trip_with_exact_wire_tags() {
        let frames = vec![
            (
                TAG_REGISTER_MODELS,
                TunnelFrame::RegisterModels {
                    models: vec![
                        sample_spec("llama3.2:8b"),
                        LocalModelSpec {
                            model_id: "vllm/qwen2.5-coder".to_owned(),
                            backend: LocalBackendKind::OpenAiCompatible,
                            max_context_tokens: 65_536,
                            supports_tools: true,
                            supports_vision: true,
                            supports_structured_json: false,
                        },
                    ],
                },
            ),
            (
                TAG_ACK,
                TunnelFrame::Ack {
                    session_id: "sess_01J9XYZ".to_owned(),
                    heartbeat_interval_ms: 15_000,
                    accepted_models: 2,
                },
            ),
            (
                TAG_HEARTBEAT,
                TunnelFrame::Heartbeat {
                    seq: 42,
                    timestamp_ms: 1_735_689_600_000,
                },
            ),
            (TAG_HEARTBEAT_ACK, TunnelFrame::HeartbeatAck { seq: 42 }),
            (
                TAG_STREAM_OPEN,
                TunnelFrame::StreamOpen {
                    request_id: "req_1".to_owned(),
                    model_id: "llama3.2:8b".to_owned(),
                    target_dialect: Dialect::Ollama,
                    payload: br#"{"model":"llama3.2:8b","stream":true}"#.to_vec(),
                },
            ),
            (
                TAG_STREAM_CHUNK,
                TunnelFrame::StreamChunk {
                    request_id: "req_1".to_owned(),
                    chunk: b"data: {\"delta\":\"hi\"}\n\n".to_vec(),
                },
            ),
            (
                TAG_STREAM_END,
                TunnelFrame::StreamEnd {
                    request_id: "req_1".to_owned(),
                    usage: Some(Usage {
                        prompt_tokens: 12,
                        completion_tokens: 8,
                        total_tokens: 20,
                        reasoning_tokens: Some(3),
                        cache_read_tokens: None,
                    }),
                },
            ),
            (
                TAG_STREAM_CANCEL,
                TunnelFrame::StreamCancel {
                    request_id: "req_1".to_owned(),
                },
            ),
            (
                TAG_STREAM_ERROR,
                TunnelFrame::StreamError {
                    request_id: "req_1".to_owned(),
                    status: 503,
                    message: "local backend unavailable".to_owned(),
                },
            ),
            (
                TAG_REVOKE,
                TunnelFrame::Revoke {
                    reason: "operator rotated node credential".to_owned(),
                },
            ),
        ];

        for (expected_tag, frame) in frames {
            let encoded = frame.encode_bytes().expect("frame must encode");
            assert_eq!(encoded[0], TUNNEL_PROTOCOL_VERSION);
            assert_eq!(encoded[1], expected_tag);
            let decoded = TunnelFrame::decode_bytes(&encoded).expect("frame must decode");
            assert_eq!(decoded, frame);
        }

        let end_no_usage = TunnelFrame::StreamEnd {
            request_id: "req_no_usage".to_owned(),
            usage: None,
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&end_no_usage.encode_bytes().unwrap()).unwrap(),
            end_no_usage
        );
    }

    #[test]
    fn stream_open_binary_envelope_covers_all_dialects_and_errors() {
        let cases = [
            (Dialect::OpenAi, 1u8),
            (Dialect::Anthropic, 2u8),
            (Dialect::Gemini, 3u8),
            (Dialect::Ollama, 4u8),
        ];

        for (dialect, tag) in cases {
            let frame = TunnelFrame::StreamOpen {
                request_id: "r1".to_owned(),
                model_id: "m1".to_owned(),
                target_dialect: dialect,
                payload: vec![0x00, 0xFF, 0xE2, 0x82],
            };
            let encoded = frame.encode_bytes().expect("encode");
            assert_eq!(
                encoded,
                vec![
                    TUNNEL_PROTOCOL_VERSION,
                    TAG_STREAM_OPEN,
                    tag,
                    0,
                    2,
                    0,
                    2,
                    b'r',
                    b'1',
                    b'm',
                    b'1',
                    0x00,
                    0xFF,
                    0xE2,
                    0x82
                ]
            );
            assert_eq!(TunnelFrame::decode_bytes(&encoded), Ok(frame));
        }

        // Empty payload is permitted.
        let empty_payload = TunnelFrame::StreamOpen {
            request_id: "req".to_owned(),
            model_id: "mod".to_owned(),
            target_dialect: Dialect::OpenAi,
            payload: Vec::new(),
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&empty_payload.encode_bytes().unwrap()),
            Ok(empty_payload)
        );

        // Exact 7-byte header with empty IDs must fail with InvalidIdentifier (not TruncatedFrame).
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 0, 0, 0]),
            Err(TunnelFrameError::InvalidIdentifier)
        );

        // Truncated headers and body slices.
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 1, 0]),
            Err(TunnelFrameError::TruncatedFrame)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 4, 0, 1, b'a', b'b']),
            Err(TunnelFrameError::TruncatedFrame)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 1, 0, 3, b'a', b'm']),
            Err(TunnelFrameError::TruncatedFrame)
        );

        // Invalid dialect tags.
        for bad_tag in [0u8, 5u8, 255u8] {
            assert_eq!(
                TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, bad_tag, 0, 1, 0, 1, b'r', b'm']),
                Err(TunnelFrameError::InvalidDialectTag(bad_tag))
            );
        }

        // Invalid UTF-8 in request_id and model_id.
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 1, 0, 1, 0xFF, b'm']),
            Err(TunnelFrameError::InvalidUtf8)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 1, 0, 1, b'r', 0xFF]),
            Err(TunnelFrameError::InvalidUtf8)
        );

        // Invalid identifiers (empty / whitespace / oversized) on encode and decode.
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 0, 0, 1, b'm']),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 1, 0, 0, b'r']),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_OPEN, 1, 0, 1, 0, 1, b' ', b'm']),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            TunnelFrame::StreamOpen {
                request_id: String::new(),
                model_id: "m".to_owned(),
                target_dialect: Dialect::OpenAi,
                payload: Vec::new(),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            TunnelFrame::StreamOpen {
                request_id: "r".to_owned(),
                model_id: "bad model".to_owned(),
                target_dialect: Dialect::OpenAi,
                payload: Vec::new(),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
    }

    #[test]
    fn stream_chunk_preserves_split_utf8_and_binary_bytes_losslessly() {
        let utf8_text = "Xin chào 🚀 世界";
        let raw = utf8_text.as_bytes();
        let mut reassembled = Vec::new();

        // Split into 1-byte and 2-byte slices so multi-byte UTF-8 sequences span frames.
        for slice in raw.chunks(2) {
            let frame = TunnelFrame::StreamChunk {
                request_id: "req_utf8".to_owned(),
                chunk: slice.to_vec(),
            };
            let encoded = frame.encode_bytes().expect("chunk must encode");
            assert_eq!(encoded[0], TUNNEL_PROTOCOL_VERSION);
            assert_eq!(encoded[1], TAG_STREAM_CHUNK);
            assert_eq!(u16::from_be_bytes([encoded[2], encoded[3]]), 8);
            let decoded = TunnelFrame::decode_bytes(&encoded).expect("chunk must decode");
            assert_eq!(decoded, frame);
            if let TunnelFrame::StreamChunk { chunk, .. } = decoded {
                reassembled.extend_from_slice(&chunk);
            }
        }
        assert_eq!(std::str::from_utf8(&reassembled).unwrap(), utf8_text);

        // Empty chunk and arbitrary all-byte chunk round-trip.
        for bytes in [Vec::new(), (0u8..=255u8).collect()] {
            let frame = TunnelFrame::StreamChunk {
                request_id: "req_bin".to_owned(),
                chunk: bytes,
            };
            let encoded = frame.encode_bytes().unwrap();
            assert_eq!(TunnelFrame::decode_bytes(&encoded), Ok(frame));
        }

        // Direct buffer-bound check on encode_stream_chunk_into.
        let mut exact_buf = [0u8; 7];
        assert_eq!(encode_stream_chunk_into("r", b"ab", &mut exact_buf), Ok(7));
        let mut short_buf = [0u8; 6];
        assert_eq!(
            encode_stream_chunk_into("r", b"ab", &mut short_buf),
            Err(TunnelFrameError::TruncatedFrame)
        );

        // Truncated and invalid UTF-8 / identifier checks.
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_CHUNK, 0]),
            Err(TunnelFrameError::TruncatedFrame)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_CHUNK, 0, 5, b'a', b'b']),
            Err(TunnelFrameError::TruncatedFrame)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_CHUNK, 0, 1, 0x80]),
            Err(TunnelFrameError::InvalidUtf8)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[1, TAG_STREAM_CHUNK, 0, 0]),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            TunnelFrame::StreamChunk {
                request_id: "bad\nid".to_owned(),
                chunk: b"ok".to_vec(),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
    }

    #[test]
    fn register_models_and_ack_enforce_bounds_and_uniqueness() {
        let empty = TunnelFrame::RegisterModels { models: Vec::new() };
        assert_eq!(
            TunnelFrame::decode_bytes(&empty.encode_bytes().unwrap()),
            Ok(empty)
        );

        let max_models: Vec<LocalModelSpec> = (0..MAX_REGISTERED_MODELS)
            .map(|i| sample_spec(&format!("model-{i}")))
            .collect();
        let at_limit = TunnelFrame::RegisterModels { models: max_models };
        assert_eq!(
            TunnelFrame::decode_bytes(&at_limit.encode_bytes().unwrap()),
            Ok(at_limit)
        );

        let over_limit_models: Vec<LocalModelSpec> = (0..=MAX_REGISTERED_MODELS)
            .map(|i| sample_spec(&format!("model-{i}")))
            .collect();
        let over_limit = TunnelFrame::RegisterModels {
            models: over_limit_models.clone(),
        };
        assert_eq!(
            over_limit.encode_bytes(),
            Err(TunnelFrameError::TooManyModels {
                count: MAX_REGISTERED_MODELS + 1,
                max: MAX_REGISTERED_MODELS,
            })
        );
        let raw_over = encode_json_frame(
            TAG_REGISTER_MODELS,
            &RegisterModelsBodyRef {
                models: &over_limit_models,
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_over),
            Err(TunnelFrameError::TooManyModels {
                count: MAX_REGISTERED_MODELS + 1,
                max: MAX_REGISTERED_MODELS,
            })
        );

        let dup_models = vec![sample_spec("dup"), sample_spec("dup")];
        assert_eq!(
            TunnelFrame::RegisterModels {
                models: dup_models.clone()
            }
            .encode_bytes(),
            Err(TunnelFrameError::DuplicateModelId)
        );
        let raw_dup = encode_json_frame(
            TAG_REGISTER_MODELS,
            &RegisterModelsBodyRef {
                models: &dup_models,
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_dup),
            Err(TunnelFrameError::DuplicateModelId)
        );

        // Ack validation bounds.
        let ack_max = TunnelFrame::Ack {
            session_id: "s1".to_owned(),
            heartbeat_interval_ms: 1,
            accepted_models: MAX_REGISTERED_MODELS,
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&ack_max.encode_bytes().unwrap()),
            Ok(ack_max)
        );

        assert_eq!(
            TunnelFrame::Ack {
                session_id: "s1".to_owned(),
                heartbeat_interval_ms: 0,
                accepted_models: 1,
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidMessage)
        );
        let raw_bad_ack = encode_json_frame(
            TAG_ACK,
            &AckBodyRef {
                session_id: "s1",
                heartbeat_interval_ms: 0,
                accepted_models: 1,
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_bad_ack),
            Err(TunnelFrameError::InvalidMessage)
        );

        assert_eq!(
            TunnelFrame::Ack {
                session_id: "s1".to_owned(),
                heartbeat_interval_ms: 1000,
                accepted_models: MAX_REGISTERED_MODELS + 1,
            }
            .encode_bytes(),
            Err(TunnelFrameError::TooManyModels {
                count: MAX_REGISTERED_MODELS + 1,
                max: MAX_REGISTERED_MODELS,
            })
        );
        assert_eq!(
            TunnelFrame::Ack {
                session_id: String::new(),
                heartbeat_interval_ms: 1000,
                accepted_models: 0,
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
    }

    #[test]
    fn stream_error_and_revoke_validate_status_length_and_control_chars() {
        let min_status = TunnelFrame::StreamError {
            request_id: "req_1".to_owned(),
            status: 400,
            message: String::new(),
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&min_status.encode_bytes().unwrap()),
            Ok(min_status)
        );

        let max_status = TunnelFrame::StreamError {
            request_id: "req_1".to_owned(),
            status: 599,
            message: "edge status".to_owned(),
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&max_status.encode_bytes().unwrap()),
            Ok(max_status)
        );

        let max_msg = TunnelFrame::StreamError {
            request_id: "req_1".to_owned(),
            status: 500,
            message: "e".repeat(MAX_ERROR_MESSAGE_LEN),
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&max_msg.encode_bytes().unwrap()),
            Ok(max_msg)
        );

        for invalid_status in [399u16, 600u16] {
            assert_eq!(
                TunnelFrame::StreamError {
                    request_id: "req_1".to_owned(),
                    status: invalid_status,
                    message: "out of range".to_owned(),
                }
                .encode_bytes(),
                Err(TunnelFrameError::InvalidMessage)
            );
            let raw_invalid_status = encode_json_frame(
                TAG_STREAM_ERROR,
                &StreamErrorBodyRef {
                    request_id: "req_1",
                    status: invalid_status,
                    message: "out of range",
                },
            )
            .unwrap();
            assert_eq!(
                TunnelFrame::decode_bytes(&raw_invalid_status),
                Err(TunnelFrameError::InvalidMessage)
            );
        }
        assert_eq!(
            TunnelFrame::StreamError {
                request_id: "req_1".to_owned(),
                status: 500,
                message: "e".repeat(MAX_ERROR_MESSAGE_LEN + 1),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidMessage)
        );
        for bad_msg in ["line1\nline2", "cr\rmsg", "tab\tmsg", "nul\0msg", "del\x7f"] {
            assert_eq!(
                TunnelFrame::StreamError {
                    request_id: "req_1".to_owned(),
                    status: 502,
                    message: bad_msg.to_owned(),
                }
                .encode_bytes(),
                Err(TunnelFrameError::InvalidMessage)
            );
            assert_eq!(
                TunnelFrame::Revoke {
                    reason: bad_msg.to_owned(),
                }
                .encode_bytes(),
                Err(TunnelFrameError::InvalidMessage)
            );
        }

        // Revoke requires non-empty reason <= MAX_ERROR_MESSAGE_LEN.
        assert_eq!(
            TunnelFrame::Revoke {
                reason: String::new(),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidMessage)
        );
        let raw_empty_revoke =
            encode_json_frame(TAG_REVOKE, &RevokeBodyRef { reason: "" }).unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_empty_revoke),
            Err(TunnelFrameError::InvalidMessage)
        );

        let max_revoke = TunnelFrame::Revoke {
            reason: "r".repeat(MAX_ERROR_MESSAGE_LEN),
        };
        assert_eq!(
            TunnelFrame::decode_bytes(&max_revoke.encode_bytes().unwrap()),
            Ok(max_revoke)
        );
        assert_eq!(
            TunnelFrame::Revoke {
                reason: "r".repeat(MAX_ERROR_MESSAGE_LEN + 1),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidMessage)
        );

        // StreamEnd & StreamCancel validate request_id.
        assert_eq!(
            TunnelFrame::StreamEnd {
                request_id: "bad id".to_owned(),
                usage: None,
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
        assert_eq!(
            TunnelFrame::StreamCancel {
                request_id: String::new(),
            }
            .encode_bytes(),
            Err(TunnelFrameError::InvalidIdentifier)
        );
    }

    #[test]
    fn framing_enforces_empty_version_tag_json_and_max_size_bounds() {
        assert_eq!(
            TunnelFrame::decode_bytes(&[]),
            Err(TunnelFrameError::EmptyFrame)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[TUNNEL_PROTOCOL_VERSION]),
            Err(TunnelFrameError::TruncatedFrame)
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[0]),
            Err(TunnelFrameError::UnsupportedVersion(0))
        );
        assert_eq!(
            TunnelFrame::decode_bytes(&[2, TAG_HEARTBEAT]),
            Err(TunnelFrameError::UnsupportedVersion(2))
        );
        for unknown_tag in [0x00u8, 0x0Bu8, 0xFFu8] {
            assert_eq!(
                TunnelFrame::decode_bytes(&[TUNNEL_PROTOCOL_VERSION, unknown_tag]),
                Err(TunnelFrameError::UnknownFrameTag(unknown_tag))
            );
        }
        assert_eq!(
            TunnelFrame::decode_bytes(&[TUNNEL_PROTOCOL_VERSION, TAG_HEARTBEAT, b'{']),
            Err(TunnelFrameError::InvalidJson)
        );

        // Exact max size boundary for StreamChunk (encode + decode).
        let req_id = "r";
        let max_chunk_len = MAX_TUNNEL_FRAME_BYTES - STREAM_CHUNK_HEADER_LEN - req_id.len();
        let exact_chunk = TunnelFrame::StreamChunk {
            request_id: req_id.to_owned(),
            chunk: vec![0xAB; max_chunk_len],
        };
        let encoded = exact_chunk.encode_bytes().expect("exact max chunk fits");
        assert_eq!(encoded.len(), MAX_TUNNEL_FRAME_BYTES);
        assert_eq!(TunnelFrame::decode_bytes(&encoded), Ok(exact_chunk));

        let oversized_chunk = TunnelFrame::StreamChunk {
            request_id: req_id.to_owned(),
            chunk: vec![0xAB; max_chunk_len + 1],
        };
        assert_eq!(
            oversized_chunk.encode_bytes(),
            Err(TunnelFrameError::FrameTooLarge {
                len: MAX_TUNNEL_FRAME_BYTES + 1,
                max: MAX_TUNNEL_FRAME_BYTES,
            })
        );

        // Exact max size boundary for StreamOpen (encode + decode).
        let max_payload_len = MAX_TUNNEL_FRAME_BYTES - STREAM_OPEN_HEADER_LEN - 2;
        let exact_open = TunnelFrame::StreamOpen {
            request_id: "r".to_owned(),
            model_id: "m".to_owned(),
            target_dialect: Dialect::OpenAi,
            payload: vec![0xCD; max_payload_len],
        };
        let encoded_open = exact_open.encode_bytes().expect("exact max open fits");
        assert_eq!(encoded_open.len(), MAX_TUNNEL_FRAME_BYTES);
        assert_eq!(TunnelFrame::decode_bytes(&encoded_open), Ok(exact_open));

        let oversized_open = TunnelFrame::StreamOpen {
            request_id: "r".to_owned(),
            model_id: "m".to_owned(),
            target_dialect: Dialect::OpenAi,
            payload: vec![0xCD; max_payload_len + 1],
        };
        assert_eq!(
            oversized_open.encode_bytes(),
            Err(TunnelFrameError::FrameTooLarge {
                len: MAX_TUNNEL_FRAME_BYTES + 1,
                max: MAX_TUNNEL_FRAME_BYTES,
            })
        );

        // Oversized decode buffer rejected before parsing.
        let mut raw_oversized = vec![0u8; MAX_TUNNEL_FRAME_BYTES + 1];
        raw_oversized[0] = TUNNEL_PROTOCOL_VERSION;
        raw_oversized[1] = TAG_STREAM_CHUNK;
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_oversized),
            Err(TunnelFrameError::FrameTooLarge {
                len: MAX_TUNNEL_FRAME_BYTES + 1,
                max: MAX_TUNNEL_FRAME_BYTES,
            })
        );
    }

    #[test]
    fn json_frames_reject_unknown_fields_trailing_garbage_and_invalid_decoded_fields() {
        let raw_frame = |tag: u8, json: &[u8]| -> Vec<u8> {
            let mut out = vec![TUNNEL_PROTOCOL_VERSION, tag];
            out.extend_from_slice(json);
            out
        };

        // Unknown fields rejected on LocalModelSpec and every JSON wire body.
        let unknown_field_cases: [(u8, &[u8]); 9] = [
            (
                TAG_REGISTER_MODELS,
                br#"{"models":[],"extra":1}"#,
            ),
            (
                TAG_REGISTER_MODELS,
                br#"{"models":[{"model_id":"m1","backend":"Ollama","max_context_tokens":4096,"supports_tools":false,"supports_vision":false,"supports_structured_json":false,"extra":true}]}"#,
            ),
            (
                TAG_ACK,
                br#"{"session_id":"s1","heartbeat_interval_ms":1000,"accepted_models":1,"extra":1}"#,
            ),
            (
                TAG_HEARTBEAT,
                br#"{"seq":1,"timestamp_ms":2,"extra":3}"#,
            ),
            (TAG_HEARTBEAT_ACK, br#"{"seq":1,"extra":2}"#),
            (
                TAG_STREAM_END,
                br#"{"request_id":"r1","usages":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
            ),
            (TAG_STREAM_CANCEL, br#"{"request_id":"r1","extra":true}"#),
            (
                TAG_STREAM_ERROR,
                br#"{"request_id":"r1","status":500,"message":"err","extra":1}"#,
            ),
            (TAG_REVOKE, br#"{"reason":"rotated","extra":1}"#),
        ];
        for (tag, body) in unknown_field_cases {
            assert_eq!(
                TunnelFrame::decode_bytes(&raw_frame(tag, body)),
                Err(TunnelFrameError::InvalidJson),
                "expected unknown field rejection for tag 0x{tag:02x}"
            );
        }

        // Trailing garbage bytes after valid JSON are rejected.
        let mut with_trailing = TunnelFrame::HeartbeatAck { seq: 7 }.encode_bytes().unwrap();
        with_trailing.extend_from_slice(b" trailing");
        assert_eq!(
            TunnelFrame::decode_bytes(&with_trailing),
            Err(TunnelFrameError::InvalidJson)
        );

        // Negative decode_bytes validation across JSON control frames.
        let mut invalid_spec = sample_spec("m1");
        invalid_spec.max_context_tokens = 0;
        let raw_bad_spec = encode_json_frame(
            TAG_REGISTER_MODELS,
            &RegisterModelsBodyRef {
                models: &[invalid_spec],
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_bad_spec),
            Err(TunnelFrameError::InvalidModelSpec)
        );

        let raw_ack_too_many = encode_json_frame(
            TAG_ACK,
            &AckBodyRef {
                session_id: "s1",
                heartbeat_interval_ms: 1_000,
                accepted_models: MAX_REGISTERED_MODELS + 1,
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_ack_too_many),
            Err(TunnelFrameError::TooManyModels {
                count: MAX_REGISTERED_MODELS + 1,
                max: MAX_REGISTERED_MODELS,
            })
        );

        let raw_ack_bad_id = encode_json_frame(
            TAG_ACK,
            &AckBodyRef {
                session_id: "bad session",
                heartbeat_interval_ms: 1_000,
                accepted_models: 1,
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_ack_bad_id),
            Err(TunnelFrameError::InvalidIdentifier)
        );

        let raw_stream_end_bad_id = encode_json_frame(
            TAG_STREAM_END,
            &StreamEndBodyRef {
                request_id: "bad id",
                usage: None,
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_stream_end_bad_id),
            Err(TunnelFrameError::InvalidIdentifier)
        );

        let raw_stream_cancel_bad_id =
            encode_json_frame(TAG_STREAM_CANCEL, &StreamCancelBodyRef { request_id: "" }).unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_stream_cancel_bad_id),
            Err(TunnelFrameError::InvalidIdentifier)
        );

        let raw_stream_error_bad_id = encode_json_frame(
            TAG_STREAM_ERROR,
            &StreamErrorBodyRef {
                request_id: "bad\nid",
                status: 500,
                message: "boom",
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_stream_error_bad_id),
            Err(TunnelFrameError::InvalidIdentifier)
        );

        let raw_stream_error_ctrl = encode_json_frame(
            TAG_STREAM_ERROR,
            &StreamErrorBodyRef {
                request_id: "r1",
                status: 500,
                message: "line1\nline2",
            },
        )
        .unwrap();
        assert_eq!(
            TunnelFrame::decode_bytes(&raw_stream_error_ctrl),
            Err(TunnelFrameError::InvalidMessage)
        );
    }

    #[test]
    fn debug_redacts_stream_open_payload_and_stream_chunk_bytes() {
        let open_secret = b"SUPER_SECRET_PROMPT_sk-live-99999";
        let open = TunnelFrame::StreamOpen {
            request_id: "req_debug_1".to_owned(),
            model_id: "llama3.2:8b".to_owned(),
            target_dialect: Dialect::OpenAi,
            payload: open_secret.to_vec(),
        };
        let open_debug = format!("{open:?}");
        assert!(open_debug.contains("req_debug_1"));
        assert!(open_debug.contains("llama3.2:8b"));
        assert!(open_debug.contains(&format!("[redacted; {} bytes]", open_secret.len())));
        assert!(!open_debug.contains("SUPER_SECRET_PROMPT"));
        assert!(!open_debug.contains("sk-live-99999"));

        let chunk_secret = b"CONFIDENTIAL_COMPLETION_TOKEN_xyz789";
        let chunk = TunnelFrame::StreamChunk {
            request_id: "req_debug_2".to_owned(),
            chunk: chunk_secret.to_vec(),
        };
        let chunk_debug = format!("{chunk:?}");
        assert!(chunk_debug.contains("req_debug_2"));
        assert!(chunk_debug.contains(&format!("[redacted; {} bytes]", chunk_secret.len())));
        assert!(!chunk_debug.contains("CONFIDENTIAL_COMPLETION_TOKEN"));
        assert!(!chunk_debug.contains("xyz789"));

        // Non-payload variants still format cleanly via Debug.
        let non_payload_frames = [
            TunnelFrame::RegisterModels { models: Vec::new() },
            TunnelFrame::Ack {
                session_id: "s1".to_owned(),
                heartbeat_interval_ms: 1000,
                accepted_models: 0,
            },
            TunnelFrame::Heartbeat {
                seq: 1,
                timestamp_ms: 2,
            },
            TunnelFrame::HeartbeatAck { seq: 1 },
            TunnelFrame::StreamEnd {
                request_id: "r1".to_owned(),
                usage: None,
            },
            TunnelFrame::StreamCancel {
                request_id: "r1".to_owned(),
            },
            TunnelFrame::StreamError {
                request_id: "r1".to_owned(),
                status: 500,
                message: "err".to_owned(),
            },
            TunnelFrame::Revoke {
                reason: "done".to_owned(),
            },
        ];
        for frame in non_payload_frames {
            assert!(!format!("{frame:?}").is_empty());
        }
    }

    #[test]
    fn payload_model_extraction_and_verification_reject_smuggling_and_preserve_zero_dom() {
        // Valid matches: simple, escaped model string, unicode-escaped key, nested "model" keys,
        // and large ignored fields before/after "model".
        assert_eq!(
            extract_payload_model(br#"{"model":"llama3.1:8b","stream":true}"#),
            Ok(String::from("llama3.1:8b"))
        );
        assert_eq!(
            verify_payload_model(br#"{"model":"llama3.1:8b","stream":true}"#, "llama3.1:8b"),
            Ok(())
        );

        let escaped = br#"{"messages":[{"role":"user","content":"{\"model\":\"other\"}"}],"extra":{"model":"nested"},"model":"local\/qwen3\u002dcoder:32b"}"#;
        assert_eq!(
            extract_payload_model(escaped),
            Ok(String::from("local/qwen3-coder:32b"))
        );
        assert_eq!(
            verify_payload_model(escaped, "local/qwen3-coder:32b"),
            Ok(())
        );

        let unicode_key = br#"{"m\u006fdel":"local/escaped-key:7b"}"#;
        assert_eq!(
            extract_payload_model(unicode_key),
            Ok(String::from("local/escaped-key:7b"))
        );
        assert_eq!(
            verify_payload_model(unicode_key, "local/escaped-key:7b"),
            Ok(())
        );

        let large_ignored = format!(
            r#"{{"images":["{}"],"messages":[{{"role":"user","content":"{}"}}],"model":"local/big:70b","tools":[{{"name":"t","blob":"{}"}}]}}"#,
            "A".repeat(32_768),
            "B".repeat(32_768),
            "C".repeat(16_384)
        );
        assert_eq!(
            verify_payload_model(large_ignored.as_bytes(), "local/big:70b"),
            Ok(())
        );

        // Mismatch and empty expected model ID.
        assert_eq!(
            verify_payload_model(br#"{"model":"secret-model"}"#, "allowed-model"),
            Err(TunnelFrameError::ModelMismatch)
        );
        assert_eq!(
            verify_payload_model(br#"{"model":"allowed-model"}"#, ""),
            Err(TunnelFrameError::ModelMismatch)
        );

        // Missing or empty "model".
        for payload in [
            br#"{}"#.as_slice(),
            br#"{"messages":[{"role":"user","content":"hi"}]}"#.as_slice(),
            br#"{"extra":{"model":"nested-only"}}"#.as_slice(),
            br#"{"model":""}"#.as_slice(),
        ] {
            assert_eq!(
                extract_payload_model(payload),
                Err(TunnelFrameError::ModelMismatch),
                "expected ModelMismatch for {:?}",
                std::str::from_utf8(payload)
            );
            assert_eq!(
                verify_payload_model(payload, "allowed-model"),
                Err(TunnelFrameError::ModelMismatch)
            );
        }

        // Duplicate "model" keys (both distinct and identical values, including unicode-escaped key).
        for dup in [
            br#"{"model":"a","model":"b"}"#.as_slice(),
            br#"{"model":"a","model":"a"}"#.as_slice(),
            br#"{"model":"a","messages":[],"model":"b"}"#.as_slice(),
            br#"{"model":"a","m\u006fdel":"b"}"#.as_slice(),
            br#"{"model":"a","model":123}"#.as_slice(),
        ] {
            assert_eq!(
                extract_payload_model(dup),
                Err(TunnelFrameError::ModelMismatch),
                "expected duplicate-key rejection for {:?}",
                std::str::from_utf8(dup)
            );
            assert_eq!(
                verify_payload_model(dup, "a"),
                Err(TunnelFrameError::ModelMismatch)
            );
        }

        // Non-string "model", non-object JSON, invalid JSON, and trailing garbage.
        for bad in [
            br#"{"model":123}"#.as_slice(),
            br#"{"model":null}"#.as_slice(),
            br#"{"model":true}"#.as_slice(),
            br#"{"model":["a"]}"#.as_slice(),
            br#"{"model":{"id":"a"}}"#.as_slice(),
            br#"[]"#.as_slice(),
            br#"123"#.as_slice(),
            br#""model""#.as_slice(),
            br#"null"#.as_slice(),
            br#"true"#.as_slice(),
            b"".as_slice(),
            b"{broken".as_slice(),
            b"\xff\xfe".as_slice(),
            br#"{"model":"a"} trailing"#.as_slice(),
            br#"{"model":"a","model":"b" broken"#.as_slice(),
        ] {
            assert_eq!(
                extract_payload_model(bad),
                Err(TunnelFrameError::InvalidJson),
                "expected InvalidJson for {bad:?}"
            );
            assert_eq!(
                verify_payload_model(bad, "a"),
                Err(TunnelFrameError::InvalidJson)
            );
        }

        // Verify custom Visitor::expecting messages directly.
        let envelope_err = serde_json::from_slice::<PayloadModelEnvelope>(b"123")
            .err()
            .expect("non-object must fail");
        assert!(envelope_err.to_string().contains("top-level JSON object"));

        let key_err = serde_json::from_slice::<ModelKey>(b"123")
            .err()
            .expect("non-string key must fail");
        assert!(key_err.to_string().contains("JSON object key"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        MAX_TUNNEL_FRAME_BYTES, TAG_STREAM_CHUNK, TUNNEL_PROTOCOL_VERSION, TunnelFrameError,
        decode_header, decode_stream_chunk_slices, encode_stream_chunk_into, validate_frame_len,
        validate_identifier_bytes,
    };

    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_tunnel_stream_chunk_roundtrip_and_size_bound() {
        const REQ_IDS: [&str; 3] = ["r", "r1", "req"];
        let req_idx: usize = kani::any();
        kani::assume(req_idx < REQ_IDS.len());
        let req_str = REQ_IDS[req_idx];

        let chunk_buf: [u8; 8] = kani::any();
        let chunk_len: usize = kani::any();
        kani::assume(chunk_len <= chunk_buf.len());
        let chunk_slice = &chunk_buf[..chunk_len];

        let mut wire = [0u8; 16];
        let written = encode_stream_chunk_into(req_str, chunk_slice, &mut wire)
            .expect("bounded valid StreamChunk must encode");
        assert!(written <= MAX_TUNNEL_FRAME_BYTES);
        let encoded = &wire[..written];
        assert_eq!(decode_header(encoded), Ok(TAG_STREAM_CHUNK));

        let (decoded_req_bytes, decoded_chunk) =
            decode_stream_chunk_slices(encoded).expect("encoded StreamChunk must decode");
        assert_eq!(validate_identifier_bytes(decoded_req_bytes), Ok(()));
        assert_eq!(decoded_req_bytes, req_str.as_bytes());
        assert_eq!(decoded_chunk, chunk_slice);

        // Empty frame and wrong protocol version must always be rejected.
        assert_eq!(decode_header(&[]), Err(TunnelFrameError::EmptyFrame));
        let bad_version: u8 = kani::any();
        kani::assume(bad_version != TUNNEL_PROTOCOL_VERSION);
        wire[0] = bad_version;
        assert_eq!(
            decode_header(&wire[..written]),
            Err(TunnelFrameError::UnsupportedVersion(bad_version))
        );

        // Size-bound check must reject every length strictly above MAX_TUNNEL_FRAME_BYTES.
        let oversized_len: usize = kani::any();
        kani::assume(oversized_len > MAX_TUNNEL_FRAME_BYTES);
        assert_eq!(
            validate_frame_len(oversized_len),
            Err(TunnelFrameError::FrameTooLarge {
                len: oversized_len,
                max: MAX_TUNNEL_FRAME_BYTES,
            })
        );
    }
}
