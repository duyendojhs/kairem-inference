//! Multi-protocol lossless fast-path and cross-dialect translation pipeline (ADR-002, I-01, I-02, I-05, I-06, I-07).

use std::borrow::Cow;
use std::fmt;

use crate::framing::{Decoder, WireTap};
use kairem_ir::{
    CanonicalRequest, CanonicalResponse, CodecError, Dialect, ProtocolCodec, Route, StreamEvent,
    Usage,
};
use kairem_proto_anthropic::{AnthropicCodec, MessageStream};
use kairem_proto_gemini::GeminiCodec;
use kairem_proto_ollama::OllamaCodec;
use kairem_proto_openai::OpenAiCodec;
use kairem_sse::{SseError, SseEvent, encode_sse_event_into};

/// Zero-allocation static dispatch wrapper over all supported wire protocol codecs.
#[derive(Clone, Copy, Debug)]
pub enum Codec {
    OpenAi(OpenAiCodec),
    Anthropic(AnthropicCodec),
    Gemini(GeminiCodec),
    Ollama(OllamaCodec),
}

/// Returns the zero-sized codec implementation for `dialect` without heap allocation.
#[must_use]
pub const fn codec_for(dialect: Dialect) -> Codec {
    match dialect {
        Dialect::OpenAi => Codec::OpenAi(OpenAiCodec),
        Dialect::Anthropic => Codec::Anthropic(AnthropicCodec),
        Dialect::Gemini => Codec::Gemini(GeminiCodec),
        Dialect::Ollama => Codec::Ollama(OllamaCodec),
    }
}

impl ProtocolCodec for Codec {
    fn dialect(&self) -> Dialect {
        match self {
            Self::OpenAi(c) => c.dialect(),
            Self::Anthropic(c) => c.dialect(),
            Self::Gemini(c) => c.dialect(),
            Self::Ollama(c) => c.dialect(),
        }
    }

    fn decode_request(&self, payload: &[u8]) -> Result<CanonicalRequest, CodecError> {
        match self {
            Self::OpenAi(c) => c.decode_request(payload),
            Self::Anthropic(c) => c.decode_request(payload),
            Self::Gemini(c) => c.decode_request(payload),
            Self::Ollama(c) => c.decode_request(payload),
        }
    }

    fn encode_request(&self, req: &CanonicalRequest) -> Result<Vec<u8>, CodecError> {
        match self {
            Self::OpenAi(c) => c.encode_request(req),
            Self::Anthropic(c) => c.encode_request(req),
            Self::Gemini(c) => c.encode_request(req),
            Self::Ollama(c) => c.encode_request(req),
        }
    }

    fn decode_response(&self, payload: &[u8]) -> Result<CanonicalResponse, CodecError> {
        match self {
            Self::OpenAi(c) => c.decode_response(payload),
            Self::Anthropic(c) => c.decode_response(payload),
            Self::Gemini(c) => c.decode_response(payload),
            Self::Ollama(c) => c.decode_response(payload),
        }
    }

    fn encode_response(&self, resp: &CanonicalResponse) -> Result<Vec<u8>, CodecError> {
        match self {
            Self::OpenAi(c) => c.encode_response(resp),
            Self::Anthropic(c) => c.encode_response(resp),
            Self::Gemini(c) => c.encode_response(resp),
            Self::Ollama(c) => c.encode_response(resp),
        }
    }

    fn decode_stream_event(
        &self,
        event_name: Option<&str>,
        data: &[u8],
    ) -> Result<Vec<StreamEvent>, CodecError> {
        match self {
            Self::OpenAi(c) => c.decode_stream_event(event_name, data),
            Self::Anthropic(c) => c.decode_stream_event(event_name, data),
            Self::Gemini(c) => c.decode_stream_event(event_name, data),
            Self::Ollama(c) => c.decode_stream_event(event_name, data),
        }
    }

    fn encode_stream_event(
        &self,
        event: &StreamEvent,
    ) -> Result<Vec<(Option<&'static str>, String)>, CodecError> {
        match self {
            Self::OpenAi(c) => c.encode_stream_event(event),
            Self::Anthropic(c) => c.encode_stream_event(event),
            Self::Gemini(c) => c.encode_stream_event(event),
            Self::Ollama(c) => c.encode_stream_event(event),
        }
    }
}

/// Typed ingress-to-egress route descriptor governing lossless fast-path vs translation (`I-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayRoute {
    pub ingress: Dialect,
    pub egress: Dialect,
    pub profile_rewrite: bool,
    pub content_middleware: bool,
    pub stream_rewrite: bool,
}

impl GatewayRoute {
    /// Creates a route with no profile rewrite, content middleware, or stream rewrite active.
    #[must_use]
    pub const fn direct(ingress: Dialect, egress: Dialect) -> Self {
        Self {
            ingress,
            egress,
            profile_rewrite: false,
            content_middleware: false,
            stream_rewrite: false,
        }
    }

    /// Reverse the wire direction for upstream responses and stream chunks.
    /// Low-level translation functions take a directional route in both cases.
    #[must_use]
    pub const fn response_route(self) -> Self {
        Self {
            ingress: self.egress,
            egress: self.ingress,
            ..self
        }
    }

    /// Converts this typed gateway route into its canonical [`Route`] representation.
    #[must_use]
    pub const fn as_ir_route(&self) -> Route<'static> {
        Route {
            ingress: self.ingress.as_str(),
            egress: self.egress.as_str(),
            profile_rewrite: self.profile_rewrite,
            content_middleware: self.content_middleware,
            stream_rewrite: self.stream_rewrite,
        }
    }

    /// Returns `true` iff the zero-copy lossless passthrough fast-path applies (`I-05`).
    #[must_use]
    pub fn is_fast_path(&self) -> bool {
        self.as_ir_route().passthrough(&[]).is_some()
    }
}

/// Redacted protocol translation error that never echoes prompt or secret bytes (`I-01`, `I-02`).
#[derive(Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Codec(CodecError),
    Sse(SseError),
}

impl From<CodecError> for ProtocolError {
    fn from(err: CodecError) -> Self {
        Self::Codec(err)
    }
}

impl From<SseError> for ProtocolError {
    fn from(err: SseError) -> Self {
        Self::Sse(err)
    }
}

impl fmt::Debug for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(CodecError::InvalidJson(_)) => {
                f.write_str("ProtocolError::Codec(InvalidJson(<redacted>))")
            }
            Self::Codec(CodecError::MissingField(field)) => {
                write!(f, "ProtocolError::Codec(MissingField({field:?}))")
            }
            Self::Codec(CodecError::UnsupportedFeature(_)) => {
                f.write_str("ProtocolError::Codec(UnsupportedFeature(<redacted>))")
            }
            Self::Codec(CodecError::InvalidUtf8) => {
                f.write_str("ProtocolError::Codec(InvalidUtf8)")
            }
            Self::Sse(err) => f.debug_tuple("Sse").field(err).finish(),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(CodecError::InvalidJson(_)) => {
                f.write_str("protocol codec invalid JSON payload")
            }
            Self::Codec(CodecError::MissingField(field)) => {
                write!(f, "protocol codec missing required field: {field}")
            }
            Self::Codec(CodecError::UnsupportedFeature(_)) => {
                f.write_str("protocol codec unsupported feature")
            }
            Self::Codec(CodecError::InvalidUtf8) => f.write_str("protocol codec invalid UTF-8"),
            Self::Sse(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sse(err) => Some(err),
            Self::Codec(_) => None,
        }
    }
}

/// Translates a unary inference request, using zero-copy passthrough on eligible routes (`I-05`, `I-06`).
pub fn translate_request<'a>(
    route: &GatewayRoute,
    payload: &'a [u8],
) -> Result<Cow<'a, [u8]>, ProtocolError> {
    if let Some(raw) = route.as_ir_route().passthrough(payload) {
        return Ok(Cow::Borrowed(raw));
    }
    let canonical = codec_for(route.ingress).decode_request(payload)?;
    let encoded = codec_for(route.egress).encode_request(&canonical)?;
    Ok(Cow::Owned(encoded))
}

/// Translates a unary inference response, using zero-copy passthrough on eligible routes (`I-05`, `I-06`).
pub fn translate_response<'a>(
    route: &GatewayRoute,
    payload: &'a [u8],
) -> Result<Cow<'a, [u8]>, ProtocolError> {
    if let Some(raw) = route.as_ir_route().passthrough(payload) {
        return Ok(Cow::Borrowed(raw));
    }
    let canonical = codec_for(route.ingress).decode_response(payload)?;
    let encoded = codec_for(route.egress).encode_response(&canonical)?;
    Ok(Cow::Owned(encoded))
}

fn merge_usage(prev: Usage, next: Usage) -> Usage {
    let pick = |new: u64, old: u64| if new == 0 { old } else { new };
    let prompt = pick(next.prompt_tokens, prev.prompt_tokens);
    let completion = pick(next.completion_tokens, prev.completion_tokens);
    let total = if prompt != 0 || completion != 0 {
        prompt.saturating_add(completion)
    } else {
        pick(next.total_tokens, prev.total_tokens)
    };
    Usage {
        prompt_tokens: prompt,
        completion_tokens: completion,
        total_tokens: total,
        reasoning_tokens: match next.reasoning_tokens {
            Some(value) if value != 0 => Some(value),
            _ => prev.reasoning_tokens.or(next.reasoning_tokens),
        },
        cache_read_tokens: match next.cache_read_tokens {
            Some(value) if value != 0 => Some(value),
            _ => prev.cache_read_tokens.or(next.cache_read_tokens),
        },
    }
}

struct TranslateStream {
    decoder: Decoder,
    ingress: Codec,
    egress: Codec,
    anthropic: Option<Box<MessageStream>>,
    usage: Option<Usage>,
    saw_done: bool,
    sealed: bool,
}

enum StreamMode {
    FastPath(WireTap),
    Translate(Box<TranslateStream>),
}

/// Stateful SSE and NDJSON stream translator supporting zero-copy fast-path observation and cross-dialect translation (`I-05`, `I-06`, `I-07`).
pub struct StreamTranslator {
    mode: StreamMode,
    observed_frames: usize,
}

impl fmt::Debug for StreamTranslator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamTranslator")
            .field("fast_path", &self.is_fast_path())
            .field("observed_frames", &self.observed_frames)
            .finish()
    }
}

impl StreamTranslator {
    /// Creates a stream translator configured for `route`.
    #[must_use]
    pub fn new(route: GatewayRoute) -> Self {
        let mode = if route.is_fast_path() {
            StreamMode::FastPath(WireTap::new(route.ingress))
        } else {
            StreamMode::Translate(Box::new(TranslateStream {
                decoder: Decoder::new(route.ingress),
                ingress: codec_for(route.ingress),
                egress: codec_for(route.egress),
                anthropic: (route.egress == Dialect::Anthropic).then(Box::default),
                usage: None,
                saw_done: false,
                sealed: false,
            }))
        };
        Self {
            mode,
            observed_frames: 0,
        }
    }

    /// Returns `true` when operating in zero-copy wire passthrough mode.
    #[must_use]
    pub fn is_fast_path(&self) -> bool {
        matches!(self.mode, StreamMode::FastPath(_))
    }

    /// Returns the number of wire frames observed on fast-path or canonical events decoded on translate path.
    #[must_use]
    pub fn observed_frames(&self) -> usize {
        self.observed_frames
    }

    /// Processes an arbitrary byte chunk, returning a borrowed slice on fast-path or translated wire bytes.
    pub fn feed<'a>(&mut self, chunk: &'a [u8]) -> Result<Cow<'a, [u8]>, ProtocolError> {
        match &mut self.mode {
            StreamMode::FastPath(tap) => {
                self.observed_frames += tap.observe(chunk);
                Ok(Cow::Borrowed(chunk))
            }
            StreamMode::Translate(state) => {
                if state.sealed {
                    return Ok(Cow::Owned(Vec::new()));
                }
                let sse_events = state.decoder.feed(chunk)?;
                let mut out = Vec::new();
                for sse in &sse_events {
                    if state.sealed {
                        break;
                    }
                    process_sse_frame(state, sse, &mut out, &mut self.observed_frames)?;
                }
                Ok(Cow::Owned(out))
            }
        }
    }

    /// Flushes any pending trailing frame at stream EOF (no-op empty `Vec` on fast-path).
    pub fn finish(&mut self) -> Result<Vec<u8>, ProtocolError> {
        match &mut self.mode {
            StreamMode::FastPath(_) => Ok(Vec::new()),
            StreamMode::Translate(state) => {
                if state.sealed {
                    return Ok(Vec::new());
                }
                let mut out = Vec::new();
                if let Some(sse) = state.decoder.finish()? {
                    process_sse_frame(state, &sse, &mut out, &mut self.observed_frames)?;
                }
                if state.sealed {
                    return Ok(out);
                }
                if self.observed_frames == 0 {
                    return Ok(out);
                }
                if !state.saw_done {
                    return Err(CodecError::MissingField("finish_reason").into());
                }
                if matches!(state.ingress, Codec::OpenAi(_) | Codec::Anthropic(_)) {
                    return Err(CodecError::MissingField("stream_terminator").into());
                }
                finalize_egress(state, &mut out)?;
                state.sealed = true;
                Ok(out)
            }
        }
    }
}

fn finalize_egress(stream: &mut TranslateStream, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    if let Some(state) = stream.anthropic.as_deref_mut() {
        for (event_name, data) in state.finish()? {
            encode_sse_event_into(out, event_name, &data)?;
        }
    } else if matches!(stream.egress, Codec::OpenAi(_)) {
        if let Some(usage) = stream.usage.take() {
            for (event_name, data) in stream
                .egress
                .encode_stream_event(&StreamEvent::Usage { usage })?
            {
                encode_sse_event_into(out, event_name, &data)?;
            }
        }
        encode_sse_event_into(out, None, "[DONE]")?;
    }
    Ok(())
}

fn is_terminal_sse(ingress: Codec, sse: &SseEvent) -> bool {
    match ingress {
        Codec::OpenAi(_) | Codec::Gemini(_) => sse.data.trim() == "[DONE]",
        Codec::Anthropic(_) => {
            AnthropicCodec::is_terminal_frame(sse.event.as_deref(), sse.data.as_bytes())
        }
        Codec::Ollama(_) => false,
    }
}

fn process_sse_frame(
    stream: &mut TranslateStream,
    sse: &SseEvent,
    out: &mut Vec<u8>,
    observed_frames: &mut usize,
) -> Result<(), ProtocolError> {
    let events = stream
        .ingress
        .decode_stream_event(sse.event.as_deref(), sse.data.as_bytes())?;
    *observed_frames += events.len();
    let mut frame_done = false;
    for ev in &events {
        if matches!(ev, StreamEvent::Done { .. }) {
            frame_done = true;
            stream.saw_done = true;
        }
        let frames = match stream.anthropic.as_deref_mut() {
            Some(state) => state.push(ev)?,
            None => match ev {
                StreamEvent::Usage { usage } => {
                    let merged = match stream.usage {
                        Some(prev) => merge_usage(prev, *usage),
                        None => *usage,
                    };
                    stream.usage = Some(merged);
                    if matches!(stream.egress, Codec::OpenAi(_)) {
                        Vec::new()
                    } else {
                        stream
                            .egress
                            .encode_stream_event(&StreamEvent::Usage { usage: merged })?
                    }
                }
                _ => stream.egress.encode_stream_event(ev)?,
            },
        };
        for (event_name, data) in frames {
            if matches!(stream.egress, Codec::Ollama(_)) {
                out.extend_from_slice(data.as_bytes());
                out.push(b'\n');
            } else {
                encode_sse_event_into(out, event_name, &data)?;
            }
        }
    }
    let terminal = is_terminal_sse(stream.ingress, sse)
        || (matches!(stream.ingress, Codec::Gemini(_) | Codec::Ollama(_)) && frame_done);
    if terminal {
        if !stream.saw_done {
            return Err(CodecError::MissingField("finish_reason").into());
        }
        finalize_egress(stream, out)?;
        stream.sealed = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kairem_ir::{ContentBlock, FinishReason, Role};

    #[test]
    fn fast_path_unary_is_zero_copy_and_skips_json_parse() {
        let vendor_and_invalid =
            b"\xff{not valid json; \"x_vendor_cache\":{\"ephemeral\":true},\"secret\":\"raw\"}";

        for dialect in [
            Dialect::OpenAi,
            Dialect::Anthropic,
            Dialect::Gemini,
            Dialect::Ollama,
        ] {
            let route = GatewayRoute::direct(dialect, dialect);
            assert!(route.is_fast_path());
            assert_eq!(codec_for(dialect).dialect(), dialect);

            let req_out = translate_request(&route, vendor_and_invalid).expect("fast req");
            assert!(matches!(req_out, Cow::Borrowed(_)));
            assert!(std::ptr::eq(req_out.as_ref(), vendor_and_invalid));

            let resp_out = translate_response(&route, vendor_and_invalid).expect("fast resp");
            assert!(matches!(resp_out, Cow::Borrowed(_)));
            assert!(std::ptr::eq(resp_out.as_ref(), vendor_and_invalid));
        }

        // Any active transformation flag disables fast-path and forces decode/encode.
        let rewrite_route = GatewayRoute {
            profile_rewrite: true,
            ..GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi)
        };
        assert!(!rewrite_route.is_fast_path());
        assert!(translate_request(&rewrite_route, vendor_and_invalid).is_err());
    }

    #[test]
    fn fast_path_streaming_is_zero_copy_counts_frames_and_skips_json_parse() {
        let route = GatewayRoute::direct(Dialect::Anthropic, Dialect::Anthropic);
        let mut translator = StreamTranslator::new(route);
        assert!(translator.is_fast_path());

        let chunk1 = b"event: vendor\ndata: {invalid-json \xff\n\ndata: ";
        let chunk2 = "still-invalid-json 🌊\r\n\r\n".as_bytes();

        let out1 = translator.feed(chunk1).expect("chunk1");
        assert!(matches!(out1, Cow::Borrowed(_)));
        assert!(std::ptr::eq(out1.as_ref(), chunk1));
        assert_eq!(translator.observed_frames(), 1);

        let out2 = translator.feed(chunk2).expect("chunk2");
        assert!(matches!(out2, Cow::Borrowed(_)));
        assert!(std::ptr::eq(out2.as_ref(), chunk2));
        assert_eq!(translator.observed_frames(), 2);

        assert!(translator.finish().expect("finish").is_empty());
    }

    #[test]
    fn cross_dialect_unary_request_and_response_translation_matrix() {
        let openai_req = r#"{
            "model": "gpt-5",
            "messages": [
                {"role": "system", "content": "Be concise."},
                {"role": "user", "content": "Xin chào 中文 🌊"}
            ],
            "max_tokens": 128,
            "temperature": 0.25,
            "stream": false
        }"#
        .as_bytes();

        // OpenAI -> Anthropic -> Gemini -> Ollama -> OpenAI
        let to_anth = translate_request(
            &GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
            openai_req,
        )
        .expect("openai->anthropic");
        assert!(matches!(to_anth, Cow::Owned(_)));

        let to_gem = translate_request(
            &GatewayRoute::direct(Dialect::Anthropic, Dialect::Gemini),
            &to_anth,
        )
        .expect("anthropic->gemini");

        let to_ollama = translate_request(
            &GatewayRoute::direct(Dialect::Gemini, Dialect::Ollama),
            &to_gem,
        )
        .expect("gemini->ollama");

        let back_openai = translate_request(
            &GatewayRoute::direct(Dialect::Ollama, Dialect::OpenAi),
            &to_ollama,
        )
        .expect("ollama->openai");

        let canonical = codec_for(Dialect::OpenAi)
            .decode_request(&back_openai)
            .expect("decode round-trip req");
        assert_eq!(canonical.model, "gpt-5");
        assert_eq!(canonical.system.as_deref(), Some("Be concise."));
        assert_eq!(canonical.max_tokens, Some(128));
        assert_eq!(canonical.messages.len(), 1);
        assert_eq!(canonical.messages[0].role, Role::User);
        assert_eq!(
            canonical.messages[0].content,
            vec![ContentBlock::Text {
                text: String::from("Xin chào 中文 🌊"),
            }]
        );

        // Response: Anthropic -> OpenAI -> Gemini -> Ollama
        let anth_resp = r#"{
            "id": "msg_01",
            "type": "message",
            "role": "assistant",
            "model": "claude-4",
            "content": [{"type": "text", "text": "Hello 🌊"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 12, "output_tokens": 7}
        }"#
        .as_bytes();

        let r_oai = translate_response(
            &GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi),
            anth_resp,
        )
        .expect("anth->oai resp");
        let r_gem = translate_response(
            &GatewayRoute::direct(Dialect::OpenAi, Dialect::Gemini),
            &r_oai,
        )
        .expect("oai->gem resp");
        let r_ol = translate_response(
            &GatewayRoute::direct(Dialect::Gemini, Dialect::Ollama),
            &r_gem,
        )
        .expect("gem->ollama resp");

        let decoded = codec_for(Dialect::Ollama)
            .decode_response(&r_ol)
            .expect("decode final resp");
        assert_eq!(decoded.model, "claude-4");
        assert_eq!(decoded.finish_reason, FinishReason::Stop);
        assert_eq!(
            decoded.usage,
            Usage {
                prompt_tokens: 12,
                completion_tokens: 7,
                total_tokens: 19,
                reasoning_tokens: None,
                cache_read_tokens: None,
            }
        );
        assert_eq!(
            decoded.message.content,
            vec![ContentBlock::Text {
                text: String::from("Hello 🌊"),
            }]
        );
    }

    #[test]
    fn cross_dialect_streaming_one_byte_chunks_and_split_utf8() {
        let pairs = [
            (Dialect::OpenAi, Dialect::Anthropic),
            (Dialect::Anthropic, Dialect::Gemini),
            (Dialect::Gemini, Dialect::Ollama),
            (Dialect::Ollama, Dialect::OpenAi),
        ];

        let expected = vec![
            StreamEvent::MessageStart {
                id: String::from("m1"),
                model: String::from("test-model"),
            },
            StreamEvent::TextDelta {
                text: String::from("Tiếng Việt 中文 🌊"),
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
                finish_reason: FinishReason::Stop,
            },
        ];

        for (ingress, egress) in pairs {
            let mut ingress_wire = Vec::new();
            let in_codec = codec_for(ingress);
            for ev in &expected {
                for (name, data) in in_codec.encode_stream_event(ev).expect("encode in") {
                    if ingress == Dialect::Ollama {
                        ingress_wire.extend(data.as_bytes());
                        ingress_wire.push(b'\n');
                    } else {
                        encode_sse_event_into(&mut ingress_wire, name, &data).expect("sse");
                    }
                }
            }
            match ingress {
                Dialect::OpenAi => {
                    encode_sse_event_into(&mut ingress_wire, None, "[DONE]").expect("sse");
                }
                Dialect::Anthropic => {
                    encode_sse_event_into(
                        &mut ingress_wire,
                        Some("message_stop"),
                        r#"{"type":"message_stop"}"#,
                    )
                    .expect("sse");
                }
                Dialect::Gemini | Dialect::Ollama => {}
            }
            // Strip the final blank line on the last event to exercise finish() flush too.
            let ending: &[u8] = if ingress == Dialect::Ollama {
                b"\n"
            } else {
                b"\n\n"
            };
            let trimmed_wire = ingress_wire.strip_suffix(ending).expect("trailing eof");

            let mut translator = StreamTranslator::new(GatewayRoute::direct(ingress, egress));
            assert!(!translator.is_fast_path());

            let mut egress_wire = Vec::new();
            for byte in trimmed_wire.chunks(1) {
                let out = translator.feed(byte).expect("feed 1 byte");
                assert!(matches!(out, Cow::Owned(_)));
                egress_wire.extend_from_slice(&out);
            }
            egress_wire.extend_from_slice(&translator.finish().expect("finish"));
            assert_eq!(translator.observed_frames(), expected.len());

            // Decode egress wire bytes with the egress codec and verify canonical equality.
            let out_codec = codec_for(egress);
            let mut dec = Decoder::new(egress);
            let mut decoded = Vec::new();
            for frame in dec.feed(&egress_wire).expect("egress sse") {
                decoded.extend(
                    out_codec
                        .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                        .expect("decode egress"),
                );
            }
            if let Some(frame) = dec.finish().expect("egress finish") {
                decoded.extend(
                    out_codec
                        .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                        .expect("decode egress tail"),
                );
            }
            let mut expected = expected.clone();
            if egress == Dialect::Anthropic {
                // Messages starts with zero counters and numbers every block, including thinking and text.
                expected.insert(
                    1,
                    StreamEvent::Usage {
                        usage: Usage::default(),
                    },
                );
            } else if egress == Dialect::OpenAi {
                // OpenAI emits one cumulative usage chunk after finish_reason, right before [DONE].
                if let Some(pos) = expected
                    .iter()
                    .position(|ev| matches!(ev, StreamEvent::Usage { .. }))
                {
                    let usage = expected.remove(pos);
                    expected.push(usage);
                }
            }
            assert_eq!(decoded, expected, "mismatch on {ingress:?} -> {egress:?}");
        }
    }

    #[test]
    fn protocol_error_redacts_prompt_and_secret_bytes_in_display_and_debug() {
        let secret = "sk-live-SUPER_SECRET_PROMPT_LEAK_999";
        let bad_role =
            format!(r#"{{"model":"gpt-5","messages":[{{"role":"{secret}","content":"hi"}}]}}"#);
        let err = translate_request(
            &GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
            bad_role.as_bytes(),
        )
        .expect_err("unsupported role");

        let display = format!("{err}");
        let debug = format!("{err:?}");
        assert!(
            !display.contains(secret),
            "Display leaked secret: {display}"
        );
        assert!(!debug.contains(secret), "Debug leaked secret: {debug}");

        let bad_json = format!(r#"{{"model": "{secret}"#,);
        let err2 = translate_request(
            &GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
            bad_json.as_bytes(),
        )
        .expect_err("invalid json");
        assert!(!format!("{err2}").contains(secret));
        assert!(!format!("{err2:?}").contains(secret));
    }
}
