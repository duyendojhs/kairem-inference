//! Invariant I-07: 1-byte SSE chunking, mixed line endings, multi-byte UTF-8
//! safety, and fail-closed SSE security validation across codecs and pipeline.

#![forbid(unsafe_code)]

use std::borrow::Cow;

use kairem_gateway::pipeline::{GatewayRoute, ProtocolError, StreamTranslator, codec_for};
use kairem_ir::{CodecError, Dialect, FinishReason, ProtocolCodec, StreamEvent, Usage};
use kairem_sse::{FrameTap, SseDecoder, SseError, SseEvent, encode_sse_event};

fn decode_sse_bytewise_with_empty(wire: &[u8]) -> Result<Vec<SseEvent>, SseError> {
    let mut decoder = SseDecoder::new();
    let mut out = decoder.feed(b"")?;
    for byte in wire.chunks(1) {
        out.extend(decoder.feed(byte)?);
        out.extend(decoder.feed(b"")?);
    }
    if let Some(tail) = decoder.finish()? {
        out.push(tail);
    }
    Ok(out)
}

#[test]
fn frame_tap_and_sse_decoder_preserve_multibyte_utf8_and_mixed_endings_at_one_byte_splits() {
    // 1-byte ASCII, 2-byte accented, 3-byte Vietnamese/CJK, 4-byte emoji with \n, \r, \r\n.
    let wire = concat!(
        ": keepalive comment\n",
        "event: delta\r\n",
        "id: evt-utf8-1\r",
        "retry: 1500\n",
        "data: Café résumé naïve\r\n",
        "data: Tiếng Việt 中文 🌊🚀\n",
        "\r\n",
        "event: cr_only\r",
        "data: Tiếng Việt 中文\r",
        "data: 🌊🚀\r\r",
        "data: mixed-crlf-lf 🌊\r\n\n",
        "data: trailing-eof-no-blank-line Tiếng Việt 中文 🌊🚀"
    )
    .as_bytes();

    // FrameTap whole-buffer vs 1-byte chunks with interleaved empty chunks.
    let mut whole_tap = FrameTap::new();
    let whole_count = whole_tap.observe(wire);
    assert_eq!(whole_count, 3);

    let mut byte_tap = FrameTap::new();
    let mut byte_count = byte_tap.observe(b"");
    for byte in wire.chunks(1) {
        byte_count += byte_tap.observe(byte);
        byte_count += byte_tap.observe(b"");
    }
    assert_eq!(byte_count, whole_count);
    assert_eq!(byte_tap, whole_tap);

    // SseDecoder whole-buffer vs 1-byte chunks with interleaved empty chunks.
    let mut whole_dec = SseDecoder::new();
    let mut whole_events = whole_dec.feed(wire).expect("whole feed");
    if let Some(tail) = whole_dec.finish().expect("whole finish") {
        whole_events.push(tail);
    }

    let byte_events = decode_sse_bytewise_with_empty(wire).expect("1-byte decode");
    assert_eq!(byte_events, whole_events);
    assert_eq!(
        byte_events,
        vec![
            SseEvent {
                event: Some(String::from("delta")),
                data: String::from("Café résumé naïve\nTiếng Việt 中文 🌊🚀"),
                id: Some(String::from("evt-utf8-1")),
                retry: Some(1500),
            },
            SseEvent {
                event: Some(String::from("cr_only")),
                data: String::from("Tiếng Việt 中文\n🌊🚀"),
                id: None,
                retry: None,
            },
            SseEvent {
                event: None,
                data: String::from("mixed-crlf-lf 🌊"),
                id: None,
                retry: None,
            },
            SseEvent {
                event: None,
                data: String::from("trailing-eof-no-blank-line Tiếng Việt 中文 🌊🚀"),
                id: None,
                retry: None,
            },
        ]
    );

    // encode_sse_event round-trips multi-byte UTF-8 and normalizes embedded \r\n / \r safely.
    let multiline = "Café\r\nTiếng Việt 中文\r🌊🚀\nend";
    let encoded = encode_sse_event(Some("utf8_event"), multiline).expect("encode sse");
    assert!(
        !encoded.contains(&b'\r'),
        "encoded SSE frame must never emit bare CR"
    );
    let round_tripped = decode_sse_bytewise_with_empty(&encoded).expect("round trip 1-byte");
    assert_eq!(
        round_tripped,
        vec![SseEvent {
            event: Some(String::from("utf8_event")),
            data: String::from("Café\nTiếng Việt 中文\n🌊🚀\nend"),
            id: None,
            retry: None,
        }]
    );
}

#[test]
fn stream_translator_one_byte_chunks_preserve_utf8_and_rich_events_across_dialects() {
    let pairs = [
        (Dialect::OpenAi, Dialect::Anthropic, "\r\n"),
        (Dialect::Anthropic, Dialect::Gemini, "\r"),
        (Dialect::Gemini, Dialect::Ollama, "\n"),
        (Dialect::Ollama, Dialect::OpenAi, "\r\n"),
    ];

    let expected = vec![
        StreamEvent::MessageStart {
            id: String::from("msg_utf8_01"),
            model: String::from("kairem-utf8-v1"),
        },
        StreamEvent::ThinkingDelta {
            text: String::from("Suy luận Tiếng Việt 中文 🌊"),
            signature: None,
        },
        StreamEvent::TextDelta {
            text: String::from("Café naïve Tiếng Việt 中文 🌊🚀"),
        },
        StreamEvent::ToolCallStart {
            index: 0,
            id: String::from("call_utf8_1"),
            name: String::from("translate_text"),
        },
        StreamEvent::ToolCallDelta {
            index: 0,
            arguments_delta: String::from(r#"{"text":"Tiếng Việt 中文 🌊🚀"}"#),
        },
        StreamEvent::Usage {
            usage: Usage {
                prompt_tokens: 24,
                completion_tokens: 13,
                total_tokens: 37,
                reasoning_tokens: None,
                cache_read_tokens: None,
            },
        },
        StreamEvent::Done {
            finish_reason: FinishReason::Stop,
        },
    ];

    for (ingress, egress, line_ending) in pairs {
        let in_codec = codec_for(ingress);
        let mut ingress_wire = Vec::new();
        for ev in &expected {
            for (name, data) in in_codec.encode_stream_event(ev).expect("encode ingress") {
                if ingress == Dialect::Ollama {
                    ingress_wire.extend(data.as_bytes());
                    ingress_wire.extend(line_ending.as_bytes());
                    continue;
                }
                let raw = encode_sse_event(name, &data).expect("encode sse");
                let text = std::str::from_utf8(&raw).expect("valid utf8 wire");
                ingress_wire.extend_from_slice(text.replace('\n', line_ending).as_bytes());
            }
        }
        match ingress {
            Dialect::OpenAi => {
                let raw = encode_sse_event(None, "[DONE]").expect("encode done");
                let text = std::str::from_utf8(&raw).expect("valid utf8 wire");
                ingress_wire.extend_from_slice(text.replace('\n', line_ending).as_bytes());
            }
            Dialect::Anthropic => {
                let raw = encode_sse_event(Some("message_stop"), r#"{"type":"message_stop"}"#)
                    .expect("encode message_stop");
                let text = std::str::from_utf8(&raw).expect("valid utf8 wire");
                ingress_wire.extend_from_slice(text.replace('\n', line_ending).as_bytes());
            }
            Dialect::Gemini | Dialect::Ollama => {}
        }
        // Strip final blank-line terminator to exercise EOF flush in StreamTranslator::finish().
        let double_sep = if ingress == Dialect::Ollama {
            line_ending.to_owned()
        } else {
            format!("{line_ending}{line_ending}")
        };
        let trimmed = ingress_wire
            .strip_suffix(double_sep.as_bytes())
            .expect("wire ends with blank line");

        let mut translator = StreamTranslator::new(GatewayRoute::direct(ingress, egress));
        assert!(!translator.is_fast_path());

        let mut egress_wire = Vec::new();
        egress_wire.extend_from_slice(&translator.feed(b"").expect("empty prefix"));
        for byte in trimmed.chunks(1) {
            let chunk = translator.feed(byte).expect("1-byte translate feed");
            assert!(matches!(chunk, Cow::Owned(_)));
            egress_wire.extend_from_slice(&chunk);
            egress_wire.extend_from_slice(&translator.feed(b"").expect("empty interleave"));
        }
        egress_wire.extend_from_slice(&translator.finish().expect("finish flush"));
        assert_eq!(translator.observed_frames(), expected.len());

        let out_codec = codec_for(egress);
        let frames = if egress == Dialect::Ollama {
            std::str::from_utf8(&egress_wire)
                .unwrap()
                .lines()
                .map(|line| SseEvent {
                    data: line.to_owned(),
                    event: None,
                    id: None,
                    retry: None,
                })
                .collect()
        } else {
            decode_sse_bytewise_with_empty(&egress_wire).expect("decode egress 1-byte")
        };
        let mut decoded = Vec::new();
        for frame in &frames {
            decoded.extend(
                out_codec
                    .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                    .expect("decode egress canonical events"),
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
            for event in &mut expected {
                if let StreamEvent::ToolCallStart { index, .. }
                | StreamEvent::ToolCallDelta { index, .. } = event
                {
                    *index = 2;
                }
            }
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
        assert_eq!(
            decoded, expected,
            "1-byte streaming mismatch on {ingress:?} -> {egress:?} (eol={line_ending:?})"
        );
    }
}

#[test]
fn sse_negative_security_cases_fail_closed() {
    // Invalid UTF-8 across data, event, id, retry, and truncated 4-byte emoji at EOF.
    let invalid_utf8_cases: &[(&str, &[u8])] = &[
        ("invalid_data_byte", b"data: valid-\xff-tail\n\n"),
        ("invalid_event_byte", b"event: bad-\xfe\ndata: ok\n\n"),
        ("invalid_id_byte", b"id: \x80\ndata: ok\n\n"),
        ("invalid_retry_byte", b"retry: \xc0\xaf\ndata: ok\n\n"),
        ("truncated_4byte_emoji_eof", b"data: \xf0\x9f\x8c"),
    ];

    for &(label, wire) in invalid_utf8_cases {
        let err = decode_sse_bytewise_with_empty(wire)
            .expect_err("invalid UTF-8 must be rejected fail-closed");
        assert_eq!(
            err,
            SseError::InvalidUtf8,
            "expected InvalidUtf8 on {label}"
        );
    }

    // Oversized single-line frame rejected fail-closed at 1-byte granularity.
    let mut dec = SseDecoder::with_max_frame_bytes(12);
    let mut saw_limit = None;
    for byte in b"data: 0123456789abcdef\n\n".chunks(1) {
        match dec.feed(byte) {
            Ok(_) => {}
            Err(err) => {
                saw_limit = Some(err);
                break;
            }
        }
    }
    assert_eq!(saw_limit, Some(SseError::FrameTooLarge { limit: 12 }));

    // Oversized multi-line frame rejected fail-closed at 1-byte granularity.
    let mut dec_multi = SseDecoder::with_max_frame_bytes(16);
    let mut saw_multi_limit = None;
    for byte in b"data: 1234\ndata: 5678\n\n".chunks(1) {
        match dec_multi.feed(byte) {
            Ok(_) => {}
            Err(err) => {
                saw_multi_limit = Some(err);
                break;
            }
        }
    }
    assert_eq!(saw_multi_limit, Some(SseError::FrameTooLarge { limit: 16 }));

    // CR/LF in SSE event name rejected to prevent header/frame injection.
    for bad_name in [
        "delta\ninjected",
        "delta\rinjected",
        "delta\r\ninjected",
        "\n",
        "\r",
    ] {
        assert_eq!(
            encode_sse_event(Some(bad_name), "safe"),
            Err(SseError::InvalidEventName),
            "CR/LF event name must be rejected: {bad_name:?}"
        );
    }
}

#[test]
fn anthropic_wire_has_ordered_blocks_and_one_message_stop() {
    // Handwritten upstream frames, independent of the codecs under test.
    let wire = concat!(
        "data: {\"id\":\"m\",\"model\":\"test\",\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"think\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2,\"total_tokens\":7}}\n\n",
        "data: [DONE]\n\n",
    );
    let mut stream =
        StreamTranslator::new(GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic));
    let mut out = Vec::new();
    for byte in wire.as_bytes().chunks(1) {
        out.extend_from_slice(&stream.feed(byte).unwrap());
    }
    out.extend(stream.finish().unwrap());
    assert!(stream.finish().unwrap().is_empty());
    let frames = decode_sse_bytewise_with_empty(&out).unwrap();
    let names: Vec<_> = frames
        .iter()
        .map(|frame| frame.event.as_deref().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "content_block_start",
            "content_block_delta",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop",
        ]
    );
    for frame in &frames[1..4] {
        assert!(frame.data.contains(r#""index":0"#));
    }
    for frame in &frames[4..8] {
        assert!(frame.data.contains(r#""index":1"#));
    }
    assert!(frames[8].data.contains(r#""stop_reason":"end_turn""#));
    assert!(frames[8].data.contains(r#""output_tokens":2"#));
}

#[test]
fn anthropic_translation_rejects_truncation_and_content_after_stop() {
    let route = GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic);
    let text = b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n";
    let mut incomplete = StreamTranslator::new(route);
    incomplete.feed(text).unwrap();
    assert!(incomplete.finish().is_err());

    let mut complete = StreamTranslator::new(route);
    complete.feed(text).unwrap();
    complete
        .feed(b"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
        .unwrap();
    assert!(complete.feed(text).is_err());
}

#[test]
fn anthropic_translation_preserves_initial_usage_and_finalizes_on_message_stop() {
    let route = GatewayRoute {
        profile_rewrite: true,
        ..GatewayRoute::direct(Dialect::Anthropic, Dialect::Anthropic)
    };
    let wire = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"model\":\"claude\",\"content\":[],\"usage\":{\"input_tokens\":12,\"output_tokens\":0,\"cache_read_input_tokens\":5}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{},\"usage\":{\"output_tokens\":7}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );
    let mut stream = StreamTranslator::new(route);
    let mut out = Vec::new();
    for byte in wire.as_bytes().chunks(1) {
        out.extend_from_slice(&stream.feed(byte).unwrap());
    }
    let frames = decode_sse_bytewise_with_empty(&out).unwrap();
    assert_eq!(
        frames.last().unwrap().event.as_deref(),
        Some("message_stop")
    );
    assert!(stream.feed(b"data: ignored\n\n").unwrap().is_empty());
    assert!(stream.finish().unwrap().is_empty());
    let messages: Vec<_> = frames
        .iter()
        .filter(|f| f.event.as_deref() == Some("message_delta"))
        .collect();
    assert_eq!(messages.len(), 1);
    assert!(frames[0].data.contains(r#""input_tokens":12"#));
    assert!(frames[0].data.contains(r#""cache_read_input_tokens":5"#));
    assert!(messages[0].data.contains(r#""input_tokens":12"#));
    assert!(messages[0].data.contains(r#""output_tokens":7"#));
    assert!(messages[0].data.contains(r#""stop_reason":"end_turn""#));
    assert_eq!(
        frames
            .iter()
            .filter(|f| f.event.as_deref() == Some("message_stop"))
            .count(),
        1
    );
}

#[test]
fn openai_terminal_follows_late_usage_once_and_seals_the_stream() {
    let mut stream =
        StreamTranslator::new(GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi));
    let wire = concat!(
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{},\"usage\":{\"input_tokens\":2,\"output_tokens\":4}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );
    let mut out = Vec::new();
    for byte in wire.as_bytes().chunks(1) {
        out.extend_from_slice(&stream.feed(byte).unwrap());
    }
    out.extend(stream.finish().unwrap());
    let frames = decode_sse_bytewise_with_empty(&out).unwrap();
    assert_eq!(frames.len(), 3);
    assert!(frames[0].data.contains(r#""finish_reason":"stop""#));
    assert!(frames[1].data.contains(r#""total_tokens":6"#));
    assert_eq!(frames[2].data, "[DONE]");
    assert!(stream.finish().unwrap().is_empty());
    assert!(stream.feed(wire.as_bytes()).unwrap().is_empty());
}

#[test]
fn anthropic_translation_emits_message_stop_before_eof_and_seals() {
    let mut stream =
        StreamTranslator::new(GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic));
    let wire = concat!(
        "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"},\"id\":\"m\",\"model\":\"test\"}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2,\"total_tokens\":7}}\n\n",
        "data: [DONE]\n\n",
    );
    let mut out = Vec::new();
    for byte in wire.as_bytes().chunks(1) {
        out.extend_from_slice(&stream.feed(byte).unwrap());
    }
    let frames = decode_sse_bytewise_with_empty(&out).unwrap();
    assert_eq!(
        frames.last().unwrap().event.as_deref(),
        Some("message_stop")
    );
    assert_eq!(
        frames
            .iter()
            .filter(|f| f.event.as_deref() == Some("message_stop"))
            .count(),
        1
    );
    assert!(stream.finish().unwrap().is_empty());
    assert!(
        stream
            .feed(b"data: garbage after terminal\n\n")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn openai_translation_never_fakes_success_after_interruption() {
    let mut stream =
        StreamTranslator::new(GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi));
    let delta = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n";
    let out = stream.feed(delta).unwrap();
    assert!(!String::from_utf8_lossy(&out).contains("[DONE]"));
    assert!(stream.finish().is_err());
}

#[test]
fn anthropic_to_non_anthropic_merges_cumulative_usage_and_emits_single_openai_usage_before_done() {
    let wire = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_sdk_1\",\"type\":\"message\",",
        "\"role\":\"assistant\",\"model\":\"claude-sdk\",\"content\":[],",
        "\"usage\":{\"input_tokens\":9,\"output_tokens\":0,\"cache_read_input_tokens\":4}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"SDK 🌊\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );

    // Anthropic -> OpenAI: single merged usage chunk right before one [DONE], no intermediate (9, 0, 9).
    let mut oai_stream =
        StreamTranslator::new(GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi));
    let mut oai_out = Vec::new();
    for byte in wire.as_bytes().chunks(1) {
        oai_out.extend_from_slice(&oai_stream.feed(byte).unwrap());
    }
    assert!(oai_stream.finish().unwrap().is_empty());

    let oai_frames = decode_sse_bytewise_with_empty(&oai_out).unwrap();
    assert_eq!(oai_frames.iter().filter(|f| f.data == "[DONE]").count(), 1);
    assert_eq!(oai_frames.last().unwrap().data, "[DONE]");

    let usage_indices: Vec<usize> = oai_frames
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| f.data.contains("\"usage\"").then_some(idx))
        .collect();
    assert_eq!(
        usage_indices,
        vec![oai_frames.len() - 2],
        "expected exactly one merged usage chunk immediately before [DONE]"
    );
    let usage_frame = &oai_frames[oai_frames.len() - 2];
    assert!(usage_frame.data.contains(r#""choices":[]"#));
    assert!(usage_frame.data.contains(r#""prompt_tokens":9"#));
    assert!(usage_frame.data.contains(r#""completion_tokens":2"#));
    assert!(usage_frame.data.contains(r#""total_tokens":11"#));
    assert!(usage_frame.data.contains(r#""cached_tokens":4"#));

    let finish_idx = oai_frames
        .iter()
        .position(|f| f.data.contains(r#""finish_reason":"stop""#))
        .expect("finish_reason frame");
    assert!(finish_idx < oai_frames.len() - 2);

    let oai_codec = codec_for(Dialect::OpenAi);
    let mut text = String::new();
    let mut usages = Vec::new();
    for frame in &oai_frames {
        for ev in oai_codec
            .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
            .unwrap()
        {
            match ev {
                StreamEvent::TextDelta { text: delta } => text.push_str(&delta),
                StreamEvent::Usage { usage } => usages.push(usage),
                _ => {}
            }
        }
    }
    assert_eq!(text, "Hello SDK 🌊");
    assert_eq!(
        usages,
        vec![Usage {
            prompt_tokens: 9,
            completion_tokens: 2,
            total_tokens: 11,
            reasoning_tokens: None,
            cache_read_tokens: Some(4),
        }]
    );

    // Anthropic -> Gemini & Ollama: final usage preserves cumulative prompt/cache tokens.
    for (egress, expected_cache) in [(Dialect::Gemini, Some(4)), (Dialect::Ollama, None)] {
        let mut stream = StreamTranslator::new(GatewayRoute::direct(Dialect::Anthropic, egress));
        let mut out = Vec::new();
        for byte in wire.as_bytes().chunks(1) {
            out.extend_from_slice(&stream.feed(byte).unwrap());
        }
        out.extend(stream.finish().unwrap());
        let frames = if egress == Dialect::Ollama {
            std::str::from_utf8(&out)
                .unwrap()
                .lines()
                .map(|line| {
                    assert!(line.starts_with('{') && line.ends_with('}'));
                    SseEvent {
                        data: line.to_owned(),
                        event: None,
                        id: None,
                        retry: None,
                    }
                })
                .collect()
        } else {
            decode_sse_bytewise_with_empty(&out).unwrap()
        };
        let codec = codec_for(egress);
        let mut last_usage = None;
        for frame in &frames {
            for ev in codec
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .unwrap()
            {
                if let StreamEvent::Usage { usage } = ev {
                    last_usage = Some(usage);
                }
            }
        }
        assert_eq!(
            last_usage,
            Some(Usage {
                prompt_tokens: 9,
                completion_tokens: 2,
                total_tokens: 11,
                reasoning_tokens: None,
                cache_read_tokens: expected_cache,
            }),
            "cumulative usage mismatch on Anthropic -> {egress:?}"
        );
    }
}

#[test]
fn openai_eof_after_finish_reason_without_done_fails_closed() {
    let wire_with_blank = concat!(
        "data: {\"id\":\"chatcmpl-trunc\",\"model\":\"gpt-5\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello\"}}]}\n\n",
        "data: {\"id\":\"chatcmpl-trunc\",\"model\":\"gpt-5\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
    );
    let wire_trimmed = wire_with_blank.strip_suffix("\n\n").expect("trailing");

    let routes = [
        GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic),
        GatewayRoute {
            profile_rewrite: true,
            ..GatewayRoute::direct(Dialect::OpenAi, Dialect::OpenAi)
        },
        GatewayRoute::direct(Dialect::OpenAi, Dialect::Gemini),
        GatewayRoute::direct(Dialect::OpenAi, Dialect::Ollama),
    ];

    for route in routes {
        for wire in [wire_with_blank, wire_trimmed] {
            let mut stream = StreamTranslator::new(route);
            let mut out = Vec::new();
            for byte in wire.as_bytes().chunks(1) {
                out.extend_from_slice(&stream.feed(byte).expect("feed truncated openai"));
            }
            let emitted = String::from_utf8_lossy(&out);
            assert!(
                !emitted.contains("[DONE]") && !emitted.contains("message_stop"),
                "must not emit terminal sentinel before upstream [DONE] on {route:?}: {emitted}"
            );
            assert_eq!(
                stream.finish(),
                Err(ProtocolError::Codec(CodecError::MissingField(
                    "stream_terminator"
                ))),
                "EOF after finish_reason without [DONE] must fail closed on {route:?}"
            );
            assert_eq!(
                stream.finish(),
                Err(ProtocolError::Codec(CodecError::MissingField(
                    "stream_terminator"
                ))),
                "repeated finish() must remain fail-closed on {route:?}"
            );
        }
    }

    // Positive control: trailing [DONE] with stripped blank line still seals cleanly at EOF.
    let valid_trimmed = format!("{wire_with_blank}data: [DONE]");
    let mut anth = StreamTranslator::new(GatewayRoute::direct(Dialect::OpenAi, Dialect::Anthropic));
    let mut out = Vec::new();
    for byte in valid_trimmed.as_bytes().chunks(1) {
        out.extend_from_slice(&anth.feed(byte).expect("feed valid openai"));
    }
    out.extend_from_slice(&anth.finish().expect("stripped [DONE] must seal cleanly"));
    let frames = decode_sse_bytewise_with_empty(&out).expect("decode anthropic");
    assert_eq!(
        frames.last().and_then(|f| f.event.as_deref()),
        Some("message_stop")
    );
}

#[test]
fn anthropic_eof_after_stop_reason_without_message_stop_fails_closed() {
    let wire_with_blank = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_trunc\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-4\",\"content\":[],\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":3}}\n\n",
    );
    let wire_trimmed = wire_with_blank.strip_suffix("\n\n").expect("trailing");

    let routes = [
        GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi),
        GatewayRoute {
            profile_rewrite: true,
            ..GatewayRoute::direct(Dialect::Anthropic, Dialect::Anthropic)
        },
        GatewayRoute::direct(Dialect::Anthropic, Dialect::Gemini),
        GatewayRoute::direct(Dialect::Anthropic, Dialect::Ollama),
    ];

    for route in routes {
        for wire in [wire_with_blank, wire_trimmed] {
            let mut stream = StreamTranslator::new(route);
            let mut out = Vec::new();
            for byte in wire.as_bytes().chunks(1) {
                out.extend_from_slice(&stream.feed(byte).expect("feed truncated anthropic"));
            }
            let emitted = String::from_utf8_lossy(&out);
            assert!(
                !emitted.contains("[DONE]") && !emitted.contains("message_stop"),
                "must not emit terminal sentinel before upstream message_stop on {route:?}: {emitted}"
            );
            assert_eq!(
                stream.finish(),
                Err(ProtocolError::Codec(CodecError::MissingField(
                    "stream_terminator"
                ))),
                "EOF after stop_reason without message_stop must fail closed on {route:?}"
            );
            assert_eq!(
                stream.finish(),
                Err(ProtocolError::Codec(CodecError::MissingField(
                    "stream_terminator"
                ))),
                "repeated finish() must remain fail-closed on {route:?}"
            );
        }
    }

    // Positive control: trailing message_stop with stripped blank line still seals cleanly at EOF.
    let valid_trimmed =
        format!("{wire_with_blank}event: message_stop\ndata: {{\"type\":\"message_stop\"}}");
    let mut oai = StreamTranslator::new(GatewayRoute::direct(Dialect::Anthropic, Dialect::OpenAi));
    let mut out = Vec::new();
    for byte in valid_trimmed.as_bytes().chunks(1) {
        out.extend_from_slice(&oai.feed(byte).expect("feed valid anthropic"));
    }
    out.extend_from_slice(
        &oai.finish()
            .expect("stripped message_stop must seal cleanly"),
    );
    let frames = decode_sse_bytewise_with_empty(&out).expect("decode openai");
    assert_eq!(frames.last().map(|f| f.data.as_str()), Some("[DONE]"));
}

#[test]
fn gemini_and_ollama_complete_cleanly_at_eof_without_separate_sentinel() {
    let gemini_wire = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"hi\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[]},\"finishReason\":\"STOP\"}]}\n\n",
    );
    let gemini_trimmed = gemini_wire.strip_suffix("\n\n").expect("trailing");

    let ollama_wire = concat!(
        "{\"model\":\"llama\",\"message\":{\"role\":\"assistant\",\"content\":\"hi\"},\"done\":false}\n",
        "{\"model\":\"llama\",\"done\":true,\"done_reason\":\"stop\"}\n",
    );
    let ollama_trimmed = ollama_wire.strip_suffix('\n').expect("trailing");

    for (ingress, wires) in [
        (Dialect::Gemini, [gemini_wire, gemini_trimmed]),
        (Dialect::Ollama, [ollama_wire, ollama_trimmed]),
    ] {
        for egress in [Dialect::OpenAi, Dialect::Anthropic] {
            for wire in wires {
                let mut stream = StreamTranslator::new(GatewayRoute::direct(ingress, egress));
                let mut out = Vec::new();
                for byte in wire.as_bytes().chunks(1) {
                    out.extend_from_slice(&stream.feed(byte).expect("feed"));
                }
                out.extend_from_slice(&stream.finish().expect("EOF finish must succeed"));
                assert!(stream.finish().expect("second finish").is_empty());

                let frames = decode_sse_bytewise_with_empty(&out).expect("decode egress");
                match egress {
                    Dialect::OpenAi => {
                        assert_eq!(frames.last().map(|f| f.data.as_str()), Some("[DONE]"));
                    }
                    Dialect::Anthropic => {
                        assert_eq!(
                            frames.last().and_then(|f| f.event.as_deref()),
                            Some("message_stop")
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}
