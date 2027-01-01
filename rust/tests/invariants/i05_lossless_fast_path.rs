//! Invariant I-05: Lossless zero-copy fast-path when ingress == egress and no
//! transformation flags are active, with automatic Canonical IR fallback otherwise (ADR-002).

#![forbid(unsafe_code)]

use std::borrow::Cow;

use kairem_gateway::pipeline::{
    GatewayRoute, StreamTranslator, codec_for, translate_request, translate_response,
};
use kairem_ir::{
    CanonicalRequest, CanonicalResponse, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, Role, StreamEvent, Usage,
};
use kairem_sse::{FrameTap, encode_sse_event};

const ALL_DIALECTS: [Dialect; 4] = [
    Dialect::OpenAi,
    Dialect::Anthropic,
    Dialect::Gemini,
    Dialect::Ollama,
];

fn sample_request() -> CanonicalRequest {
    CanonicalRequest {
        model: String::from("kairem-fast-test"),
        system: Some(String::from("Be concise.")),
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text {
                text: String::from("Ping"),
            }],
        }],
        tools: Vec::new(),
        max_tokens: Some(64),
        temperature: Some(0.0),
        stream: false,
    }
}

fn sample_response() -> CanonicalResponse {
    CanonicalResponse {
        id: String::from("resp_fast_1"),
        model: String::from("kairem-fast-test"),
        message: Message {
            role: Role::Assistant,
            content: vec![ContentBlock::Text {
                text: String::from("Pong"),
            }],
        },
        finish_reason: FinishReason::Stop,
        usage: Usage {
            prompt_tokens: 4,
            completion_tokens: 2,
            total_tokens: 6,
            reasoning_tokens: None,
            cache_read_tokens: None,
        },
    }
}

fn sample_stream_wire(dialect: Dialect) -> Vec<u8> {
    let codec = codec_for(dialect);
    let mut wire = Vec::new();
    let events = [
        StreamEvent::TextDelta {
            text: String::from("ok"),
        },
        StreamEvent::Done {
            finish_reason: FinishReason::Stop,
        },
    ];
    for event in &events {
        for (name, data) in codec.encode_stream_event(event).expect("encode stream") {
            if dialect == Dialect::Ollama {
                wire.extend_from_slice(data.as_bytes());
                wire.push(b'\n');
            } else {
                wire.extend_from_slice(&encode_sse_event(name, &data).expect("encode sse"));
            }
        }
    }
    wire
}

#[derive(Default)]
struct NdjsonTap {
    nonempty: bool,
}

impl NdjsonTap {
    fn observe(&mut self, bytes: &[u8]) -> usize {
        let mut records = 0;
        for &byte in bytes {
            if byte == b'\n' {
                if std::mem::take(&mut self.nonempty) {
                    records += 1;
                }
            } else if !byte.is_ascii_whitespace() {
                self.nonempty = true;
            }
        }
        records
    }
}

#[test]
fn unary_fast_path_preserves_vendor_fields_and_raw_bytes_zero_copy_for_all_dialects() {
    let vendor_json = concat!(
        "{  \"model\" : \"gpt-5\" , ",
        "\"x_vendor_cache_control\":{\"type\":\"ephemeral\",\"ttl_seconds\":300}, ",
        "\"x_vendor_extensions\":{\"nested\":[true,null,42],\"preserve_order\":\"yes\"}, ",
        "\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}] }"
    )
    .as_bytes();
    let non_json_raw = b"\xff\x00{not-valid-json;\"x_vendor_cache_control\":{\"raw\":true}";
    let empty: &[u8] = b"";

    for dialect in ALL_DIALECTS {
        let route = GatewayRoute::direct(dialect, dialect);
        assert!(
            route.is_fast_path(),
            "same-dialect direct route must be fast-path for {dialect:?}"
        );

        for payload in [vendor_json, non_json_raw, empty] {
            let req_out = translate_request(&route, payload)
                .expect("fast-path request must succeed without JSON parse");
            assert!(
                matches!(req_out, Cow::Borrowed(_)),
                "fast-path request must return Cow::Borrowed for {dialect:?}"
            );
            assert!(
                std::ptr::eq(req_out.as_ref(), payload),
                "fast-path request must preserve exact slice pointer for {dialect:?}"
            );
            assert_eq!(req_out.as_ref(), payload);

            let resp_out = translate_response(&route, payload)
                .expect("fast-path response must succeed without JSON parse");
            assert!(
                matches!(resp_out, Cow::Borrowed(_)),
                "fast-path response must return Cow::Borrowed for {dialect:?}"
            );
            assert!(
                std::ptr::eq(resp_out.as_ref(), payload),
                "fast-path response must preserve exact slice pointer for {dialect:?}"
            );
            assert_eq!(resp_out.as_ref(), payload);
        }
    }
}

#[test]
fn streaming_fast_path_counts_native_frames_zero_copy_for_all_dialects() {
    let sse_chunks: &[&[u8]] = &[
        b"event: x_vendor_meta\ndata: {\"x_vendor_cache_control\":{\"hit\":true}}\n\n",
        b"data: \xff{raw-non-json-frame}\r\n",
        b"",
        b"\r\n",
        b"event: x_vendor_tail\rdata: split-cr ",
        "Tiếng Việt 🌊\r\r".as_bytes(),
        b"data: trailing-incomplete-frame",
    ];
    let ndjson_chunks: &[&[u8]] = &[
        b"{\"message\":{\"role\":\"assistant\",\"content\":\"Ch",
        "ào 🌊\"}}\r\n".as_bytes(),
        b"",
        b"\r\n",
        b" \n",
        b"{\"done\":true}\n",
        b"{\"done\":false}",
    ];

    let mut oracle_tap = FrameTap::new();
    let sse_frames: usize = sse_chunks.iter().map(|c| oracle_tap.observe(c)).sum();
    assert_eq!(sse_frames, 3);
    let mut oracle_ndjson = NdjsonTap::default();
    let ndjson_records: usize = ndjson_chunks.iter().map(|c| oracle_ndjson.observe(c)).sum();
    assert_eq!(ndjson_records, 2);

    for dialect in ALL_DIALECTS {
        let is_ollama = dialect == Dialect::Ollama;
        let (chunks, expected_frames) = if is_ollama {
            (ndjson_chunks, ndjson_records)
        } else {
            (sse_chunks, sse_frames)
        };
        let route = GatewayRoute::direct(dialect, dialect);
        let mut translator = StreamTranslator::new(route);
        assert!(translator.is_fast_path());

        let mut running_sse = FrameTap::new();
        let mut running_ndjson = NdjsonTap::default();
        let mut expected_so_far = 0usize;

        for &chunk in chunks {
            expected_so_far += if is_ollama {
                running_ndjson.observe(chunk)
            } else {
                running_sse.observe(chunk)
            };
            let out = translator
                .feed(chunk)
                .expect("fast-path stream feed must never parse JSON or UTF-8");
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "fast-path stream feed must return Cow::Borrowed for {dialect:?}"
            );
            assert!(
                std::ptr::eq(out.as_ref(), chunk),
                "fast-path stream feed must preserve exact chunk pointer for {dialect:?}"
            );
            assert_eq!(translator.observed_frames(), expected_so_far);
        }

        assert_eq!(translator.observed_frames(), expected_frames);
        assert!(
            translator.finish().expect("fast-path finish").is_empty(),
            "fast-path finish must emit no extra bytes"
        );
    }
}

#[test]
fn rewrite_flags_and_cross_dialect_routes_fall_back_to_owned_ir_translation() {
    let invalid_raw = b"\xff{not-json;\"x_vendor_cache_control\":true}";
    let req = sample_request();
    let resp = sample_response();

    // All 8 rewrite-flag combinations on every same-dialect pair.
    for dialect in ALL_DIALECTS {
        let codec = codec_for(dialect);
        let valid_req = codec.encode_request(&req).expect("encode valid req");
        let valid_resp = codec.encode_response(&resp).expect("encode valid resp");
        let valid_stream = sample_stream_wire(dialect);

        for bits in 0u8..8 {
            let profile_rewrite = (bits & 1) != 0;
            let content_middleware = (bits & 2) != 0;
            let stream_rewrite = (bits & 4) != 0;
            let route = GatewayRoute {
                ingress: dialect,
                egress: dialect,
                profile_rewrite,
                content_middleware,
                stream_rewrite,
            };
            let expect_fast = !profile_rewrite && !content_middleware && !stream_rewrite;
            assert_eq!(route.is_fast_path(), expect_fast, "route={route:?}");

            if expect_fast {
                let out = translate_request(&route, invalid_raw).expect("fast req");
                assert!(matches!(out, Cow::Borrowed(_)));
                assert!(std::ptr::eq(out.as_ref(), invalid_raw));
            } else {
                // Invalid raw bytes must fail decode, proving IR path ran.
                assert!(
                    translate_request(&route, invalid_raw).is_err(),
                    "rewrite route must parse IR for request: {route:?}"
                );
                assert!(
                    translate_response(&route, invalid_raw).is_err(),
                    "rewrite route must parse IR for response: {route:?}"
                );

                // Valid payloads return Cow::Owned translated output.
                let req_out = translate_request(&route, &valid_req).expect("owned req");
                assert!(matches!(req_out, Cow::Owned(_)));
                let resp_out = translate_response(&route, &valid_resp).expect("owned resp");
                assert!(matches!(resp_out, Cow::Owned(_)));

                let mut st = StreamTranslator::new(route);
                assert!(!st.is_fast_path());
                let st_out = st.feed(&valid_stream).expect("owned stream");
                assert!(matches!(st_out, Cow::Owned(_)));
                assert!(!st_out.is_empty());
                assert!(st.observed_frames() >= 2);
            }
        }
    }

    // All 12 cross-dialect pairs (ingress != egress) with all flags false.
    for ingress in ALL_DIALECTS {
        let in_codec = codec_for(ingress);
        let valid_req = in_codec.encode_request(&req).expect("encode req");
        let valid_resp = in_codec.encode_response(&resp).expect("encode resp");
        let valid_stream = sample_stream_wire(ingress);

        for egress in ALL_DIALECTS {
            if ingress == egress {
                continue;
            }
            let route = GatewayRoute::direct(ingress, egress);
            assert!(!route.is_fast_path());
            assert!(translate_request(&route, invalid_raw).is_err());
            assert!(translate_response(&route, invalid_raw).is_err());

            let req_out = translate_request(&route, &valid_req).expect("cross req");
            assert!(matches!(req_out, Cow::Owned(_)));
            let resp_out = translate_response(&route, &valid_resp).expect("cross resp");
            assert!(matches!(resp_out, Cow::Owned(_)));

            let mut st = StreamTranslator::new(route);
            assert!(!st.is_fast_path());
            let st_out = st.feed(&valid_stream).expect("cross stream");
            assert!(matches!(st_out, Cow::Owned(_)));
            assert!(!st_out.is_empty());
        }
    }
}
