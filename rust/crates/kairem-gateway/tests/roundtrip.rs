//! Bidirectional round-trip checks driven from a single client route with
//! literal provider payloads (independent of the production encoders).

use std::borrow::Cow;

use kairem_gateway::pipeline::{
    GatewayRoute, StreamTranslator, codec_for, translate_request, translate_response,
};
use kairem_ir::{ContentBlock, Dialect, FinishReason, ProtocolCodec, StreamEvent};
use kairem_sse::{SseDecoder, SseEvent};

const ALL_DIALECTS: [Dialect; 4] = [
    Dialect::OpenAi,
    Dialect::Anthropic,
    Dialect::Gemini,
    Dialect::Ollama,
];

fn request_wire(dialect: Dialect) -> &'static [u8] {
    match dialect {
        Dialect::OpenAi => {
            br#"{"model":"m","messages":[{"role":"user","content":"hello"}],"max_tokens":17}"#
        }
        Dialect::Anthropic => {
            br#"{"model":"m","max_tokens":17,"messages":[{"role":"user","content":"hello"}]}"#
        }
        Dialect::Gemini => {
            br#"{"model":"m","contents":[{"role":"user","parts":[{"text":"hello"}]}],"generationConfig":{"maxOutputTokens":17}}"#
        }
        Dialect::Ollama => {
            br#"{"model":"m","messages":[{"role":"user","content":"hello"}],"stream":false,"options":{"num_predict":17}}"#
        }
    }
}

fn response_wire(dialect: Dialect) -> &'static [u8] {
    match dialect {
        Dialect::OpenAi => {
            br#"{"id":"r1","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"world"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#
        }
        Dialect::Anthropic => {
            br#"{"id":"r1","type":"message","model":"m","role":"assistant","content":[{"type":"text","text":"world"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":2}}"#
        }
        Dialect::Gemini => {
            br#"{"responseId":"r1","modelVersion":"m","candidates":[{"content":{"role":"model","parts":[{"text":"world"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"totalTokenCount":5}}"#
        }
        Dialect::Ollama => {
            br#"{"model":"m","message":{"role":"assistant","content":"world"},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":2}"#
        }
    }
}

fn stream_wire(dialect: Dialect) -> &'static [u8] {
    match dialect {
        Dialect::OpenAi => concat!(
            "data: {\"id\":\"c1\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"world\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"c1\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n",
        )
        .as_bytes(),
        Dialect::Anthropic => concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"m\",\"content\":[],\"usage\":{\"input_tokens\":3,\"output_tokens\":0}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        )
        .as_bytes(),
        Dialect::Gemini => concat!(
            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"world\"}]}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":2,\"totalTokenCount\":5}}\n\n",
        )
        .as_bytes(),
        Dialect::Ollama => concat!(
            "{\"model\":\"m\",\"message\":{\"role\":\"assistant\",\"content\":\"world\"},\"done\":false}\n",
            "{\"model\":\"m\",\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":3,\"eval_count\":2}\n",
        )
        .as_bytes(),
    }
}

fn decode_stream_wire(dialect: Dialect, wire: &[u8]) -> Vec<StreamEvent> {
    let codec = codec_for(dialect);
    let frames: Vec<SseEvent> = if dialect == Dialect::Ollama {
        std::str::from_utf8(wire)
            .expect("utf8 ndjson")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| SseEvent {
                data: line.to_owned(),
                event: None,
                id: None,
                retry: None,
            })
            .collect()
    } else {
        let mut decoder = SseDecoder::new();
        let mut frames = Vec::new();
        for chunk in wire.chunks(1) {
            frames.extend(decoder.feed(chunk).expect("bytewise sse"));
        }
        if let Some(last) = decoder.finish().expect("sse finish") {
            frames.push(last);
        }
        frames
    };
    frames
        .iter()
        .flat_map(|frame| {
            codec
                .decode_stream_event(frame.event.as_deref(), frame.data.as_bytes())
                .expect("decode client stream frame")
        })
        .collect()
}

#[test]
fn response_route_swaps_dialects_and_preserves_flags() {
    for client in ALL_DIALECTS {
        for upstream in ALL_DIALECTS {
            let route = GatewayRoute {
                ingress: client,
                egress: upstream,
                profile_rewrite: true,
                content_middleware: false,
                stream_rewrite: true,
            };
            let response = route.response_route();
            assert_eq!(response.ingress, upstream);
            assert_eq!(response.egress, client);
            assert_eq!(response.profile_rewrite, route.profile_rewrite);
            assert_eq!(response.content_middleware, route.content_middleware);
            assert_eq!(response.stream_rewrite, route.stream_rewrite);
            assert_eq!(response.response_route(), route);
        }
    }
}

#[test]
fn client_route_round_trips_request_response_and_stream_for_all_pairs() {
    for client in ALL_DIALECTS {
        let client_codec = codec_for(client);
        let client_request = request_wire(client);
        let request_out = translate_request(&GatewayRoute::direct(client, client), client_request)
            .expect("same-dialect request fast path");
        assert!(matches!(request_out, Cow::Borrowed(_)));

        for upstream in ALL_DIALECTS {
            let route = GatewayRoute::direct(client, upstream);
            let response_route = route.response_route();

            // 1. Client -> upstream request translation.
            let upstream_request =
                translate_request(&route, client_request).expect("translate request");
            if client == upstream {
                assert!(matches!(upstream_request, Cow::Borrowed(_)));
                assert_eq!(upstream_request.as_ref(), client_request);
            }
            let decoded_request = codec_for(upstream)
                .decode_request(&upstream_request)
                .expect("decode upstream request");
            assert_eq!(decoded_request.model, "m", "{client:?}->{upstream:?}");
            assert_eq!(
                decoded_request.max_tokens,
                Some(17),
                "{client:?}->{upstream:?}"
            );
            assert_eq!(
                decoded_request.messages[0].content,
                vec![ContentBlock::Text {
                    text: "hello".into()
                }],
                "{client:?}->{upstream:?}"
            );

            // 2. Upstream -> client unary response translation.
            let upstream_response = response_wire(upstream);
            let client_response =
                translate_response(&response_route, upstream_response).expect("translate response");
            if client == upstream {
                assert!(matches!(client_response, Cow::Borrowed(_)));
                assert_eq!(client_response.as_ref(), upstream_response);
            }
            let decoded_response = client_codec
                .decode_response(&client_response)
                .expect("decode client response");
            assert_eq!(
                decoded_response.message.content,
                vec![ContentBlock::Text {
                    text: "world".into()
                }],
                "{client:?}<-{upstream:?}"
            );
            assert_eq!(
                decoded_response.finish_reason,
                FinishReason::Stop,
                "{client:?}<-{upstream:?}"
            );
            let usage = decoded_response.usage;
            assert_eq!(
                (
                    usage.prompt_tokens,
                    usage.completion_tokens,
                    usage.total_tokens
                ),
                (3, 2, 5),
                "{client:?}<-{upstream:?}"
            );

            // 3. Upstream -> client streaming translation (bytewise).
            let upstream_stream = stream_wire(upstream);
            let mut translator = StreamTranslator::new(response_route);
            assert_eq!(
                translator.is_fast_path(),
                client == upstream,
                "{client:?}<-{upstream:?}"
            );
            let mut client_stream = Vec::new();
            for chunk in upstream_stream.chunks(1) {
                let out = translator.feed(chunk).expect("feed response stream");
                if client == upstream {
                    assert!(
                        matches!(out, Cow::Borrowed(bytes) if std::ptr::eq(bytes, chunk)),
                        "fast-path stream must stay zero-copy"
                    );
                } else {
                    assert!(matches!(out, Cow::Owned(_)));
                }
                client_stream.extend_from_slice(&out);
            }
            client_stream.extend_from_slice(&translator.finish().expect("finish stream"));

            let events = decode_stream_wire(client, &client_stream);
            let text: String = events
                .iter()
                .filter_map(|event| match event {
                    StreamEvent::TextDelta { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(text, "world", "{client:?}<-{upstream:?}");
            let done = events.iter().rev().find_map(|event| match event {
                StreamEvent::Done { finish_reason } => Some(finish_reason),
                _ => None,
            });
            assert_eq!(
                done,
                Some(&FinishReason::Stop),
                "{client:?}<-{upstream:?} stream completion"
            );
        }
    }
}
