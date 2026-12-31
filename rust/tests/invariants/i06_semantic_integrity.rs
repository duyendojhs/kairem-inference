//! Invariant I-06: Cross-protocol semantic integrity across the full 4x4 dialect
//! matrix (OpenAI, Anthropic, Gemini, Ollama) plus redacted ProtocolError (I-02).

#![forbid(unsafe_code)]

use kairem_gateway::pipeline::{GatewayRoute, translate_request, translate_response};
use kairem_ir::{
    CanonicalRequest, CanonicalResponse, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, RawJson, Role, ToolDef, Usage,
};
use kairem_proto_anthropic::AnthropicCodec;
use kairem_proto_gemini::GeminiCodec;
use kairem_proto_ollama::OllamaCodec;
use kairem_proto_openai::OpenAiCodec;

const ALL_DIALECTS: [Dialect; 4] = [
    Dialect::OpenAi,
    Dialect::Anthropic,
    Dialect::Gemini,
    Dialect::Ollama,
];

const COMPLEX_SCHEMA: &str = concat!(
    r#"{"type":"object","additionalProperties":false,"#,
    r#""required":["location","metrics"],"#,
    r#""properties":{"#,
    r#""location":{"type":"object","required":["city"],"properties":{"city":{"type":"string"},"lat":{"type":"number"}}},"#,
    r#""metrics":{"type":"array","items":{"type":"string","enum":["temp_c","humidity","wind_kph"]}},"#,
    r#""strict_mode":{"type":"boolean"}}}"#
);

const NESTED_TOOL_ARGS: &str = concat!(
    r#"{"location":{"city":"Hà Nội 🌊","lat":21.0285},"#,
    r#""metrics":["temp_c","humidity"],"strict_mode":true}"#
);

fn encode_req(dialect: Dialect, req: &CanonicalRequest) -> Vec<u8> {
    match dialect {
        Dialect::OpenAi => OpenAiCodec.encode_request(req),
        Dialect::Anthropic => AnthropicCodec.encode_request(req),
        Dialect::Gemini => GeminiCodec.encode_request(req),
        Dialect::Ollama => OllamaCodec.encode_request(req),
    }
    .expect("encode request")
}

fn decode_req(dialect: Dialect, wire: &[u8]) -> CanonicalRequest {
    match dialect {
        Dialect::OpenAi => OpenAiCodec.decode_request(wire),
        Dialect::Anthropic => AnthropicCodec.decode_request(wire),
        Dialect::Gemini => GeminiCodec.decode_request(wire),
        Dialect::Ollama => OllamaCodec.decode_request(wire),
    }
    .expect("decode request")
}

fn encode_resp(dialect: Dialect, resp: &CanonicalResponse) -> Vec<u8> {
    match dialect {
        Dialect::OpenAi => OpenAiCodec.encode_response(resp),
        Dialect::Anthropic => AnthropicCodec.encode_response(resp),
        Dialect::Gemini => GeminiCodec.encode_response(resp),
        Dialect::Ollama => OllamaCodec.encode_response(resp),
    }
    .expect("encode response")
}

fn decode_resp(dialect: Dialect, wire: &[u8]) -> CanonicalResponse {
    match dialect {
        Dialect::OpenAi => OpenAiCodec.decode_response(wire),
        Dialect::Anthropic => AnthropicCodec.decode_response(wire),
        Dialect::Gemini => GeminiCodec.decode_response(wire),
        Dialect::Ollama => OllamaCodec.decode_response(wire),
    }
    .expect("decode response")
}

const fn supports_thinking_signature(dialect: Dialect) -> bool {
    matches!(dialect, Dialect::Anthropic | Dialect::Gemini)
}

const fn supports_tool_result_is_error(dialect: Dialect) -> bool {
    matches!(dialect, Dialect::Anthropic | Dialect::Gemini)
}

const fn supports_reasoning_tokens(dialect: Dialect) -> bool {
    matches!(dialect, Dialect::OpenAi | Dialect::Gemini)
}

const fn supports_cache_read_tokens(dialect: Dialect) -> bool {
    matches!(
        dialect,
        Dialect::OpenAi | Dialect::Anthropic | Dialect::Gemini
    )
}

fn build_rich_request() -> CanonicalRequest {
    CanonicalRequest {
        model: String::from("kairem-semantic-v1"),
        system: Some(String::from("Follow schema strictly. Tiếng Việt 中文 🌊")),
        messages: vec![
            Message {
                role: Role::User,
                content: vec![ContentBlock::Text {
                    text: String::from("Check forecast for Hà Nội 🌊"),
                }],
            },
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::Thinking {
                        text: String::from("Need structured weather lookup for Hanoi"),
                        signature: Some(String::from("sig_thought_opaque_901")),
                    },
                    ContentBlock::Text {
                        text: String::from("Calling forecast tool."),
                    },
                    ContentBlock::ToolUse {
                        id: String::from("call_forecast_42"),
                        name: String::from("get_forecast"),
                        input: RawJson::from_json_str(NESTED_TOOL_ARGS).expect("nested args"),
                    },
                ],
            },
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    tool_call_id: String::from("call_forecast_42"),
                    content: String::from("upstream timeout after 2s"),
                    is_error: true,
                }],
            },
        ],
        tools: vec![ToolDef {
            name: String::from("get_forecast"),
            description: Some(String::from("Fetch structured weather metrics")),
            input_schema: RawJson::from_json_str(COMPLEX_SCHEMA).expect("complex schema"),
        }],
        max_tokens: Some(1024),
        temperature: Some(0.25),
        stream: false,
    }
}

fn build_rich_response(finish_reason: FinishReason) -> CanonicalResponse {
    let mut content = vec![
        ContentBlock::Thinking {
            text: String::from("Synthesizing final tool and text answer"),
            signature: Some(String::from("sig_resp_opaque_777")),
        },
        ContentBlock::Text {
            text: String::from("Forecast ready for Hà Nội 🌊"),
        },
    ];
    if finish_reason == FinishReason::ToolCalls {
        content.push(ContentBlock::ToolUse {
            id: String::from("call_followup_99"),
            name: String::from("get_forecast"),
            input: RawJson::from_json_str(NESTED_TOOL_ARGS).expect("nested args"),
        });
    }

    CanonicalResponse {
        id: String::from("resp_semantic_01"),
        model: String::from("kairem-semantic-v1"),
        message: Message {
            role: Role::Assistant,
            content,
        },
        finish_reason,
        usage: Usage {
            prompt_tokens: 120,
            completion_tokens: 45,
            total_tokens: 165,
            reasoning_tokens: Some(18),
            cache_read_tokens: Some(32),
        },
    }
}

fn ir_route(ingress: Dialect, egress: Dialect) -> GatewayRoute {
    // Enable profile_rewrite on diagonal pairs so the full IR decode/encode runs.
    GatewayRoute {
        ingress,
        egress,
        profile_rewrite: ingress == egress,
        content_middleware: false,
        stream_rewrite: false,
    }
}

#[test]
fn request_semantic_integrity_across_all_16_dialect_pairs() {
    let canonical = build_rich_request();

    for ingress in ALL_DIALECTS {
        let ingress_wire = encode_req(ingress, &canonical);

        for egress in ALL_DIALECTS {
            let route = ir_route(ingress, egress);
            let egress_wire = translate_request(&route, &ingress_wire)
                .expect("translate request across dialect pair");
            let decoded = decode_req(egress, &egress_wire);

            let pair = format!("{ingress:?} -> {egress:?}");
            assert_eq!(decoded.model, canonical.model, "model mismatch on {pair}");
            assert_eq!(
                decoded.system, canonical.system,
                "system mismatch on {pair}"
            );
            assert_eq!(
                decoded.max_tokens, canonical.max_tokens,
                "max_tokens mismatch on {pair}"
            );
            assert_eq!(
                decoded.temperature, canonical.temperature,
                "temperature mismatch on {pair}"
            );
            assert_eq!(
                decoded.stream, canonical.stream,
                "stream mismatch on {pair}"
            );

            assert_eq!(
                decoded.messages.len(),
                3,
                "message count mismatch on {pair}"
            );
            assert_eq!(decoded.messages[0].role, Role::User, "msg0 role on {pair}");
            assert_eq!(
                decoded.messages[0].content,
                vec![ContentBlock::Text {
                    text: String::from("Check forecast for Hà Nội 🌊"),
                }],
                "msg0 content on {pair}"
            );

            assert_eq!(
                decoded.messages[1].role,
                Role::Assistant,
                "msg1 role on {pair}"
            );
            let expected_sig = (supports_thinking_signature(ingress)
                && supports_thinking_signature(egress))
            .then(|| String::from("sig_thought_opaque_901"));
            assert_eq!(
                decoded.messages[1].content.len(),
                3,
                "assistant block count on {pair}"
            );
            assert_eq!(
                decoded.messages[1].content[0],
                ContentBlock::Thinking {
                    text: String::from("Need structured weather lookup for Hanoi"),
                    signature: expected_sig,
                },
                "thinking block on {pair}"
            );
            assert_eq!(
                decoded.messages[1].content[1],
                ContentBlock::Text {
                    text: String::from("Calling forecast tool."),
                },
                "assistant text block on {pair}"
            );
            match &decoded.messages[1].content[2] {
                ContentBlock::ToolUse { id, name, input } => {
                    assert_eq!(id, "call_forecast_42", "tool_call_id on {pair}");
                    assert_eq!(name, "get_forecast", "tool name on {pair}");
                    let raw = input.as_str();
                    assert!(raw.contains("Hà Nội 🌊"), "tool args city on {pair}: {raw}");
                    assert!(raw.contains("21.0285"), "tool args lat on {pair}: {raw}");
                    assert!(raw.contains("temp_c"), "tool args array on {pair}: {raw}");
                    assert!(
                        raw.contains("strict_mode"),
                        "tool args bool on {pair}: {raw}"
                    );
                }
                other => panic!("expected ToolUse on {pair}, got {other:?}"),
            }

            assert_eq!(decoded.messages[2].role, Role::Tool, "msg2 role on {pair}");
            let expected_is_error =
                supports_tool_result_is_error(ingress) && supports_tool_result_is_error(egress);
            assert_eq!(
                decoded.messages[2].content,
                vec![ContentBlock::ToolResult {
                    tool_call_id: String::from("call_forecast_42"),
                    content: String::from("upstream timeout after 2s"),
                    is_error: expected_is_error,
                }],
                "tool result on {pair}"
            );

            assert_eq!(decoded.tools.len(), 1, "tool def count on {pair}");
            let tool = &decoded.tools[0];
            assert_eq!(tool.name, "get_forecast", "tool def name on {pair}");
            assert_eq!(
                tool.description.as_deref(),
                Some("Fetch structured weather metrics"),
                "tool def description on {pair}"
            );
            let schema = tool.input_schema.as_str();
            assert!(
                schema.contains(r#""additionalProperties":false"#),
                "schema additionalProperties on {pair}: {schema}"
            );
            assert!(
                schema.contains(r#""enum":["temp_c","humidity","wind_kph"]"#),
                "schema nested enum on {pair}: {schema}"
            );
            assert!(
                schema.contains(r#""required":["location","metrics"]"#),
                "schema required on {pair}: {schema}"
            );
        }
    }
}

#[test]
fn response_semantic_integrity_across_all_16_pairs_and_finish_reasons() {
    let finish_reasons = [
        FinishReason::Stop,
        FinishReason::Length,
        FinishReason::ToolCalls,
        FinishReason::ContentFilter,
    ];

    for reason in finish_reasons {
        let canonical = build_rich_response(reason.clone());

        for ingress in ALL_DIALECTS {
            let ingress_wire = encode_resp(ingress, &canonical);

            for egress in ALL_DIALECTS {
                let route = ir_route(ingress, egress);
                let egress_wire = translate_response(&route, &ingress_wire)
                    .expect("translate response across dialect pair");
                let decoded = decode_resp(egress, &egress_wire);

                let ctx = format!("{ingress:?} -> {egress:?} ({reason:?})");
                assert_eq!(decoded.model, canonical.model, "model on {ctx}");
                assert_eq!(decoded.message.role, Role::Assistant, "role on {ctx}");
                assert_eq!(decoded.finish_reason, reason, "finish_reason on {ctx}");

                let expected_sig = (supports_thinking_signature(ingress)
                    && supports_thinking_signature(egress))
                .then(|| String::from("sig_resp_opaque_777"));
                assert_eq!(
                    decoded.message.content[0],
                    ContentBlock::Thinking {
                        text: String::from("Synthesizing final tool and text answer"),
                        signature: expected_sig,
                    },
                    "thinking on {ctx}"
                );
                assert_eq!(
                    decoded.message.content[1],
                    ContentBlock::Text {
                        text: String::from("Forecast ready for Hà Nội 🌊"),
                    },
                    "text on {ctx}"
                );

                if reason == FinishReason::ToolCalls {
                    match decoded.message.content.get(2) {
                        Some(ContentBlock::ToolUse { id, name, input }) => {
                            assert_eq!(id, "call_followup_99", "tool_call_id on {ctx}");
                            assert_eq!(name, "get_forecast", "tool name on {ctx}");
                            assert!(input.as_str().contains("Hà Nội 🌊"), "tool args on {ctx}");
                            assert!(input.as_str().contains("humidity"), "tool args on {ctx}");
                        }
                        other => panic!("expected ToolUse on {ctx}, got {other:?}"),
                    }
                }

                assert_eq!(decoded.usage.prompt_tokens, 120, "prompt_tokens on {ctx}");
                assert_eq!(
                    decoded.usage.completion_tokens, 45,
                    "completion_tokens on {ctx}"
                );
                assert_eq!(decoded.usage.total_tokens, 165, "total_tokens on {ctx}");

                let expected_reasoning = (supports_reasoning_tokens(ingress)
                    && supports_reasoning_tokens(egress))
                .then_some(18);
                assert_eq!(
                    decoded.usage.reasoning_tokens, expected_reasoning,
                    "reasoning_tokens on {ctx}"
                );

                let expected_cache = (supports_cache_read_tokens(ingress)
                    && supports_cache_read_tokens(egress))
                .then_some(32);
                assert_eq!(
                    decoded.usage.cache_read_tokens, expected_cache,
                    "cache_read_tokens on {ctx}"
                );
            }
        }
    }
}

#[test]
fn protocol_error_redacts_prompt_and_secret_canaries_across_all_dialects() {
    let secret_canary_buf = ["sk", "live", "canary", "token", "987654321"].join("-");
    let prompt_canary_buf = ["prompt", "canary", "private", "payload", "42"].join("-");
    let secret_canary = secret_canary_buf.as_str();
    let prompt_canary = prompt_canary_buf.as_str();

    let bad_json =
        format!(r#"{{"model":"gpt-5","secret":"{secret_canary}","prompt":"{prompt_canary}"#);
    let bad_role_oai_ol = format!(
        r#"{{"model":"m","messages":[{{"role":"{secret_canary}","content":"{prompt_canary}"}}]}}"#
    );
    let bad_role_gemini = format!(
        r#"{{"contents":[{{"role":"{secret_canary}","parts":[{{"text":"{prompt_canary}"}}]}}]}}"#
    );

    for dialect in ALL_DIALECTS {
        let route = GatewayRoute {
            ingress: dialect,
            egress: Dialect::OpenAi,
            profile_rewrite: true,
            content_middleware: false,
            stream_rewrite: false,
        };

        let mut invalid_utf8 =
            format!(r#"{{"secret":"{secret_canary}","prompt":"{prompt_canary}""#).into_bytes();
        invalid_utf8.push(0xff);

        let role_payload = match dialect {
            Dialect::Gemini => bad_role_gemini.as_bytes(),
            Dialect::OpenAi | Dialect::Anthropic | Dialect::Ollama => bad_role_oai_ol.as_bytes(),
        };

        for (label, payload) in [
            ("bad_json", bad_json.as_bytes()),
            ("bad_role", role_payload),
            ("invalid_utf8", invalid_utf8.as_slice()),
        ] {
            let err = translate_request(&route, payload)
                .expect_err("malformed payload must return ProtocolError");
            let display = format!("{err}");
            let debug = format!("{err:?}");
            assert!(
                !display.contains(secret_canary) && !display.contains(prompt_canary),
                "Display leaked canary on {dialect:?}/{label}: {display}"
            );
            assert!(
                !debug.contains(secret_canary) && !debug.contains(prompt_canary),
                "Debug leaked canary on {dialect:?}/{label}: {debug}"
            );
        }
    }
}
