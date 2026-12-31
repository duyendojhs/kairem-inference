//! Literal provider payloads, independent of the production encoders.
use kairem_gateway::pipeline::codec_for;
use kairem_ir::{ContentBlock, Dialect, FinishReason, ProtocolCodec, Role};

#[test]
fn native_responses_preserve_text_stop_and_token_counts() {
    let cases = [
        (
            Dialect::OpenAi,
            r#"{"id":"chat-1","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"Xin chào"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#,
        ),
        (
            Dialect::Anthropic,
            r#"{"id":"msg_1","type":"message","model":"m","role":"assistant","content":[{"type":"text","text":"Xin chào"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":2}}"#,
        ),
        (
            Dialect::Gemini,
            r#"{"candidates":[{"content":{"parts":[{"text":"Xin chào"}],"role":"model"},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"totalTokenCount":5}}"#,
        ),
        (
            Dialect::Ollama,
            r#"{"model":"m","message":{"role":"assistant","content":"Xin chào"},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":2}"#,
        ),
    ];
    for (dialect, wire) in cases {
        let response = codec_for(dialect).decode_response(wire.as_bytes()).unwrap();
        assert_eq!(response.message.role, Role::Assistant, "{dialect:?}");
        assert_eq!(
            response.message.content,
            [ContentBlock::Text {
                text: "Xin chào".into()
            }],
            "{dialect:?}"
        );
        assert_eq!(response.finish_reason, FinishReason::Stop, "{dialect:?}");
        let usage = response.usage;
        assert_eq!(
            (
                usage.prompt_tokens,
                usage.completion_tokens,
                usage.total_tokens
            ),
            (3, 2, 5),
            "{dialect:?}"
        );
    }
}
