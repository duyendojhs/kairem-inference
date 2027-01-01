use kairem_gateway::pipeline::{GatewayRoute, StreamTranslator};
use kairem_ir::Dialect::{Gemini, Ollama};
use std::borrow::Cow;

#[test]
fn ollama_native_lines_survive_bytewise_translation_and_final_unterminated_record() {
    let source = concat!(
        "{\"message\":{\"role\":\"assistant\",\"content\":\"Chào 🌊\"},\"done\":false}\r\n",
        "\n{\"done\":true,\"done_reason\":\"stop\"}"
    );
    let mut translator = StreamTranslator::new(GatewayRoute::direct(Ollama, Gemini));
    let mut output = Vec::new();
    for byte in source.as_bytes().chunks(1) {
        output.extend_from_slice(&translator.feed(byte).unwrap());
    }
    output.extend(translator.finish().unwrap());
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("data:"));
    assert!(text.contains("Chào 🌊"));
    assert!(text.contains("STOP"));
    assert_eq!(translator.observed_frames(), 2);
}

#[test]
fn gemini_to_ollama_emits_native_json_lines() {
    let frame = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello\"}]},\"finishReason\":\"STOP\"}]}\n\n";
    let mut translator = StreamTranslator::new(GatewayRoute::direct(Gemini, Ollama));
    let output = translator.feed(frame.as_bytes()).unwrap();
    let text = std::str::from_utf8(&output).unwrap();
    assert!(text.ends_with('\n'));
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(
        lines
            .iter()
            .all(|line| line.starts_with('{') && line.ends_with('}'))
    );
    assert!(lines[0].contains("hello"));
    assert!(lines[1].contains("\"done\":true"));
}

#[test]
fn native_passthrough_preserves_wire_bytes() {
    let source = b"{\"done\":false}\r\n{\"done\":true}\n";
    let mut translator = StreamTranslator::new(GatewayRoute::direct(Ollama, Ollama));
    assert!(
        matches!(translator.feed(source), Ok(Cow::Borrowed(bytes)) if std::ptr::eq(bytes, source.as_slice()))
    );
    assert_eq!(translator.observed_frames(), 2);
}

#[test]
fn invalid_utf8_and_oversize_ndjson_fail_closed() {
    let route = GatewayRoute::direct(Ollama, Gemini);
    let mut translator = StreamTranslator::new(route);
    assert!(translator.feed(b"\xff\n").is_err());
    let mut translator = StreamTranslator::new(route);
    let line = vec![b'x'; kairem_sse::SseDecoder::DEFAULT_MAX_FRAME_BYTES];
    assert!(translator.feed(&line).unwrap().is_empty());
    assert!(translator.feed(b"x").is_err());
}

#[test]
fn unterminated_invalid_utf8_fails_closed_at_eof() {
    let mut translator = StreamTranslator::new(GatewayRoute::direct(Ollama, Gemini));
    translator.feed(b"{\"done\":false}\n\xff").unwrap();
    assert!(translator.finish().is_err());
}

#[test]
fn native_passthrough_counts_only_complete_nonempty_records_across_chunks() {
    let chunks: [&[u8]; 4] = [
        b"{\"message\":{\"content\":\"Ch",
        "ào 🌊\"}}\r".as_bytes(),
        b"\n \n",
        b"{\"done\":true}",
    ];
    let mut translator = StreamTranslator::new(GatewayRoute::direct(Ollama, Ollama));
    for chunk in chunks {
        assert!(
            matches!(translator.feed(chunk), Ok(Cow::Borrowed(bytes)) if std::ptr::eq(bytes, chunk))
        );
    }
    assert_eq!(translator.observed_frames(), 1);
    assert!(translator.finish().unwrap().is_empty());
}
