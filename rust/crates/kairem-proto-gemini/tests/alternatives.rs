use kairem_ir::{CodecError, ProtocolCodec};
use kairem_proto_gemini::GeminiCodec;

#[test]
fn reject_multiple_requested_outputs() {
    assert!(matches!(GeminiCodec.decode_request(br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"candidateCount":2}}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_unary_multiple() {
    assert!(matches!(GeminiCodec.decode_response(br#"{"id":"x","model":"m","candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"ok"}]}},{"index":1,"content":{"role":"model","parts":[{"text":"ok"}]}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_unary_nonzero_index() {
    assert!(matches!(GeminiCodec.decode_response(br#"{"id":"x","model":"m","candidates":[{"index":1,"content":{"role":"model","parts":[{"text":"ok"}]}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_stream_multiple() {
    assert!(matches!(GeminiCodec.decode_stream_event(None, br#"{"id":"x","model":"m","candidates":[{"index":0,"content":{"parts":[{"text":"ok"}]}},{"index":1,"content":{"parts":[{"text":"ok"}]}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_stream_nonzero_index() {
    assert!(matches!(GeminiCodec.decode_stream_event(None, br#"{"id":"x","model":"m","candidates":[{"index":1,"content":{"parts":[{"text":"ok"}]}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn accept_single_output_boundaries() {
    assert!(
        GeminiCodec
            .decode_request(
                br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"candidateCount":1}}"#
            )
            .is_ok()
    );
    assert!(
        GeminiCodec
            .decode_response(
                br#"{"id":"x","model":"m","candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"ok"}]}}]}"#
            )
            .is_ok()
    );
    assert!(
        GeminiCodec
            .decode_stream_event(
                None,
                br#"{"id":"x","model":"m","candidates":[{"index":0,"content":{"parts":[{"text":"ok"}]}}]}"#
            )
            .is_ok()
    );
}
