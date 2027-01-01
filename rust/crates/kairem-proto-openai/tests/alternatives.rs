use kairem_ir::{CodecError, ProtocolCodec};
use kairem_proto_openai::OpenAiCodec;

#[test]
fn reject_multiple_requested_outputs() {
    assert!(matches!(
        OpenAiCodec
            .decode_request(br#"{"model":"m","messages":[{"role":"user","content":"hi"}],"n":2}"#),
        Err(CodecError::UnsupportedFeature(_))
    ));
}

#[test]
fn reject_unary_multiple() {
    assert!(matches!(OpenAiCodec.decode_response(br#"{"id":"x","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}},{"index":1,"message":{"role":"assistant","content":"ok"}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_unary_nonzero_index() {
    assert!(matches!(OpenAiCodec.decode_response(br#"{"id":"x","model":"m","choices":[{"index":1,"message":{"role":"assistant","content":"ok"}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_stream_multiple() {
    assert!(matches!(OpenAiCodec.decode_stream_event(None, br#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"content":"ok"}},{"index":1,"delta":{"content":"ok"}}]}"#), Err(CodecError::UnsupportedFeature(_))));
}

#[test]
fn reject_stream_nonzero_index() {
    assert!(matches!(
        OpenAiCodec.decode_stream_event(
            None,
            br#"{"id":"x","model":"m","choices":[{"index":1,"delta":{"content":"ok"}}]}"#
        ),
        Err(CodecError::UnsupportedFeature(_))
    ));
}

#[test]
fn accept_single_output_boundaries() {
    assert!(
        OpenAiCodec
            .decode_request(br#"{"model":"m","messages":[{"role":"user","content":"hi"}],"n":1}"#)
            .is_ok()
    );
    assert!(
        OpenAiCodec
            .decode_response(
                br#"{"id":"x","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]}"#
            )
            .is_ok()
    );
    assert!(
        OpenAiCodec
            .decode_stream_event(
                None,
                br#"{"id":"x","model":"m","choices":[{"index":0,"delta":{"content":"ok"}}]}"#
            )
            .is_ok()
    );
}
