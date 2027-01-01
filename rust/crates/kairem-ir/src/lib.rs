//! Protocol-independent inference representation and lossless fast-path routing.

#![forbid(unsafe_code)]

mod canonical;
pub mod tunnel;

pub use canonical::{
    CanonicalRequest, CanonicalResponse, CodecError, ContentBlock, Dialect, FinishReason, Message,
    ProtocolCodec, RawJson, Role, StreamEvent, ToolDef, Usage,
};

/// Describes a request route between ingress and egress protocol dialects
/// along with active transformation flags (ADR-002, I-05).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route<'a> {
    pub ingress: &'a str,
    pub egress: &'a str,
    pub profile_rewrite: bool,
    pub content_middleware: bool,
    pub stream_rewrite: bool,
}

impl Route<'_> {
    /// Returns the raw payload slice unchanged (zero-copy) when the lossless
    /// fast-path applies: identical ingress and egress dialects with no
    /// profile rewrite, content middleware, or stream rewrite active.
    #[must_use]
    pub fn passthrough<'a>(&self, payload: &'a [u8]) -> Option<&'a [u8]> {
        if !self.ingress.is_empty()
            && self.ingress == self.egress
            && !self.profile_rewrite
            && !self.content_middleware
            && !self.stream_rewrite
        {
            Some(payload)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Route;

    #[test]
    fn passthrough_truth_table_all_16_combinations() {
        let payload = br#"{"model":"gpt-5","x_vendor":{"cache_control":"ephemeral"}}"#;
        let mut passthrough_count = 0usize;

        for bits in 0u8..16 {
            let same_dialect = (bits & 1) != 0;
            let profile_rewrite = (bits & 2) != 0;
            let content_middleware = (bits & 4) != 0;
            let stream_rewrite = (bits & 8) != 0;
            let route = Route {
                ingress: "openai",
                egress: if same_dialect { "openai" } else { "anthropic" },
                profile_rewrite,
                content_middleware,
                stream_rewrite,
            };
            let expected =
                same_dialect && !profile_rewrite && !content_middleware && !stream_rewrite;

            match route.passthrough(payload) {
                Some(out) => {
                    assert!(expected, "unexpected passthrough for {route:?}");
                    assert!(std::ptr::eq(out, payload));
                    assert_eq!(out, payload);
                    passthrough_count += 1;
                }
                None => assert!(!expected, "expected passthrough for {route:?}"),
            }
        }

        assert_eq!(passthrough_count, 1);
    }

    #[test]
    fn passthrough_handles_empty_payload_and_case_sensitive_dialects() {
        let empty: &[u8] = b"";
        let fast = Route {
            ingress: "gemini",
            egress: "gemini",
            profile_rewrite: false,
            content_middleware: false,
            stream_rewrite: false,
        };
        let out = fast
            .passthrough(empty)
            .expect("empty fast-path should pass");
        assert!(std::ptr::eq(out, empty));
        assert!(out.is_empty());

        let mismatch = Route {
            egress: "Gemini",
            ..fast
        };
        assert!(mismatch.passthrough(empty).is_none());
        assert!(mismatch.passthrough(b"\xff\x00vendor").is_none());

        let empty_dialect = Route {
            ingress: "",
            egress: "",
            ..fast
        };
        assert!(empty_dialect.passthrough(b"{}").is_none());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::Route;

    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_route_passthrough_biconditional_and_zero_copy() {
        const DIALECTS: [&str; 5] = ["", "openai", "anthropic", "gemini", "ollama"];
        let ingress_idx: usize = kani::any();
        let egress_idx: usize = kani::any();
        kani::assume(ingress_idx < DIALECTS.len());
        kani::assume(egress_idx < DIALECTS.len());

        let route = Route {
            ingress: DIALECTS[ingress_idx],
            egress: DIALECTS[egress_idx],
            profile_rewrite: kani::any(),
            content_middleware: kani::any(),
            stream_rewrite: kani::any(),
        };

        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let payload = &buf[..len];

        let expected = ingress_idx != 0
            && ingress_idx == egress_idx
            && !route.profile_rewrite
            && !route.content_middleware
            && !route.stream_rewrite;

        match route.passthrough(payload) {
            Some(out) => {
                assert!(expected);
                assert!(std::ptr::eq(out, payload));
                assert_eq!(out.len(), payload.len());
            }
            None => assert!(!expected),
        }
    }
}
