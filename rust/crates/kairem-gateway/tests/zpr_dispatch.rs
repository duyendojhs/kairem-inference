//! End-to-end zero-prompt-retention (ZPR) dispatch tests (ADR-003, I-01, I-02).

use std::fmt::Write as _;

use http::header::AUTHORIZATION;
use http::{Request, StatusCode};
use kairem_gateway::dispatch::dispatch;
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::privacy::{LeakDetector, LeakFinding, Private, RedactingTelemetryCollector};
use kairem_security::{Uuid, Zeroizing};

const PROMPT_CANARY: &str = "prompt-canary-9f8e7d6c";
const TOOL_CANARY: &str = "tool-canary-5b4a3c2d";
const EMBEDDING_CANARY: &str = "embedding-canary-1e2f3a4b";
const CREDENTIAL_CANARY: &str = "credential-canary-7c6d5e4f";
const UPSTREAM_ERROR_CANARY: &str = "upstream-error-canary-8a9b0c1d";
const COMPLETION_CANARY: &str = "completion-canary-4d3c2b1a";

const ALL_CANARIES: [&str; 6] = [
    PROMPT_CANARY,
    TOOL_CANARY,
    EMBEDDING_CANARY,
    CREDENTIAL_CANARY,
    UPSTREAM_ERROR_CANARY,
    COMPLETION_CANARY,
];

fn test_pepper() -> Zeroizing<[u8; 32]> {
    let mut bytes = [0u8; 32];
    for (idx, slot) in bytes.iter_mut().enumerate() {
        *slot = 0x67_u8.wrapping_add(idx as u8);
    }
    Zeroizing::new(bytes)
}

fn uuid(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

fn fixture_authenticator(credential: &str) -> Authenticator {
    let seeder = Authenticator::new(test_pepper(), []).unwrap();
    let key = ActiveKey::new(seeder.digest(credential.as_bytes()), uuid(1), uuid(101)).unwrap();
    Authenticator::new(test_pepper(), [key]).unwrap()
}

fn canary_payload() -> Vec<u8> {
    format!(
        r#"{{"prompt":"{PROMPT_CANARY}","tool_output":"{TOOL_CANARY}","embedding_input":"{EMBEDDING_CANARY}"}}"#
    )
    .into_bytes()
}

fn build_request(auth_header: Option<String>) -> Private<Request<Vec<u8>>> {
    let mut builder = Request::builder().uri("/v1/chat/completions");
    if let Some(value) = auth_header {
        builder = builder.header(AUTHORIZATION, value);
    }
    Private(builder.body(canary_payload()).unwrap())
}

fn serialize_headers(headers: &http::HeaderMap) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out
}

fn leak_detector() -> LeakDetector {
    LeakDetector::new(ALL_CANARIES).unwrap()
}

#[test]
fn success_path_redacts_wrappers_telemetry_and_metadata_record() {
    let auth = fixture_authenticator(CREDENTIAL_CANARY);
    let detector = leak_detector();
    let collector = RedactingTelemetryCollector::new();

    let request = build_request(Some(format!("Bearer {CREDENTIAL_CANARY}")));
    let request_debug = format!("{request:?}");
    let request_display = format!("{request}");
    assert_eq!(request_debug, "[redacted]");
    assert_eq!(request_display, "[redacted]");
    detector.scan_text("request_debug", &request_debug).unwrap();
    detector
        .scan_text("request_display", &request_display)
        .unwrap();

    let mut observed_tenant = None;
    let mut observed_principal = None;
    let mut observed_body_debug = String::new();

    let response = tracing::subscriber::with_default(collector.clone(), || {
        dispatch(&auth, request, |ctx, body| {
            observed_tenant = Some(ctx.tenant());
            observed_principal = Some(ctx.principal());
            observed_body_debug = format!("{body:?}|{body}");
            assert_eq!(body.as_ref(), &canary_payload());
            Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
        })
    });

    assert_eq!(observed_tenant, Some(uuid(1)));
    assert_eq!(observed_principal, Some(uuid(101)));
    assert_eq!(observed_body_debug, "[redacted]|[redacted]");
    detector
        .scan_text("handler_body_debug", &observed_body_debug)
        .unwrap();

    let response_debug = format!("{response:?}");
    let response_display = format!("{response}");
    assert_eq!(response_debug, "[redacted]");
    assert_eq!(response_display, "[redacted]");
    detector
        .scan_text("response_debug", &response_debug)
        .unwrap();
    detector
        .scan_text("response_display", &response_display)
        .unwrap();

    assert_eq!(response.as_ref().status(), StatusCode::OK);
    assert_eq!(response.as_ref().body(), COMPLETION_CANARY.as_bytes());
    detector
        .scan_bytes(
            "response_headers",
            &serialize_headers(response.as_ref().headers()),
        )
        .unwrap();

    let events = collector.snapshot();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].status, Some(200));
    assert!(events[0].latency_ms.is_some());

    let telemetry_rendered = format!("{events:?}");
    detector
        .scan_text("telemetry_200", &telemetry_rendered)
        .unwrap();
    detector
        .scan_bytes("telemetry_200_bytes", telemetry_rendered.as_bytes())
        .unwrap();

    // Simulated metadata-only ledger record per ADR-003 (no prompt/completion/credential fields).
    let mut metadata_record = String::new();
    let _ = write!(
        metadata_record,
        "tenant_id={} principal_id={} status={} latency_ms={}",
        observed_tenant.unwrap(),
        observed_principal.unwrap(),
        events[0].status.unwrap(),
        events[0].latency_ms.unwrap()
    );
    detector
        .scan_text("metadata_store_text", &metadata_record)
        .unwrap();
    detector
        .scan_bytes("metadata_store_bytes", metadata_record.as_bytes())
        .unwrap();
}

#[test]
fn upstream_error_path_discards_error_body_and_leaks_zero_canaries() {
    let auth = fixture_authenticator(CREDENTIAL_CANARY);
    let detector = leak_detector();
    let collector = RedactingTelemetryCollector::new();

    let request = build_request(Some(format!("Bearer {CREDENTIAL_CANARY}")));
    let upstream_err = Private(format!(
        "{UPSTREAM_ERROR_CANARY} {PROMPT_CANARY} {TOOL_CANARY} {EMBEDDING_CANARY}"
    ));
    assert_eq!(format!("{upstream_err:?}"), "[redacted]");
    assert_eq!(format!("{upstream_err}"), "[redacted]");

    let response = tracing::subscriber::with_default(collector.clone(), || {
        dispatch(&auth, request, |_ctx, _body| Err(upstream_err))
    });

    assert_eq!(response.as_ref().status(), StatusCode::BAD_GATEWAY);
    assert!(response.as_ref().body().is_empty());

    let response_debug = format!("{response:?}");
    let response_display = format!("{response}");
    assert_eq!(response_debug, "[redacted]");
    assert_eq!(response_display, "[redacted]");

    detector
        .scan_bytes("response_502_body", response.as_ref().body())
        .unwrap();
    detector
        .scan_bytes(
            "response_502_headers",
            &serialize_headers(response.as_ref().headers()),
        )
        .unwrap();
    detector
        .scan_text("response_502_debug", &response_debug)
        .unwrap();
    detector
        .scan_text("response_502_display", &response_display)
        .unwrap();

    let events = collector.snapshot();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].status, Some(502));
    assert!(events[0].latency_ms.is_some());

    let telemetry_rendered = format!("{events:?}");
    detector
        .scan_text("telemetry_502", &telemetry_rendered)
        .unwrap();
    detector
        .scan_bytes("telemetry_502_bytes", telemetry_rendered.as_bytes())
        .unwrap();
}

#[test]
fn auth_failure_path_never_invokes_handler_and_leaks_zero_canaries() {
    let auth = fixture_authenticator("krm_live_different_registered_key");
    let detector = leak_detector();

    for (label, auth_header) in [
        ("missing_auth", None),
        ("wrong_key", Some(format!("Bearer {CREDENTIAL_CANARY}"))),
    ] {
        let collector = RedactingTelemetryCollector::new();
        let request = build_request(auth_header);
        let mut handler_invoked = false;

        let response = tracing::subscriber::with_default(collector.clone(), || {
            dispatch(&auth, request, |_ctx, _body| {
                handler_invoked = true;
                Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
            })
        });

        assert!(
            !handler_invoked,
            "handler must never run on auth failure ({label})"
        );
        assert_eq!(response.as_ref().status(), StatusCode::UNAUTHORIZED);
        assert!(response.as_ref().body().is_empty());

        let response_debug = format!("{response:?}");
        let response_display = format!("{response}");
        assert_eq!(response_debug, "[redacted]");
        assert_eq!(response_display, "[redacted]");

        detector
            .scan_bytes(&format!("{label}_body"), response.as_ref().body())
            .unwrap();
        detector
            .scan_bytes(
                &format!("{label}_headers"),
                &serialize_headers(response.as_ref().headers()),
            )
            .unwrap();
        detector
            .scan_text(&format!("{label}_debug"), &response_debug)
            .unwrap();
        detector
            .scan_text(&format!("{label}_display"), &response_display)
            .unwrap();

        let events = collector.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, Some(401));
        assert!(events[0].latency_ms.is_some());

        let telemetry_rendered = format!("{events:?}");
        detector
            .scan_text(&format!("{label}_telemetry"), &telemetry_rendered)
            .unwrap();
        detector
            .scan_bytes(
                &format!("{label}_telemetry_bytes"),
                telemetry_rendered.as_bytes(),
            )
            .unwrap();
    }
}

#[test]
fn positive_control_leak_detector_catches_prompt_and_credential_canaries() {
    let detector = leak_detector();

    let leaky_log = format!("status=502 error={PROMPT_CANARY}");
    let prompt_finding = detector
        .scan_text("leaky_log", &leaky_log)
        .expect_err("leak detector must flag prompt canary");
    assert_eq!(
        prompt_finding,
        LeakFinding {
            source: String::from("leaky_log"),
            canary_index: 0,
        }
    );
    assert!(!format!("{prompt_finding}").contains(PROMPT_CANARY));
    assert!(!format!("{prompt_finding:?}").contains(PROMPT_CANARY));

    let leaky_response = format!("unauthorized token={CREDENTIAL_CANARY}");
    let cred_finding = detector
        .scan_bytes("leaky_response", leaky_response.as_bytes())
        .expect_err("leak detector must flag credential canary");
    assert_eq!(
        cred_finding,
        LeakFinding {
            source: String::from("leaky_response"),
            canary_index: 3,
        }
    );
    assert!(!format!("{cred_finding}").contains(CREDENTIAL_CANARY));
    assert!(!format!("{cred_finding:?}").contains(CREDENTIAL_CANARY));
}
