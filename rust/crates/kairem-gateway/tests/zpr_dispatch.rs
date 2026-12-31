//! End-to-end zero-prompt-retention (ZPR) dispatch tests (ADR-003, I-01, I-02).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use http::header::AUTHORIZATION;
use http::{Request, StatusCode};
use kairem_gateway::dispatch::dispatch;
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::privacy::{LeakDetector, LeakFinding, Private, RedactingTelemetryCollector};
use kairem_security::{Uuid, Zeroizing};
use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber, span};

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

/// Non-redacting tracing subscriber that captures EVERY emitted field name and value.
///
/// Prevents a false-green blind spot where `RedactingTelemetryCollector` alone could
/// silently drop a forbidden field emitted by `dispatch`.
#[derive(Clone, Debug, Default)]
struct RawEvent {
    fields: BTreeMap<String, String>,
}

impl Visit for RawEvent {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Default)]
struct RawTelemetryCapture {
    events: Arc<Mutex<Vec<RawEvent>>>,
    next_span_id: Arc<AtomicU64>,
}

impl RawTelemetryCapture {
    fn new() -> Self {
        Self::default()
    }

    fn snapshot(&self) -> Vec<RawEvent> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl Subscriber for RawTelemetryCapture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        let id = self
            .next_span_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        span::Id::from_u64(id)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut raw = RawEvent::default();
        event.record(&mut raw);
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(raw);
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

fn render_raw_events(events: &[RawEvent]) -> String {
    let mut rendered = String::new();
    for event in events {
        for (name, value) in &event.fields {
            let _ = writeln!(rendered, "{name}={value}");
        }
    }
    rendered
}

fn assert_raw_telemetry_allowlisted(
    events: &[RawEvent],
    expected_status: u16,
    detector: &LeakDetector,
    label: &str,
) {
    assert_eq!(events.len(), 1, "expected exactly 1 raw event for {label}");
    let field_names: BTreeSet<&str> = events[0].fields.keys().map(String::as_str).collect();
    let expected_fields = BTreeSet::from(["status", "latency_ms"]);
    assert_eq!(
        field_names, expected_fields,
        "raw tracing event emitted unexpected fields for {label}"
    );
    assert_eq!(
        events[0].fields.get("status").map(String::as_str),
        Some(expected_status.to_string().as_str())
    );
    assert!(events[0].fields["latency_ms"].parse::<u64>().is_ok());

    let raw_rendered = render_raw_events(events);
    detector
        .scan_text(&format!("{label}_raw_text"), &raw_rendered)
        .unwrap();
    detector
        .scan_bytes(&format!("{label}_raw_bytes"), raw_rendered.as_bytes())
        .unwrap();
}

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

    // Verify raw unredacted tracing fields emitted on 200 path.
    let raw_capture = RawTelemetryCapture::new();
    let raw_request = build_request(Some(format!("Bearer {CREDENTIAL_CANARY}")));
    let raw_response = tracing::subscriber::with_default(raw_capture.clone(), || {
        dispatch(&auth, raw_request, |_ctx, _body| {
            Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
        })
    });
    assert_eq!(raw_response.as_ref().status(), StatusCode::OK);
    assert_raw_telemetry_allowlisted(&raw_capture.snapshot(), 200, &detector, "success_200");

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

    // Verify raw unredacted tracing fields emitted on 502 path.
    let raw_capture = RawTelemetryCapture::new();
    let raw_request = build_request(Some(format!("Bearer {CREDENTIAL_CANARY}")));
    let raw_err = Private(format!("{UPSTREAM_ERROR_CANARY} {PROMPT_CANARY}"));
    let raw_response = tracing::subscriber::with_default(raw_capture.clone(), || {
        dispatch(&auth, raw_request, |_ctx, _body| Err(raw_err))
    });
    assert_eq!(raw_response.as_ref().status(), StatusCode::BAD_GATEWAY);
    assert!(raw_response.as_ref().body().is_empty());
    assert_raw_telemetry_allowlisted(&raw_capture.snapshot(), 502, &detector, "upstream_502");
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
        let request = build_request(auth_header.clone());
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

        // Verify raw unredacted tracing fields emitted on 401 path.
        let raw_capture = RawTelemetryCapture::new();
        let raw_request = build_request(auth_header);
        let mut raw_handler_invoked = false;
        let raw_response = tracing::subscriber::with_default(raw_capture.clone(), || {
            dispatch(&auth, raw_request, |_ctx, _body| {
                raw_handler_invoked = true;
                Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
            })
        });
        assert!(!raw_handler_invoked);
        assert_eq!(raw_response.as_ref().status(), StatusCode::UNAUTHORIZED);
        assert!(raw_response.as_ref().body().is_empty());
        assert_raw_telemetry_allowlisted(
            &raw_capture.snapshot(),
            401,
            &detector,
            &format!("auth_401_{label}"),
        );
    }
}

#[test]
fn api_key_headers_with_spoofed_tenant_preserve_verified_context_and_zero_leaks() {
    let auth = fixture_authenticator(CREDENTIAL_CANARY);
    let detector = leak_detector();
    let spoofed_tenant = uuid(999);

    for header_name in ["x-api-key", "x-goog-api-key"] {
        let collector = RedactingTelemetryCollector::new();
        let raw_capture = RawTelemetryCapture::new();

        let make_spoofed_req = || {
            Private(
                Request::builder()
                    .uri("/v1/messages?tenant_id=999")
                    .header(header_name, CREDENTIAL_CANARY)
                    .header("x-tenant-id", spoofed_tenant.to_string())
                    .body(canary_payload())
                    .unwrap(),
            )
        };

        let mut verified_tenant = None;
        let mut verified_principal = None;
        let response = tracing::subscriber::with_default(raw_capture.clone(), || {
            dispatch(&auth, make_spoofed_req(), |ctx, body| {
                verified_tenant = Some(ctx.tenant());
                verified_principal = Some(ctx.principal());
                assert_eq!(body.as_ref(), &canary_payload());
                Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
            })
        });

        assert_eq!(verified_tenant, Some(uuid(1)));
        assert_eq!(verified_principal, Some(uuid(101)));
        assert_ne!(verified_tenant, Some(spoofed_tenant));
        assert_eq!(response.as_ref().status(), StatusCode::OK);
        assert_eq!(response.as_ref().body(), COMPLETION_CANARY.as_bytes());
        assert_raw_telemetry_allowlisted(
            &raw_capture.snapshot(),
            200,
            &detector,
            &format!("spoofed_{header_name}"),
        );

        let redacted_response = tracing::subscriber::with_default(collector.clone(), || {
            dispatch(&auth, make_spoofed_req(), |ctx, _body| {
                assert_eq!(ctx.tenant(), uuid(1));
                assert_eq!(ctx.principal(), uuid(101));
                Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
            })
        });
        assert_eq!(redacted_response.as_ref().status(), StatusCode::OK);
        let events = collector.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, Some(200));
        assert!(events[0].latency_ms.is_some());
        detector
            .scan_text(
                &format!("spoofed_{header_name}_redacted"),
                &format!("{events:?}"),
            )
            .unwrap();
    }
}

#[test]
fn positive_control_raw_telemetry_and_leak_detector_catch_injected_canaries() {
    let detector = leak_detector();

    // Positive control on RawTelemetryCapture: a deliberate leaky tracing event must be caught.
    let raw_capture = RawTelemetryCapture::new();
    tracing::subscriber::with_default(raw_capture.clone(), || {
        tracing::error!(leak = PROMPT_CANARY, status = 500u64);
    });
    let raw_rendered = render_raw_events(&raw_capture.snapshot());
    let raw_finding = detector
        .scan_text("raw_tracing_positive_control", &raw_rendered)
        .expect_err("RawTelemetryCapture + LeakDetector must flag leaked prompt canary");
    assert_eq!(
        raw_finding,
        LeakFinding {
            source: String::from("raw_tracing_positive_control"),
            canary_index: 0,
        }
    );
    assert!(!format!("{raw_finding}").contains(PROMPT_CANARY));
    assert!(!format!("{raw_finding:?}").contains(PROMPT_CANARY));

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
