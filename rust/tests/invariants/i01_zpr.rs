//! Invariant I-01: Zero-Prompt-Retention by default across gateway dispatch,
//! telemetry sinks, error paths, and storage boundaries (ADR-003).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use http::header::AUTHORIZATION;
use http::{Request, StatusCode};
use kairem_gateway::dispatch::dispatch;
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::privacy::{
    LeakDetector, LeakFinding, MAX_TRACE_TTL_SECS, PrivacyError, Private,
    RedactingTelemetryCollector, TracePolicy,
};
use kairem_security::vault::{ByokVault, KEK_LEN, MasterKek};
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::byok::{ByokKeyService, ByokServiceError, InMemoryByokStore, UpstreamKeyProbe};
use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber, span};

const PROMPT_CANARY: &str = "prompt-canary-7f3a91c4";
const COMPLETION_CANARY: &str = "completion-canary-4b8e20d1";
const TOOL_INPUT_CANARY: &str = "tool-input-canary-c61d09f2";
const CREDENTIAL_CANARY: &str = "krm_live_credential_canary_9d4b2e";
const UPSTREAM_ERROR_CANARY: &str = "upstream-error-canary-e25f77a3";
const BYOK_KEY_CANARY: &str = "sk-byok-canary-1a9f3e7c";

#[derive(Clone, Debug)]
struct CapturedEvent {
    fields: BTreeSet<String>,
    rendered: String,
}

#[derive(Default)]
struct RawEventVisitor {
    fields: BTreeSet<String>,
    rendered: String,
}

impl RawEventVisitor {
    fn push(&mut self, field: &Field, value: impl fmt::Display) {
        self.fields.insert(field.name().to_owned());
        self.rendered.push_str(field.name());
        self.rendered.push('=');
        self.rendered.push_str(&value.to_string());
        self.rendered.push(' ');
    }
}

impl Visit for RawEventVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push(field, value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push(field, value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.push(field, value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push(field, format!("{value:?}"));
    }
}

/// Non-redacting subscriber proving `dispatch` never emits prompt or secret fields at all.
#[derive(Clone, Default)]
struct RawTelemetryCapture {
    events: Arc<Mutex<Vec<CapturedEvent>>>,
    next_span_id: Arc<AtomicU64>,
}

impl RawTelemetryCapture {
    fn snapshot(&self) -> Vec<CapturedEvent> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn rendered_log(&self) -> String {
        self.snapshot()
            .into_iter()
            .map(|e| e.rendered)
            .collect::<Vec<_>>()
            .join("\n")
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
        let mut visitor = RawEventVisitor::default();
        event.record(&mut visitor);
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(CapturedEvent {
                fields: visitor.fields,
                rendered: visitor.rendered,
            });
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

struct AcceptingProbe;

impl UpstreamKeyProbe for AcceptingProbe {
    fn verify_key(
        &self,
        _provider_id: &str,
        _plaintext_key: &[u8],
    ) -> Result<(), ByokServiceError> {
        Ok(())
    }
}

fn build_authenticator() -> (Authenticator, Uuid, Uuid) {
    let pepper = Zeroizing::new([0x3Du8; 32]);
    let seeder = Authenticator::new(pepper.clone(), []).unwrap();
    let tenant = Uuid::from_u128(0x1100_0001);
    let principal = Uuid::from_u128(0x1100_0002);
    let key = ActiveKey::new(
        seeder.digest(CREDENTIAL_CANARY.as_bytes()),
        tenant,
        principal,
    )
    .unwrap();
    let auth = Authenticator::new(pepper, [key]).unwrap();
    (auth, tenant, principal)
}

fn build_byok_service() -> ByokKeyService<InMemoryByokStore, AcceptingProbe> {
    let mut raw_kek = [0u8; KEK_LEN];
    for (i, slot) in raw_kek.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(29).wrapping_add(11);
    }
    let kek = MasterKek::new(1, Zeroizing::new(raw_kek)).unwrap();
    ByokKeyService::new(
        ByokVault::new(kek),
        InMemoryByokStore::new(),
        AcceptingProbe,
    )
}

fn canary_detector() -> LeakDetector {
    LeakDetector::new([
        PROMPT_CANARY,
        COMPLETION_CANARY,
        TOOL_INPUT_CANARY,
        CREDENTIAL_CANARY,
        UPSTREAM_ERROR_CANARY,
        BYOK_KEY_CANARY,
    ])
    .unwrap()
}

fn build_request(auth_header: &str) -> Private<Request<Vec<u8>>> {
    let body = format!(r#"{{"prompt":"{PROMPT_CANARY}","tool_input":"{TOOL_INPUT_CANARY}"}}"#);
    let request = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, auth_header)
        .body(body.into_bytes())
        .unwrap();
    Private(request)
}

fn expected_telemetry_fields() -> BTreeSet<String> {
    BTreeSet::from([String::from("status"), String::from("latency_ms")])
}

#[test]
fn success_path_retains_zero_prompts_completions_or_secrets_in_telemetry_and_storage() {
    let (auth, tenant, principal) = build_authenticator();
    let byok = build_byok_service();
    let byok_key_id = Uuid::from_u128(0xBEEF_0001);
    let detector = canary_detector();

    let raw_capture = RawTelemetryCapture::default();
    let request = build_request(&format!("Bearer {CREDENTIAL_CANARY}"));
    assert_eq!(format!("{request}"), "[redacted]");
    assert_eq!(format!("{request:?}"), "[redacted]");

    let response = tracing::subscriber::with_default(raw_capture.clone(), || {
        dispatch(&auth, request, |ctx, body| {
            assert_eq!(ctx.tenant(), tenant);
            assert_eq!(ctx.principal(), principal);
            assert_eq!(format!("{body}"), "[redacted]");
            assert_eq!(format!("{body:?}"), "[redacted]");

            let prompt_text = String::from_utf8(body.into_inner()).unwrap();
            assert!(prompt_text.contains(PROMPT_CANARY));
            assert!(prompt_text.contains(TOOL_INPUT_CANARY));

            byok.register_key(
                &ctx,
                byok_key_id,
                "openai",
                Zeroizing::new(BYOK_KEY_CANARY.as_bytes().to_vec()),
            )
            .unwrap();
            let resolved = byok.resolve_active_key(&ctx, byok_key_id).unwrap();
            assert_eq!(resolved.as_slice(), BYOK_KEY_CANARY.as_bytes());

            Ok(Private(
                format!(r#"{{"completion":"{COMPLETION_CANARY}"}}"#).into_bytes(),
            ))
        })
    });

    assert_eq!(format!("{response}"), "[redacted]");
    assert_eq!(format!("{response:?}"), "[redacted]");
    let inner_response = response.into_inner();
    assert_eq!(inner_response.status(), StatusCode::OK);
    assert!(
        String::from_utf8(inner_response.into_body())
            .unwrap()
            .contains(COMPLETION_CANARY)
    );

    let raw_events = raw_capture.snapshot();
    assert_eq!(raw_events.len(), 1);
    assert_eq!(raw_events[0].fields, expected_telemetry_fields());

    let redacting = RedactingTelemetryCollector::new();
    let second_request = build_request(&format!("Bearer {CREDENTIAL_CANARY}"));
    let _ = tracing::subscriber::with_default(redacting.clone(), || {
        dispatch(&auth, second_request, |_ctx, _body| {
            Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
        })
    });
    let redacted_events = redacting.snapshot();
    assert_eq!(redacted_events.len(), 1);
    assert_eq!(redacted_events[0].status, Some(200));
    assert!(redacted_events[0].latency_ms.is_some());

    let metadata_record = format!(
        "tenant={tenant} status=200 latency_ms={}",
        redacted_events[0].latency_ms.unwrap()
    );
    assert_eq!(
        detector.scan_text("raw_telemetry", &raw_capture.rendered_log()),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("redacted_telemetry", &format!("{redacted_events:?}")),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("metadata_record", &metadata_record),
        Ok(())
    );
    assert_eq!(
        detector.scan_bytes("byok_storage_dump", &byok.store().dump_raw_bytes()),
        Ok(())
    );
}

#[test]
fn upstream_error_path_returns_empty_502_and_leaks_zero_canaries() {
    let (auth, _, _) = build_authenticator();
    let detector = canary_detector();
    let raw_capture = RawTelemetryCapture::default();
    let redacting = RedactingTelemetryCollector::new();

    let response = tracing::subscriber::with_default(raw_capture.clone(), || {
        dispatch(
            &auth,
            build_request(&format!("Bearer {CREDENTIAL_CANARY}")),
            |_ctx, _body| {
                Err(Private(format!(
                    "upstream rejected {UPSTREAM_ERROR_CANARY} for {PROMPT_CANARY} {TOOL_INPUT_CANARY}"
                )))
            },
        )
    });

    assert_eq!(format!("{response}"), "[redacted]");
    assert_eq!(format!("{response:?}"), "[redacted]");
    let inner = response.into_inner();
    assert_eq!(inner.status(), StatusCode::BAD_GATEWAY);
    assert!(inner.body().is_empty());
    assert!(inner.headers().is_empty());

    let raw_events = raw_capture.snapshot();
    assert_eq!(raw_events.len(), 1);
    assert_eq!(raw_events[0].fields, expected_telemetry_fields());

    let _ = tracing::subscriber::with_default(redacting.clone(), || {
        dispatch(
            &auth,
            build_request(&format!("Bearer {CREDENTIAL_CANARY}")),
            |_ctx, _body| Err(Private(UPSTREAM_ERROR_CANARY.to_owned())),
        )
    });
    let redacted_events = redacting.snapshot();
    assert_eq!(redacted_events.len(), 1);
    assert_eq!(redacted_events[0].status, Some(502));
    assert!(redacted_events[0].latency_ms.is_some());

    assert_eq!(
        detector.scan_bytes("error_response_body", inner.body()),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("error_response_headers", &format!("{:?}", inner.headers())),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("error_response_debug", &format!("{inner:?}")),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("error_raw_telemetry", &raw_capture.rendered_log()),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("error_redacted_telemetry", &format!("{redacted_events:?}")),
        Ok(())
    );
}

#[test]
fn unauthorized_path_skips_handler_returns_empty_401_and_leaks_zero_canaries() {
    let (auth, _, _) = build_authenticator();
    let detector = canary_detector();
    let raw_capture = RawTelemetryCapture::default();
    let redacting = RedactingTelemetryCollector::new();
    let handler_called = AtomicBool::new(false);

    let response = tracing::subscriber::with_default(raw_capture.clone(), || {
        dispatch(
            &auth,
            build_request(&format!("Bearer {CREDENTIAL_CANARY}-invalid")),
            |_ctx, _body| {
                handler_called.store(true, Ordering::SeqCst);
                Ok(Private(COMPLETION_CANARY.as_bytes().to_vec()))
            },
        )
    });

    assert!(!handler_called.load(Ordering::SeqCst));
    assert_eq!(format!("{response}"), "[redacted]");
    assert_eq!(format!("{response:?}"), "[redacted]");
    let inner = response.into_inner();
    assert_eq!(inner.status(), StatusCode::UNAUTHORIZED);
    assert!(inner.body().is_empty());
    assert!(inner.headers().is_empty());

    let raw_events = raw_capture.snapshot();
    assert_eq!(raw_events.len(), 1);
    assert_eq!(raw_events[0].fields, expected_telemetry_fields());

    let _ = tracing::subscriber::with_default(redacting.clone(), || {
        dispatch(&auth, build_request("Bearer wrong"), |_ctx, _body| {
            handler_called.store(true, Ordering::SeqCst);
            Ok(Private(Vec::new()))
        })
    });
    assert!(!handler_called.load(Ordering::SeqCst));
    let redacted_events = redacting.snapshot();
    assert_eq!(redacted_events.len(), 1);
    assert_eq!(redacted_events[0].status, Some(401));
    assert!(redacted_events[0].latency_ms.is_some());

    assert_eq!(detector.scan_bytes("unauth_body", inner.body()), Ok(()));
    assert_eq!(
        detector.scan_text("unauth_raw_telemetry", &raw_capture.rendered_log()),
        Ok(())
    );
    assert_eq!(
        detector.scan_text("unauth_redacted_telemetry", &format!("{redacted_events:?}")),
        Ok(())
    );
}

#[test]
fn trace_policy_defaults_to_zero_retention_and_enforces_seven_day_cap() {
    assert_eq!(TracePolicy::default(), TracePolicy::ZeroRetention);
    assert_eq!(MAX_TRACE_TTL_SECS, 604_800);
    assert_eq!(
        TracePolicy::opt_in_encrypted(0),
        Err(PrivacyError::InvalidTraceTtl)
    );
    assert_eq!(
        TracePolicy::opt_in_encrypted(1),
        Ok(TracePolicy::OptInEncrypted { ttl_secs: 1 })
    );
    assert_eq!(
        TracePolicy::opt_in_encrypted(MAX_TRACE_TTL_SECS),
        Ok(TracePolicy::OptInEncrypted {
            ttl_secs: MAX_TRACE_TTL_SECS
        })
    );
    assert_eq!(
        TracePolicy::opt_in_encrypted(MAX_TRACE_TTL_SECS + 1),
        Err(PrivacyError::TraceTtlExceedsCap)
    );
}

#[test]
fn positive_control_deliberate_raw_telemetry_leak_is_caught_without_echoing_canary() {
    let detector = canary_detector();
    let raw_capture = RawTelemetryCapture::default();

    tracing::subscriber::with_default(raw_capture.clone(), || {
        tracing::error!(leaked_prompt = PROMPT_CANARY, "intentional leak control");
    });

    let finding = detector
        .scan_text("raw_telemetry", &raw_capture.rendered_log())
        .expect_err("positive control must catch deliberate leak through raw subscriber");
    assert_eq!(
        finding,
        LeakFinding {
            source: String::from("raw_telemetry"),
            canary_index: 0,
        }
    );
    assert!(!format!("{finding}").contains(PROMPT_CANARY));
    assert!(!format!("{finding:?}").contains(PROMPT_CANARY));
}
