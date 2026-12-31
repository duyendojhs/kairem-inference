//! Zero-prompt-retention policy, default-deny telemetry redaction, and canary leak detection.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tracing_core::field::{Field, Visit};
use tracing_core::{Event, Metadata, Subscriber, span};
use zeroize::Zeroizing;

/// Hard 7-day TTL cap for opt-in encrypted traces per ADR-003.
pub const MAX_TRACE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Errors returned when validating privacy policies or leak-detection canaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyError {
    InvalidTraceTtl,
    TraceTtlExceedsCap,
    EmptyCanary,
}

impl fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidTraceTtl => "opt-in encrypted trace TTL must be greater than zero",
            Self::TraceTtlExceedsCap => "opt-in encrypted trace TTL exceeds 7-day cap",
            Self::EmptyCanary => "leak detector requires non-empty canary values",
        };
        f.write_str(message)
    }
}

impl std::error::Error for PrivacyError {}

/// Opaque wrapper whose `Display` and `Debug` always emit `"[redacted]"`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Private<T>(pub T);

impl<T> Private<T> {
    pub fn into_inner(self) -> T {
        self.0
    }

    #[allow(clippy::should_implement_trait)]
    pub fn as_ref(&self) -> &T {
        &self.0
    }

    #[allow(clippy::should_implement_trait)]
    pub fn as_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> fmt::Debug for Private<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T> fmt::Display for Private<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Trace retention policy defaulting to zero prompt retention (ADR-003).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TracePolicy {
    #[default]
    ZeroRetention,
    OptInEncrypted {
        ttl_secs: u64,
    },
}

impl TracePolicy {
    pub fn opt_in_encrypted(ttl_secs: u64) -> Result<Self, PrivacyError> {
        if ttl_secs == 0 {
            return Err(PrivacyError::InvalidTraceTtl);
        }
        if ttl_secs > MAX_TRACE_TTL_SECS {
            return Err(PrivacyError::TraceTtlExceedsCap);
        }
        Ok(Self::OptInEncrypted { ttl_secs })
    }
}

/// Allowlisted non-content telemetry fields extracted from tracing events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    pub status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub tokens: Option<u64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

impl Visit for Metrics {
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "status" if (100..=599).contains(&value) => {
                self.status = u16::try_from(value).ok();
            }
            "latency_ms" => self.latency_ms = Some(value),
            "tokens" => self.tokens = Some(value),
            "input_tokens" => self.input_tokens = Some(value),
            "output_tokens" => self.output_tokens = Some(value),
            _ => {}
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if let Ok(unsigned) = u64::try_from(value) {
            self.record_u64(field, unsigned);
        }
    }

    fn record_f64(&mut self, _field: &Field, _value: f64) {}

    fn record_bool(&mut self, _field: &Field, _value: bool) {}

    fn record_str(&mut self, _field: &Field, _value: &str) {}

    fn record_error(&mut self, _field: &Field, _value: &(dyn std::error::Error + 'static)) {}

    fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {}
}

/// Default-deny `tracing_core::Subscriber` recording only allowlisted [`Metrics`].
#[derive(Clone, Default)]
pub struct RedactingTelemetryCollector {
    captured: Arc<Mutex<Vec<Metrics>>>,
    next_span_id: Arc<AtomicU64>,
}

impl RedactingTelemetryCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<Metrics> {
        self.captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl fmt::Debug for RedactingTelemetryCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactingTelemetryCollector")
            .field("events", &self.snapshot().len())
            .finish()
    }
}

impl Subscriber for RedactingTelemetryCollector {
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
        let mut metrics = Metrics::default();
        event.record(&mut metrics);
        self.captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(metrics);
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// Finding emitted when a canary secret or prompt appears in scanned output.
///
/// Deliberately omits the canary text from `Debug` and `Display` (`I-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeakFinding {
    pub source: String,
    pub canary_index: usize,
}

impl fmt::Display for LeakFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "canary leak detected in '{}' (canary index {})",
            self.source, self.canary_index
        )
    }
}

impl std::error::Error for LeakFinding {}

/// Scans text and raw byte sinks for injected prompt or credential canaries.
pub struct LeakDetector {
    canaries: Vec<Zeroizing<Vec<u8>>>,
}

impl LeakDetector {
    pub fn new(
        canaries: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, PrivacyError> {
        let mut stored = Vec::new();
        for canary in canaries {
            let bytes = canary.into().into_bytes();
            if bytes.is_empty() {
                return Err(PrivacyError::EmptyCanary);
            }
            stored.push(Zeroizing::new(bytes));
        }
        if stored.is_empty() {
            return Err(PrivacyError::EmptyCanary);
        }
        Ok(Self { canaries: stored })
    }

    pub fn scan_text(&self, source: &str, content: &str) -> Result<(), LeakFinding> {
        self.scan_bytes(source, content.as_bytes())
    }

    pub fn scan_bytes(&self, source: &str, content: &[u8]) -> Result<(), LeakFinding> {
        for (canary_index, canary) in self.canaries.iter().enumerate() {
            if content
                .windows(canary.len())
                .any(|window| window == canary.as_slice())
            {
                return Err(LeakFinding {
                    source: source.to_owned(),
                    canary_index,
                });
            }
        }
        Ok(())
    }
}

impl fmt::Debug for LeakDetector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeakDetector")
            .field("canaries", &self.canaries.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;
    use tracing_core::callsite::Identifier;
    use tracing_core::field::{FieldSet, Value};
    use tracing_core::{Callsite, Interest, Kind, Level};

    struct StaticCallsite(&'static Metadata<'static>);

    impl Callsite for StaticCallsite {
        fn set_interest(&self, _interest: Interest) {}

        fn metadata(&self) -> &Metadata<'_> {
            self.0
        }
    }

    fn test_metadata(fields: &'static [&'static str]) -> &'static Metadata<'static> {
        let callsite: &'static StaticCallsite = Box::leak(Box::new(StaticCallsite(Box::leak(
            Box::new(Metadata::new(
                "test_event",
                "kairem_security::privacy::tests",
                Level::INFO,
                None,
                None,
                None,
                FieldSet::new(fields, Identifier(Box::leak(Box::new(DummyCallsite)))),
                Kind::EVENT,
            )),
        ))));
        callsite.metadata()
    }

    struct DummyCallsite;

    impl Callsite for DummyCallsite {
        fn set_interest(&self, _interest: Interest) {}

        fn metadata(&self) -> &Metadata<'_> {
            unreachable!()
        }
    }

    #[test]
    fn privacy_error_display_messages_are_non_empty_and_distinct() {
        let errors = [
            PrivacyError::InvalidTraceTtl,
            PrivacyError::TraceTtlExceedsCap,
            PrivacyError::EmptyCanary,
        ];
        let mut messages = HashSet::new();
        for error in errors {
            let rendered = error.to_string();
            assert!(!rendered.is_empty());
            assert!(messages.insert(rendered));
        }
    }

    #[test]
    fn private_wrapper_always_redacts_and_allows_explicit_access() {
        let mut secret = Private(String::from("sk-live-secret-prompt"));
        assert_eq!(format!("{secret}"), "[redacted]");
        assert_eq!(format!("{secret:?}"), "[redacted]");
        assert_eq!(secret.as_ref(), "sk-live-secret-prompt");
        secret.as_mut().push_str("-updated");
        assert_eq!(secret.into_inner(), "sk-live-secret-prompt-updated");
    }

    #[test]
    fn trace_policy_defaults_to_zero_retention_and_caps_ttl() {
        assert_eq!(MAX_TRACE_TTL_SECS, 604_800);
        assert_eq!(TracePolicy::default(), TracePolicy::ZeroRetention);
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
    fn metrics_visitor_records_only_allowlisted_numeric_fields() {
        let meta = test_metadata(&[
            "status",
            "latency_ms",
            "tokens",
            "input_tokens",
            "output_tokens",
            "secret_id",
            "authorization",
            "prompt",
            "flag",
            "ratio",
            "err",
        ]);
        let fields = meta.fields();
        let mut metrics = Metrics::default();

        metrics.record_u64(&fields.field("status").unwrap(), 99);
        assert_eq!(metrics.status, None);
        metrics.record_u64(&fields.field("status").unwrap(), 600);
        assert_eq!(metrics.status, None);
        metrics.record_u64(&fields.field("status").unwrap(), 100);
        assert_eq!(metrics.status, Some(100));
        metrics.record_i64(&fields.field("status").unwrap(), -200);
        assert_eq!(metrics.status, Some(100));
        metrics.record_i64(&fields.field("status").unwrap(), 599);
        assert_eq!(metrics.status, Some(599));

        metrics.record_i64(&fields.field("latency_ms").unwrap(), -5);
        assert_eq!(metrics.latency_ms, None);
        metrics.record_i64(&fields.field("latency_ms").unwrap(), 42);
        metrics.record_u64(&fields.field("tokens").unwrap(), 120);
        metrics.record_u64(&fields.field("input_tokens").unwrap(), 40);
        metrics.record_u64(&fields.field("output_tokens").unwrap(), 80);
        metrics.record_u64(&fields.field("secret_id").unwrap(), 9999);
        metrics.record_str(&fields.field("authorization").unwrap(), "Bearer secret");
        metrics.record_debug(&fields.field("prompt").unwrap(), &"top-secret-prompt");
        metrics.record_bool(&fields.field("flag").unwrap(), true);
        metrics.record_f64(&fields.field("ratio").unwrap(), 0.5);
        metrics.record_error(
            &fields.field("err").unwrap(),
            &PrivacyError::InvalidTraceTtl,
        );

        assert_eq!(
            metrics,
            Metrics {
                status: Some(599),
                latency_ms: Some(42),
                tokens: Some(120),
                input_tokens: Some(40),
                output_tokens: Some(80),
            }
        );
    }

    #[test]
    fn collector_captures_events_and_allocates_nonzero_span_ids() {
        let collector = RedactingTelemetryCollector::new();
        assert!(collector.enabled(test_metadata(&[])));
        let meta = test_metadata(&["status", "latency_ms", "prompt"]);
        let fields = meta.fields();
        let status_field = fields.field("status").unwrap();
        let latency_field = fields.field("latency_ms").unwrap();
        let prompt_field = fields.field("prompt").unwrap();
        let status_val: u64 = 200;
        let latency_val: i64 = 17;
        let prompt_val = "secret-canary";
        let values = [
            (&status_field, Some(&status_val as &dyn Value)),
            (&latency_field, Some(&latency_val as &dyn Value)),
            (&prompt_field, Some(&prompt_val as &dyn Value)),
        ];
        let value_set = fields.value_set(&values);
        let event = Event::new(meta, &value_set);
        collector.event(&event);

        let span_attrs = span::Attributes::new(meta, &value_set);
        let first_id = collector.new_span(&span_attrs);
        let second_id = collector.new_span(&span_attrs);
        assert_ne!(first_id, second_id);
        collector.enter(&first_id);
        collector.exit(&first_id);
        collector.record(&first_id, &span::Record::new(&value_set));
        collector.record_follows_from(&second_id, &first_id);

        assert_eq!(
            collector.snapshot(),
            vec![Metrics {
                status: Some(200),
                latency_ms: Some(17),
                tokens: None,
                input_tokens: None,
                output_tokens: None,
            }]
        );
        assert_eq!(
            format!("{collector:?}"),
            "RedactingTelemetryCollector { events: 1 }"
        );
    }

    #[test]
    fn leak_detector_validates_canaries_and_reports_findings_without_echo() {
        assert!(matches!(
            LeakDetector::new(Vec::<String>::new()),
            Err(PrivacyError::EmptyCanary)
        ));
        assert!(matches!(
            LeakDetector::new(["valid", ""]),
            Err(PrivacyError::EmptyCanary)
        ));

        let canary_a = "CANARY_PROMPT_ALPHA_991";
        let canary_b = "CANARY_TOKEN_BETA_882";
        let detector = LeakDetector::new([canary_a, canary_b]).unwrap();
        assert_eq!(format!("{detector:?}"), "LeakDetector { canaries: 2 }");
        assert!(!format!("{detector:?}").contains(canary_a));

        assert_eq!(
            detector.scan_text("stdout", "status=200 latency_ms=11"),
            Ok(())
        );
        assert_eq!(detector.scan_bytes("empty", b""), Ok(()));

        let text_err = detector
            .scan_text("http_error", &format!("upstream failed: {canary_b}"))
            .unwrap_err();
        assert_eq!(
            text_err,
            LeakFinding {
                source: String::from("http_error"),
                canary_index: 1,
            }
        );
        assert!(!format!("{text_err}").contains(canary_b));
        assert!(!format!("{text_err:?}").contains(canary_b));
        assert!(format!("{text_err}").contains("http_error"));

        let mut binary_payload = vec![0xFF, 0xFE, 0x00];
        binary_payload.extend_from_slice(canary_a.as_bytes());
        binary_payload.push(0x80);
        let bytes_err = detector
            .scan_bytes("redis_dump", &binary_payload)
            .unwrap_err();
        assert_eq!(
            bytes_err,
            LeakFinding {
                source: String::from("redis_dump"),
                canary_index: 0,
            }
        );
    }
}
