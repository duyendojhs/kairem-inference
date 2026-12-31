//! Invariants I-01 & I-02: Zero-prompt-retention policy, default-deny tracing redaction,
//! and canary leak detection (including positive control).

use kairem_security::auth::AuthError;
use kairem_security::privacy::{
    LeakDetector, LeakFinding, MAX_TRACE_TTL_SECS, Metrics, PrivacyError, Private,
    RedactingTelemetryCollector, TracePolicy,
};

const PROMPT_CANARY: &str = "CANARY_PROMPT_TOP_SECRET_7F3A";
const AUTH_CANARY: &str = "Bearer krm_live_canary_9D4B2E";
const API_KEY_CANARY: &str = "sk-byok-canary-5C1E8A";

#[test]
fn real_tracing_events_strip_secrets_and_prompts_leaving_only_allowlisted_metrics() {
    let collector = RedactingTelemetryCollector::new();
    let private_prompt = Private(PROMPT_CANARY);
    let private_key = Private(API_KEY_CANARY);

    tracing::subscriber::with_default(collector.clone(), || {
        tracing::info!(
            status = 200,
            latency_ms = 23,
            tokens = 150,
            input_tokens = 50,
            output_tokens = 100,
            secret_id = 987654,
            authorization = AUTH_CANARY,
            api_key = API_KEY_CANARY,
            prompt = PROMPT_CANARY,
            message = "user prompt must never be retained",
            "gateway request completed"
        );
        tracing::error!(
            status = 502,
            latency_ms = 81,
            authorization = AUTH_CANARY,
            api_key = %private_key,
            prompt = ?private_prompt,
            error = "upstream error carrying CANARY_PROMPT_TOP_SECRET_7F3A",
            "upstream provider failed"
        );
    });

    let events = collector.snapshot();
    assert_eq!(
        events,
        vec![
            Metrics {
                status: Some(200),
                latency_ms: Some(23),
                tokens: Some(150),
                input_tokens: Some(50),
                output_tokens: Some(100),
            },
            Metrics {
                status: Some(502),
                latency_ms: Some(81),
                tokens: None,
                input_tokens: None,
                output_tokens: None,
            },
        ]
    );

    let detector = LeakDetector::new([PROMPT_CANARY, AUTH_CANARY, API_KEY_CANARY]).unwrap();
    let telemetry_dump = format!("{events:?}");
    let private_outputs =
        format!("{private_prompt} {private_prompt:?} {private_key} {private_key:?}");
    let error_outputs = format!(
        "{} {:?} {} {:?}",
        AuthError::InvalidPepper,
        AuthError::InvalidKeyDigest,
        PrivacyError::TraceTtlExceedsCap,
        PrivacyError::EmptyCanary
    );

    assert_eq!(detector.scan_text("telemetry", &telemetry_dump), Ok(()));
    assert_eq!(detector.scan_text("private_fmt", &private_outputs), Ok(()));
    assert_eq!(detector.scan_text("error_fmt", &error_outputs), Ok(()));
    assert_eq!(
        detector.scan_bytes("telemetry_bytes", telemetry_dump.as_bytes()),
        Ok(())
    );
}

#[test]
fn positive_control_leak_detector_catches_injected_canaries_without_echoing_secret() {
    let detector = LeakDetector::new([PROMPT_CANARY, AUTH_CANARY, API_KEY_CANARY]).unwrap();

    let leaked_log = format!("level=INFO payload={PROMPT_CANARY}");
    let log_finding = detector
        .scan_text("simulated_log", &leaked_log)
        .expect_err("positive control must detect canary in log");
    assert_eq!(
        log_finding,
        LeakFinding {
            source: String::from("simulated_log"),
            canary_index: 0,
        }
    );
    assert!(!format!("{log_finding}").contains(PROMPT_CANARY));
    assert!(!format!("{log_finding:?}").contains(PROMPT_CANARY));

    let leaked_response = format!(r#"{{"error":"rejected {AUTH_CANARY}"}}"#);
    let response_finding = detector
        .scan_text("simulated_response", &leaked_response)
        .expect_err("positive control must detect canary in response");
    assert_eq!(
        response_finding,
        LeakFinding {
            source: String::from("simulated_response"),
            canary_index: 1,
        }
    );
    assert!(!format!("{response_finding}").contains(AUTH_CANARY));
    assert!(!format!("{response_finding:?}").contains(AUTH_CANARY));

    let mut leaked_binary_store = vec![0x00, 0xFF, 0xFE, 0x01];
    leaked_binary_store.extend_from_slice(API_KEY_CANARY.as_bytes());
    leaked_binary_store.extend_from_slice(&[0x80, 0x90]);
    let store_finding = detector
        .scan_bytes("simulated_store", &leaked_binary_store)
        .expect_err("positive control must detect canary in raw bytes");
    assert_eq!(
        store_finding,
        LeakFinding {
            source: String::from("simulated_store"),
            canary_index: 2,
        }
    );
    assert!(!format!("{store_finding}").contains(API_KEY_CANARY));
    assert!(!format!("{store_finding:?}").contains(API_KEY_CANARY));
}

#[test]
fn trace_policy_enforces_zero_retention_default_and_seven_day_hard_cap() {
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
        TracePolicy::opt_in_encrypted(604_800),
        Ok(TracePolicy::OptInEncrypted { ttl_secs: 604_800 })
    );
    assert_eq!(
        TracePolicy::opt_in_encrypted(604_801),
        Err(PrivacyError::TraceTtlExceedsCap)
    );
}
