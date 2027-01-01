//! Invariant I-09: Bounded retry with deterministic backoff+jitter, pre-first-byte-only
//! retry/failover, non-retryable 4xx protection, per-key circuit breaker, and permanent
//! 401/403 key disablement with redacted operator alerts.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::Request;
use http::header::AUTHORIZATION;
use kairem_gateway::routing::{GatewayRouteError, GatewayRouter, GatewayRoutingInput};
use kairem_ir::Dialect;
use kairem_profiles::{CircuitBreakerPolicy, CompiledPolicy, RetryPolicy, RoutingRule, SpendMode};
use kairem_registry::{
    Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
    RequiredCapabilities,
};
use kairem_router::{
    OperatorAlert, PrefixAffinityKey, Router, RouterHandle, RoutingSnapshot, UpstreamOutcome,
};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::lua::InMemoryQuotaStore;
use kairem_storage::redis::TenantNamespace;

const TOKEN_A: &str = "krm_live_i09_tenant_a_token";
const BASE_NOW_MS: u64 = 1_700_000_000_000;

fn tenant_a() -> Uuid {
    Uuid::from_u128(0x0909_0001)
}

fn build_auth() -> Authenticator {
    let pepper = Zeroizing::new([0x19u8; 32]);
    let seeder = Authenticator::new(pepper.clone(), []).expect("seeder");
    let key = ActiveKey::new(
        seeder.digest(TOKEN_A.as_bytes()),
        tenant_a(),
        Uuid::from_u128(1),
    )
    .expect("active key");
    Authenticator::new(pepper, [key]).expect("authenticator")
}

fn authed_request() -> Request<()> {
    Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
        .body(())
        .expect("http request")
}

fn make_endpoint(provider: &str, key: &str, weight: u32) -> ModelEndpoint {
    ModelEndpoint {
        provider_id: provider.to_owned(),
        key_id: key.to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        upstream_model: format!("{provider}/gpt-4o"),
        dialect: Dialect::OpenAi,
        cost_tier: CostTier::Tier1Free,
        tenant_owner: None,
        weight,
        capabilities: Capabilities {
            tools: true,
            vision: false,
            structured_json: true,
            max_context_tokens: 128_000,
        },
        pricing: ModelPricing::default(),
        quota: EndpointQuota {
            rpm: 1_000,
            tpm: 1_000_000,
            rpd: 100_000,
        },
    }
}

fn make_input(now_ms: u64) -> GatewayRoutingInput<'static> {
    GatewayRoutingInput {
        canonical_model: "gpt-4o".to_owned(),
        required: RequiredCapabilities::default(),
        estimated_prompt_tokens: 500,
        max_output_tokens: 250,
        normalized_prefix: None,
        now_ms,
        jitter_seed: 0x1234_5678,
    }
}

fn build_gateway(
    endpoints: Vec<ModelEndpoint>,
    retry: RetryPolicy,
    breaker: CircuitBreakerPolicy,
) -> GatewayRouter<InMemoryQuotaStore> {
    let mut reg = ModelRegistry::new();
    for ep in endpoints {
        reg.register(ep).expect("register endpoint");
    }
    let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
        name: "i09-rule".to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        priority: 1,
        spend_mode: SpendMode::StrictFree,
        hard_budget_cap: None,
        retry,
        breaker,
        preferred_providers: Vec::new(),
    }])
    .expect("compile policy");

    GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        ),
        PrefixAffinityKey::new([0x29; 32]),
    )
}

#[tokio::test]
async fn bounded_retries_with_deterministic_backoff_and_retryable_statuses() {
    let retry = RetryPolicy::try_new(6, 50, 400).expect("valid retry policy");

    // Verify deterministic bounded backoff + jitter across attempts and seeds.
    for attempt in 1u8..=6 {
        let d1 = retry.backoff_ms(attempt, 0xCAFE_BABE);
        let d2 = retry.backoff_ms(attempt, 0xCAFE_BABE);
        assert_eq!(d1, d2, "backoff must be deterministic");
        assert!(d1 <= retry.max_delay_ms, "backoff must stay bounded");
    }

    let gw = build_gateway(
        vec![
            make_endpoint("alpha", "k1", 300),
            make_endpoint("beta", "k2", 200),
            make_endpoint("gamma", "k3", 100),
        ],
        retry,
        CircuitBreakerPolicy::try_new(10, 5_000, 1).expect("breaker"),
    );
    let auth = build_auth();
    let http_req = authed_request();

    // Retries 408 -> 429 -> 500 -> 502 -> 503 and succeeds on attempt 6.
    let res = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |target, _| {
            let outcome = match target.attempt {
                1 => UpstreamOutcome::Failed {
                    status: 408,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                },
                2 => UpstreamOutcome::Failed {
                    status: 429,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                },
                3 => UpstreamOutcome::Failed {
                    status: 500,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                },
                4 => UpstreamOutcome::Failed {
                    status: 502,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                },
                5 => UpstreamOutcome::Failed {
                    status: 503,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                },
                _ => UpstreamOutcome::Success {
                    value: "recovered-on-attempt-6",
                    actual_prompt_tokens: 100,
                    actual_output_tokens: 50,
                },
            };
            async move { outcome }
        })
        .await
        .expect("should recover within max_attempts=6");
    assert_eq!(res.attempts, 6);
    assert_eq!(res.value, "recovered-on-attempt-6");

    // Exhausting max_attempts stops strictly at the configured bound (HTTP 503).
    let gw_bounded = build_gateway(
        vec![
            make_endpoint("alpha", "k1", 200),
            make_endpoint("beta", "k2", 100),
        ],
        RetryPolicy::try_new(3, 10, 100).expect("retry"),
        CircuitBreakerPolicy::try_new(10, 5_000, 1).expect("breaker"),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);

    let err = gw_bounded
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            async {
                UpstreamOutcome::<&str>::Failed {
                    status: 503,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            }
        })
        .await
        .expect_err("must exhaust retries at max_attempts=3");

    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(err.status_code(), 503);
    assert!(matches!(
        err,
        GatewayRouteError::RetriesExhausted {
            last_status: 503,
            attempts: 3,
            ..
        }
    ));
}

#[tokio::test]
async fn pre_first_byte_failover_allowed_but_post_first_byte_never_retries() {
    let gw = build_gateway(
        vec![
            make_endpoint("alpha", "k1", 200),
            make_endpoint("beta", "k2", 100),
        ],
        RetryPolicy::try_new(3, 10, 100).expect("retry"),
        CircuitBreakerPolicy::try_new(5, 5_000, 1).expect("breaker"),
    );
    let auth = build_auth();
    let http_req = authed_request();

    // 1. Pre-first-byte failure on alpha fails over cleanly to beta.
    let res = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS),
            |target, latch| {
                assert!(!latch.was_emitted());
                let provider = target.endpoint.provider_id.clone();
                async move {
                    if provider == "alpha" {
                        UpstreamOutcome::Failed {
                            status: 503,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    } else {
                        latch.mark_emitted();
                        UpstreamOutcome::Success {
                            value: "beta-stream-ok",
                            actual_prompt_tokens: 100,
                            actual_output_tokens: 40,
                        }
                    }
                }
            },
        )
        .await
        .expect("pre-first-byte failover succeeds");
    assert_eq!(res.provider_id, "beta");
    assert_eq!(res.attempts, 2);

    // 2. Once FirstByteLatch::mark_emitted() fires, NEVER retry or fail over (HTTP 502).
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_ref = Arc::clone(&attempts);
    let err = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 1_000),
            |_target, latch| {
                attempts_ref.fetch_add(1, Ordering::SeqCst);
                latch.mark_emitted();
                async {
                    UpstreamOutcome::<&str>::Failed {
                        status: 503,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 12,
                    }
                }
            },
        )
        .await
        .expect_err("post-first-byte failure must not retry");

    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(err.status_code(), 502);
    assert_eq!(
        err,
        GatewayRouteError::UpstreamFailedAfterFirstByte {
            status: 503,
            alerts: Vec::new(),
        }
    );
}

#[tokio::test]
async fn never_retries_4xx_except_408_and_429() {
    let auth = build_auth();
    let http_req = authed_request();

    for status in [400u16, 401, 403, 404, 409, 422] {
        let gw = build_gateway(
            vec![
                make_endpoint("alpha", "k1", 200),
                make_endpoint("beta", "k2", 100),
            ],
            RetryPolicy::try_new(4, 10, 100).expect("retry"),
            CircuitBreakerPolicy::try_new(1, 5_000, 1).expect("breaker"),
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let err = gw
            .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                async move {
                    UpstreamOutcome::<&str>::Failed {
                        status,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    }
                }
            })
            .await
            .expect_err("non-retryable 4xx must fail immediately");

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "HTTP {status} must never be retried"
        );
        assert_eq!(err.status_code(), status);
        assert!(matches!(
            err,
            GatewayRouteError::UpstreamNonRetryable { status: s, .. } if s == status
        ));

        // Client errors (400/404/409/422) must NOT trip the circuit breaker on alpha/k1.
        if status != 401 && status != 403 {
            let follow_up = gw
                .dispatch_http(
                    &auth,
                    &http_req,
                    &make_input(BASE_NOW_MS + 100),
                    |target, _| {
                        assert_eq!(
                            target.endpoint.provider_id, "alpha",
                            "HTTP {status} must not trip alpha's circuit breaker"
                        );
                        async {
                            UpstreamOutcome::Success {
                                value: "still-healthy",
                                actual_prompt_tokens: 10,
                                actual_output_tokens: 10,
                            }
                        }
                    },
                )
                .await
                .expect("alpha remains healthy after client 4xx");
            assert_eq!(follow_up.provider_id, "alpha");
        }
    }
}

#[tokio::test]
async fn circuit_breaker_opens_skips_during_cooldown_and_recovers_via_half_open_probe() {
    let gw = build_gateway(
        vec![make_endpoint("alpha", "k1", 200)],
        RetryPolicy::try_new(4, 10, 50).expect("retry"),
        CircuitBreakerPolicy::try_new(2, 10_000, 1).expect("breaker"),
    );
    let auth = build_auth();
    let http_req = authed_request();

    // Two consecutive 503s trip failure_threshold=2 and open the breaker for 10_000 ms.
    let trip_err = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            UpstreamOutcome::<&str>::Failed {
                status: 503,
                first_byte_emitted: false,
                actual_prompt_tokens: 0,
                actual_output_tokens: 0,
            }
        })
        .await
        .expect_err("breaker opens after 2 failures");
    assert_eq!(trip_err.status_code(), 503);
    assert!(matches!(
        trip_err,
        GatewayRouteError::RetriesExhausted {
            last_status: 503,
            attempts: 2,
            ..
        }
    ));

    // During cooldown (+3_000ms < 10_000ms): alpha is skipped; no eligible candidate (HTTP 503).
    let cooldown_err = gw
        .dispatch_http::<(), (), _, _>(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 3_000),
            |_, _| async {
                panic!("cooled-down key must not be dispatched during cooldown");
            },
        )
        .await
        .expect_err("must skip key during cooldown");
    assert_eq!(cooldown_err, GatewayRouteError::NoEligibleCandidate);
    assert_eq!(cooldown_err.status_code(), 503);

    // After cooldown expires (+15_000ms > 10_000ms): half-open probe succeeds and closes breaker.
    let recovered = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 15_000),
            |target, _| {
                assert_eq!(target.endpoint.provider_id, "alpha");
                async {
                    UpstreamOutcome::Success {
                        value: "recovered-half-open",
                        actual_prompt_tokens: 50,
                        actual_output_tokens: 25,
                    }
                }
            },
        )
        .await
        .expect("half-open probe recovers circuit breaker");
    assert_eq!(recovered.provider_id, "alpha");
    assert_eq!(recovered.value, "recovered-half-open");
}

#[tokio::test]
async fn permanent_401_and_403_disable_keys_emit_redacted_alerts_and_skip_permanently() {
    let gw = build_gateway(
        vec![
            make_endpoint("alpha", "k1", 300),
            make_endpoint("beta", "k2", 200),
            make_endpoint("gamma", "k3", 100),
        ],
        RetryPolicy::try_new(3, 10, 100).expect("retry"),
        CircuitBreakerPolicy::try_new(3, 5_000, 1).expect("breaker"),
    );
    let auth = build_auth();
    let http_req = authed_request();
    let expected_ns = TenantNamespace::try_new(tenant_a().into_bytes()).expect("ns");

    // 1. alpha/k1 returns 401 -> immediately disabled, emits OperatorAlert::KeyDisabled.
    let err_401 = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |target, _| {
            assert_eq!(target.endpoint.provider_id, "alpha");
            async {
                UpstreamOutcome::<&str>::Failed {
                    status: 401,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            }
        })
        .await
        .expect_err("401 disables alpha/k1");
    assert_eq!(err_401.status_code(), 401);
    assert_eq!(
        err_401.alerts(),
        &[OperatorAlert::KeyDisabled {
            tenant: expected_ns,
            provider_id: "alpha".to_owned(),
            key_id: "k1".to_owned(),
            status: 401,
        }]
    );
    assert!(!err_401.to_string().contains(TOKEN_A));

    // 2. Subsequent call skips disabled alpha/k1 and hits beta/k2, which returns 403 -> disabled.
    let err_403 = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 60_000),
            |target, _| {
                assert_eq!(target.endpoint.provider_id, "beta");
                async {
                    UpstreamOutcome::<&str>::Failed {
                        status: 403,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    }
                }
            },
        )
        .await
        .expect_err("403 disables beta/k2");
    assert_eq!(err_403.status_code(), 403);
    assert_eq!(
        err_403.alerts(),
        &[OperatorAlert::KeyDisabled {
            tenant: expected_ns,
            provider_id: "beta".to_owned(),
            key_id: "k2".to_owned(),
            status: 403,
        }]
    );

    // 3. Even far in the future (+1 day), disabled keys remain permanently skipped; gamma/k3 serves.
    let res = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 86_400_000),
            |target, _| {
                assert_eq!(target.endpoint.provider_id, "gamma");
                async {
                    UpstreamOutcome::Success {
                        value: "gamma-ok",
                        actual_prompt_tokens: 20,
                        actual_output_tokens: 10,
                    }
                }
            },
        )
        .await
        .expect("routes to remaining healthy gamma/k3");
    assert_eq!(res.provider_id, "gamma");
    assert_eq!(res.key_id, "k3");
}
