//! Invariant I-17: Zero unintended spend across `strict-free`, `free-then-paid`, and
//! `paid-only` spend modes, fail-closed cap/store/pricing guards, and 32-task concurrent
//! atomic pre-flight reservation race safety.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::Request;
use http::header::AUTHORIZATION;
use kairem_gateway::routing::{GatewayRouteError, GatewayRouter, GatewayRoutingInput};
use kairem_ir::Dialect;
use kairem_profiles::{
    CircuitBreakerPolicy, CompiledPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode,
};
use kairem_registry::{
    Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
    RequiredCapabilities,
};
use kairem_router::{PrefixAffinityKey, Router, RouterHandle, RoutingSnapshot, UpstreamOutcome};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::lua::{InMemoryQuotaStore, QuotaStore};
use kairem_storage::redis::TenantNamespace;

const TOKEN_A: &str = "krm_live_i17_tenant_a_token";
const BASE_NOW_MS: u64 = 1_700_000_000_000;

fn tenant_a() -> Uuid {
    Uuid::from_u128(0x1717_0001)
}

fn tenant_a_ns() -> TenantNamespace {
    TenantNamespace::try_new(tenant_a().into_bytes()).expect("non-nil tenant")
}

fn build_auth() -> Authenticator {
    let pepper = Zeroizing::new([0x27u8; 32]);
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

fn make_endpoint(provider: &str, key: &str, tier: CostTier, rpm: u64) -> ModelEndpoint {
    ModelEndpoint {
        provider_id: provider.to_owned(),
        key_id: key.to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        upstream_model: format!("{provider}/gpt-4o"),
        dialect: Dialect::OpenAi,
        cost_tier: tier,
        tenant_owner: None,
        weight: 100,
        capabilities: Capabilities {
            tools: true,
            vision: true,
            structured_json: true,
            max_context_tokens: 128_000,
        },
        pricing: if tier == CostTier::Tier2Paid {
            ModelPricing {
                input_micro_usd_per_1k: 1_000,
                output_micro_usd_per_1k: 2_000,
            }
        } else {
            ModelPricing::default()
        },
        quota: EndpointQuota {
            rpm,
            tpm: 1_000_000,
            rpd: 100_000,
        },
    }
}

fn make_rule(spend_mode: SpendMode, cap: Option<u64>) -> RoutingRule {
    RoutingRule {
        name: "i17-rule".to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        priority: 1,
        spend_mode,
        hard_budget_cap: cap.map(|v| HardBudgetCap::try_new(v).expect("valid cap")),
        retry: RetryPolicy::try_new(3, 10, 100).expect("retry"),
        breaker: CircuitBreakerPolicy::try_new(2, 10_000, 1).expect("breaker"),
        preferred_providers: Vec::new(),
    }
}

fn make_input(now_ms: u64) -> GatewayRoutingInput<'static> {
    GatewayRoutingInput {
        canonical_model: "gpt-4o".to_owned(),
        required: RequiredCapabilities::default(),
        estimated_prompt_tokens: 1_000,
        max_output_tokens: 500,
        normalized_prefix: None,
        now_ms,
        jitter_seed: 17,
    }
}

#[tokio::test]
async fn strict_free_never_dispatches_or_reserves_tier2_under_any_failure_mode() {
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("groq", "free-1", CostTier::Tier1Free, 10))
        .expect("free");
    reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");

    let policy =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, Some(10_000_000))])
            .expect("policy");
    let store = InMemoryQuotaStore::new();
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        ),
        PrefixAffinityKey::new([0x71; 32]),
    );
    let auth = build_auth();
    let http_req = authed_request();

    // 1. 429 and 503 failures never spill to Tier 2 Paid.
    let err_retry = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |target, _| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
            assert_eq!(target.reserved_micro_usd, 0);
            let status = if target.attempt == 1 { 429 } else { 503 };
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
        .expect_err("strict-free fails closed without touching paid tier");
    assert_eq!(err_retry.status_code(), 503);

    // 2. Cooldown (breaker threshold=2 tripped) never spills to Tier 2 Paid.
    let err_cool = gw
        .dispatch_http::<(), (), _, _>(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 1_000),
            |_, _| async {
                panic!("Tier2Paid must never be called while Tier1Free is in cooldown");
            },
        )
        .await
        .expect_err("cooldown fails closed");
    assert_eq!(err_cool, GatewayRouteError::NoEligibleCandidate);

    // 3. 85% pre-emption (9/10 RPM in a fresh minute) never spills to Tier 2 Paid.
    let fresh_min = BASE_NOW_MS + 120_000;
    for i in 0..9 {
        let res = gw
            .dispatch_http(&auth, &http_req, &make_input(fresh_min + i), |target, _| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                async {
                    UpstreamOutcome::Success {
                        value: "free-ok",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                }
            })
            .await
            .expect("below 85% succeeds on Tier 1");
        assert_eq!(res.cost_tier, CostTier::Tier1Free);
    }
    let err_preempt = gw
        .dispatch_http::<(), (), _, _>(
            &auth,
            &http_req,
            &make_input(fresh_min + 100),
            |_, _| async {
                panic!("Tier2Paid must never be called under 85% preemption in strict-free");
            },
        )
        .await
        .expect_err("85% preemption fails closed under strict-free");
    assert_eq!(err_preempt, GatewayRouteError::NoEligibleCandidate);

    // 4. Permanent 401 disablement on Tier 1 never spills to Tier 2 Paid.
    let next_min = fresh_min + 120_000;
    let err_401 = gw
        .dispatch_http(&auth, &http_req, &make_input(next_min), |target, _| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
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
        .expect_err("401 disables Tier 1 key");
    assert_eq!(err_401.status_code(), 401);

    let err_disabled = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &make_input(next_min + 50), |_, _| async {
            panic!("Tier2Paid must never be called after Tier 1 disablement");
        })
        .await
        .expect_err("disabled Tier 1 fails closed");
    assert_eq!(err_disabled, GatewayRouteError::NoEligibleCandidate);

    // Zero micro-USD ever spent or reserved.
    let snap = store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("budget snapshot");
    assert_eq!(snap.spent_micro_usd, 0);
    assert_eq!(snap.reserved_micro_usd, 0);
}

#[tokio::test]
async fn free_then_paid_tiers_fail_closed_and_reconcile_refunds() {
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("groq", "free-1", CostTier::Tier1Free, 1))
        .expect("free");
    reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");

    let policy_no_cap =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, None)])
            .expect("policy");
    let handle = RouterHandle::new(RoutingSnapshot::new(policy_no_cap, reg.clone()));
    let store = InMemoryQuotaStore::new();
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(handle.clone(), store.clone()),
        PrefixAffinityKey::new([0x72; 32]),
    );
    let auth = build_auth();
    let http_req = authed_request();

    // 1. First request uses Tier 1 Free.
    let free_res = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |target, _| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
            assert_eq!(target.reserved_micro_usd, 0);
            async {
                UpstreamOutcome::Success {
                    value: "tier1",
                    actual_prompt_tokens: 100,
                    actual_output_tokens: 50,
                }
            }
        })
        .await
        .expect("uses Tier 1 first");
    assert_eq!(free_res.cost_tier, CostTier::Tier1Free);

    // 2. Tier 1 now exhausted (1 RPM); cap unset -> fails closed with BudgetCapUnset (HTTP 503).
    let err_cap = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            panic!("paid fallback must never run when hard_budget_cap is unset");
        })
        .await
        .expect_err("unset cap fails closed");
    assert_eq!(err_cap, GatewayRouteError::BudgetCapUnset);
    assert_eq!(err_cap.status_code(), 503);

    // 3. Hot-swap policy with HardBudgetCap = 5_000 micro-USD.
    let policy_capped =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, Some(5_000))])
            .expect("policy");
    handle.swap(RoutingSnapshot::new(policy_capped, reg));

    // Store unavailable -> fails closed with BudgetStoreUnavailable (HTTP 503).
    store.set_unavailable(true);
    let err_outage = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            panic!("must fail closed when quota store is unavailable");
        })
        .await
        .expect_err("outage fails closed");
    assert_eq!(err_outage, GatewayRouteError::BudgetStoreUnavailable);
    assert_eq!(err_outage.status_code(), 503);
    store.set_unavailable(false);

    // 4. Store healthy -> spills to Tier 2 Paid with atomic reservation (2_000) and partial refund (1_000).
    let paid_res = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |target, _| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
            assert_eq!(target.reserved_micro_usd, 2_000);
            async {
                UpstreamOutcome::Success {
                    value: "tier2",
                    actual_prompt_tokens: 500,
                    actual_output_tokens: 250,
                }
            }
        })
        .await
        .expect("paid fallback succeeds with cap");
    assert_eq!(paid_res.cost_tier, CostTier::Tier2Paid);
    assert_eq!(paid_res.reserved_micro_usd, 2_000);
    assert_eq!(paid_res.actual_micro_usd, 1_000);
    assert_eq!(paid_res.refunded_micro_usd, 1_000);

    let snap = store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("budget snapshot");
    assert_eq!(snap.spent_micro_usd, 1_000);
    assert_eq!(snap.reserved_micro_usd, 0);
}

#[tokio::test]
async fn paid_only_fails_closed_on_unset_cap_outage_budget_exceeded_and_pricing_overflow() {
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");

    let policy_no_cap =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, None)]).expect("policy");
    let handle = RouterHandle::new(RoutingSnapshot::new(policy_no_cap, reg.clone()));
    let store = InMemoryQuotaStore::new();
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(handle.clone(), store.clone()),
        PrefixAffinityKey::new([0x73; 32]),
    );
    let auth = build_auth();
    let http_req = authed_request();

    // 1. Unset cap -> 503 BudgetCapUnset.
    let err_cap = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            panic!("must not dispatch without cap");
        })
        .await
        .expect_err("unset cap");
    assert_eq!(err_cap, GatewayRouteError::BudgetCapUnset);
    assert_eq!(err_cap.status_code(), 503);

    // 2. Cap = 2_500 micro-USD.
    let policy_capped =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_500))])
            .expect("policy");
    handle.swap(RoutingSnapshot::new(policy_capped, reg));

    // Store outage -> 503 BudgetStoreUnavailable.
    store.set_unavailable(true);
    let err_outage = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            panic!("must not dispatch during store outage");
        })
        .await
        .expect_err("store outage");
    assert_eq!(err_outage, GatewayRouteError::BudgetStoreUnavailable);
    assert_eq!(err_outage.status_code(), 503);
    store.set_unavailable(false);

    // First call reserves 2_000, spends 1_500 (refunds 500).
    let ok = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            UpstreamOutcome::Success {
                value: "paid-ok",
                actual_prompt_tokens: 1_000,
                actual_output_tokens: 250,
            }
        })
        .await
        .expect("within budget");
    assert_eq!(ok.actual_micro_usd, 1_500);
    assert_eq!(ok.refunded_micro_usd, 500);

    // Second call needs 2_000 reserve (1_500 + 2_000 > 2_500) -> 402 BudgetExceeded.
    let err_exceeded = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &make_input(BASE_NOW_MS), |_, _| async {
            panic!("must not dispatch when cap exceeded");
        })
        .await
        .expect_err("budget exceeded");
    assert_eq!(err_exceeded, GatewayRouteError::BudgetExceeded);
    assert_eq!(err_exceeded.status_code(), 402);

    // 3. Pricing overflow -> 500 PricingOverflow.
    let mut reg_overflow = ModelRegistry::new();
    let mut extreme = make_endpoint("openai", "paid-max", CostTier::Tier2Paid, 100);
    extreme.pricing = ModelPricing {
        input_micro_usd_per_1k: u64::MAX,
        output_micro_usd_per_1k: u64::MAX,
    };
    reg_overflow.register(extreme).expect("extreme");
    let policy_overflow =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(10_000_000))])
            .expect("policy");
    handle.swap(RoutingSnapshot::new(policy_overflow, reg_overflow));

    let mut huge_input = make_input(BASE_NOW_MS);
    huge_input.estimated_prompt_tokens = 2_000;
    let err_overflow = gw
        .dispatch_http::<(), (), _, _>(&auth, &http_req, &huge_input, |_, _| async {
            panic!("must not dispatch on pricing overflow");
        })
        .await
        .expect_err("pricing overflow");
    assert_eq!(err_overflow, GatewayRouteError::PricingOverflow);
    assert_eq!(err_overflow.status_code(), 500);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_32_task_race_never_exceeds_hard_budget_cap() {
    const CAP_MICRO_USD: u64 = 10_000;
    const TASKS: usize = 32;
    // Each request reserves 2_000 (1_000 in @ 1_000/1k + 500 out @ 2_000/1k)
    // and consumes 1_500 actual (1_000 in + 250 out), refunding 500.
    // With a hard cap of 10_000 micro-USD, committed (spent + reserved) must NEVER exceed 10_000.

    let mut reg = ModelRegistry::new();
    let mut ep = make_endpoint("openai", "paid-race", CostTier::Tier2Paid, 10_000);
    ep.quota.tpm = 10_000_000;
    ep.quota.rpd = 100_000;
    reg.register(ep).expect("register");

    let policy =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(CAP_MICRO_USD))])
            .expect("policy");
    let store = InMemoryQuotaStore::new();
    let gw = Arc::new(GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        ),
        PrefixAffinityKey::new([0x74; 32]),
    ));
    let auth = Arc::new(build_auth());
    let succeeded = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(TASKS);
    for task_idx in 0..TASKS {
        let gw = Arc::clone(&gw);
        let auth = Arc::clone(&auth);
        let store = store.clone();
        let succeeded = Arc::clone(&succeeded);
        let rejected = Arc::clone(&rejected);

        handles.push(tokio::spawn(async move {
            let http_req = authed_request();
            let input = GatewayRoutingInput {
                canonical_model: "gpt-4o".to_owned(),
                required: RequiredCapabilities::default(),
                estimated_prompt_tokens: 1_000,
                max_output_tokens: 500,
                normalized_prefix: None,
                now_ms: BASE_NOW_MS + (task_idx as u64),
                jitter_seed: task_idx as u64,
            };

            let store_inner = store.clone();
            let result = gw
                .dispatch_http(&auth, &http_req, &input, |target, _| {
                    let store_check = store_inner.clone();
                    assert_eq!(target.reserved_micro_usd, 2_000);
                    async move {
                        // Mid-flight invariant: spent + reserved NEVER exceeds HardBudgetCap.
                        let mid = store_check
                            .budget_snapshot(tenant_a_ns())
                            .await
                            .expect("mid-flight snapshot");
                        assert!(
                            mid.committed_micro_usd() <= CAP_MICRO_USD,
                            "mid-flight overspend detected: committed={} > cap={}",
                            mid.committed_micro_usd(),
                            CAP_MICRO_USD
                        );
                        tokio::task::yield_now().await;
                        UpstreamOutcome::Success {
                            value: "ok",
                            actual_prompt_tokens: 1_000,
                            actual_output_tokens: 250,
                        }
                    }
                })
                .await;

            match result {
                Ok(res) => {
                    assert_eq!(res.reserved_micro_usd, 2_000);
                    assert_eq!(res.actual_micro_usd, 1_500);
                    assert_eq!(res.refunded_micro_usd, 500);
                    succeeded.fetch_add(1, Ordering::SeqCst);
                }
                Err(GatewayRouteError::BudgetExceeded) => {
                    rejected.fetch_add(1, Ordering::SeqCst);
                }
                Err(other) => panic!("unexpected error in concurrent race: {other:?}"),
            }
        }));
    }

    for h in handles {
        h.await.expect("task completed cleanly");
    }

    let ok_count = succeeded.load(Ordering::SeqCst);
    let rej_count = rejected.load(Ordering::SeqCst);
    assert_eq!(ok_count + rej_count, TASKS);
    assert!(ok_count >= 5, "at least 5 requests must fit in 10_000 cap");
    assert!(rej_count > 0, "excess requests must be rejected with 402");

    let final_snap = store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("final budget snapshot");
    assert_eq!(
        final_snap.reserved_micro_usd, 0,
        "all reservations must reconcile to zero"
    );
    assert_eq!(
        final_snap.spent_micro_usd,
        (ok_count as u64) * 1_500,
        "exact spent accounting must match completed paid calls"
    );
    assert!(
        final_snap.spent_micro_usd <= CAP_MICRO_USD,
        "total spend must never exceed HardBudgetCap"
    );
}
