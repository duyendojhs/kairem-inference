//! Invariant I-17: Zero unintended spend across `strict-free`, `free-then-paid`, and
//! `paid-only` spend modes, fail-closed cap/store/pricing guards, and 32-task concurrent
//! atomic pre-flight reservation race safety.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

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
use kairem_router::{
    DEFAULT_LEASE_TTL_MARGIN_MS, DEFAULT_MAX_REQUEST_TIMEOUT_MS, OperatorAlert, PrefixAffinityKey,
    RouteError, RouteRequest, Router, RouterHandle, RoutingSnapshot, UpstreamOutcome,
    lease_ttl_for_timeout_ms,
};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::lua::{DEFAULT_LEASE_TTL_MS, InMemoryQuotaStore, QuotaStore};
use kairem_storage::outbox::{
    InMemorySettlementOutbox, ReconcileReport, SettlementOutbox, reconcile_pending_settlements,
};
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

fn make_route_req(now_ms: u64) -> RouteRequest {
    RouteRequest {
        tenant: tenant_a_ns(),
        tenant_id: tenant_a().into_bytes(),
        canonical_model: "gpt-4o".to_owned(),
        required: RequiredCapabilities::default(),
        estimated_prompt_tokens: 1_000,
        max_output_tokens: 500,
        prefix_fingerprint: None,
        now_ms,
        jitter_seed: 17,
    }
}

#[tokio::test]
async fn lease_ttl_strictly_exceeds_request_timeout_and_post_first_byte_timeout_bills_conservatively()
 {
    // 1. Default lease TTL strictly exceeds default maximum request timeout.
    let default_lease_ttl =
        lease_ttl_for_timeout_ms(DEFAULT_MAX_REQUEST_TIMEOUT_MS, DEFAULT_LEASE_TTL_MARGIN_MS)
            .expect("default lease TTL must not overflow");
    assert!(
        default_lease_ttl > DEFAULT_MAX_REQUEST_TIMEOUT_MS,
        "lease_ttl_ms ({default_lease_ttl}) must strictly exceed max_request_timeout_ms ({DEFAULT_MAX_REQUEST_TIMEOUT_MS})"
    );

    // 2. PaidOnly router with short 30ms request timeout, cap=2_000, reservation=2_000.
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");
    let policy = CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
        .expect("policy");
    let store = InMemoryQuotaStore::new();
    let router = Router::with_virtual_clock(
        RouterHandle::new(RoutingSnapshot::new(policy, reg)),
        store.clone(),
    )
    .with_max_request_timeout_ms(30);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let err = router
        .dispatch::<&str, _, _>(&make_route_req(BASE_NOW_MS), |target| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            assert_eq!(target.reserved_micro_usd, 2_000);
            target.mark_first_byte_emitted();
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                UpstreamOutcome::Success {
                    value: "never-reaches-client",
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            }
        })
        .await
        .expect_err("hung post-first-byte upstream must abort with 504 without retry");

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            err,
            RouteError::UpstreamFailedAfterFirstByte {
                status: 504,
                ref alerts
            } if alerts.is_empty()
        ),
        "expected UpstreamFailedAfterFirstByte(504), got {err:?}"
    );

    // Conservative worst-case reservation (2_000) must be billed as spent, never refunded to 0!
    let snap = store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("budget snapshot");
    assert_eq!(snap.spent_micro_usd, 2_000);
    assert_eq!(snap.reserved_micro_usd, 0);
}

#[tokio::test]
async fn post_dispatch_settlement_failure_locks_reservation_and_free_tier_never_spams_over_cap_alert()
 {
    // Part A: Persistent record_outcome failure on Tier2Paid (actual_micro_usd > 0) must return
    // RouteError::SettlementFailed containing OperatorAlert::SettlementPending and keep
    // reserved_micro_usd locked fail-closed (never released to 0).
    let mut paid_reg = ModelRegistry::new();
    paid_reg
        .register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");
    let paid_policy =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
            .expect("policy");
    let settle_store = InMemoryQuotaStore::new();
    let paid_router = Router::with_virtual_clock(
        RouterHandle::new(RoutingSnapshot::new(paid_policy, paid_reg)),
        settle_store.clone(),
    );

    let store_for_cb = settle_store.clone();
    let err = paid_router
        .dispatch(&make_route_req(BASE_NOW_MS), |target| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
            assert_eq!(target.reserved_micro_usd, 2_000);
            // Simulate persistent quota store outage immediately after dispatch succeeds.
            store_for_cb.set_unavailable(true);
            async {
                UpstreamOutcome::Success {
                    value: "paid-response",
                    actual_prompt_tokens: 1_000,
                    actual_output_tokens: 500,
                }
            }
        })
        .await
        .expect_err("persistent paid settlement failure must fail closed");

    match err {
        RouteError::SettlementFailed { alerts } => {
            assert!(
                alerts.iter().any(|alert| matches!(
                    alert,
                    OperatorAlert::SettlementPending {
                        tenant,
                        provider_id,
                        key_id,
                        actual_micro_usd: 2_000,
                        ..
                    } if *tenant == tenant_a_ns()
                        && provider_id == "openai"
                        && key_id == "paid-1"
                )),
                "expected OperatorAlert::SettlementPending in alerts, got {alerts:?}"
            );
        }
        other => panic!("expected RouteError::SettlementFailed, got {other:?}"),
    }

    // Re-enable store visibility and verify reservation remained locked fail-closed.
    settle_store.set_unavailable(false);
    let locked_snap = settle_store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("locked snapshot");
    assert_eq!(
        locked_snap.reserved_micro_usd, 2_000,
        "failed paid settlement must keep reservation locked fail-closed"
    );
    assert_eq!(locked_snap.spent_micro_usd, 0);

    // A concurrent/subsequent paid call cannot double-spend the locked budget.
    let err_blocked = paid_router
        .dispatch::<(), _, _>(&make_route_req(BASE_NOW_MS + 10), |_| async {
            panic!("locked reservation must block subsequent paid dispatch over cap");
        })
        .await
        .expect_err("locked reservation must enforce BudgetExceeded");
    assert_eq!(err_blocked, RouteError::BudgetExceeded);

    // Part B: Once spent_micro_usd exceeds hard_budget_cap, subsequent Tier1Free calls
    // (actual_micro_usd == 0) must succeed with zero BudgetCapExceeded alert spam.
    let mut reg_paid_only = ModelRegistry::new();
    reg_paid_only
        .register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");
    let cap_micro_usd = 2_000;
    let policy_paid_only =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(cap_micro_usd))])
            .expect("policy");
    let handle = RouterHandle::new(RoutingSnapshot::new(policy_paid_only, reg_paid_only));
    let cap_store = InMemoryQuotaStore::new();
    let router = Router::with_virtual_clock(handle.clone(), cap_store.clone());

    // Push spent_micro_usd (4_000) above hard_budget_cap (2_000) via an over-estimate paid call.
    let over_cap_paid = router
        .dispatch(&make_route_req(BASE_NOW_MS), |target| {
            assert_eq!(target.reserved_micro_usd, 2_000);
            async {
                UpstreamOutcome::Success {
                    value: "paid-over-cap",
                    actual_prompt_tokens: 2_000,
                    actual_output_tokens: 1_000,
                }
            }
        })
        .await
        .expect("initial paid call settles and emits BudgetCapExceeded once");
    assert_eq!(over_cap_paid.actual_micro_usd, 4_000);
    assert_eq!(
        over_cap_paid.alerts,
        vec![OperatorAlert::BudgetCapExceeded {
            tenant: tenant_a_ns(),
            spent_micro_usd: 4_000,
            cap_micro_usd,
        }]
    );

    let over_snap = cap_store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("over-cap snapshot");
    assert!(over_snap.spent_micro_usd > cap_micro_usd);

    // Hot-swap to FreeThenPaid with a Tier1Free endpoint available; verify Tier1Free calls
    // succeed with alerts.is_empty() (zero BudgetCapExceeded spam).
    let mut reg_mixed = ModelRegistry::new();
    reg_mixed
        .register(make_endpoint("groq", "free-1", CostTier::Tier1Free, 100))
        .expect("free");
    reg_mixed
        .register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");
    let policy_mixed = CompiledPolicy::compile_rules(vec![make_rule(
        SpendMode::FreeThenPaid,
        Some(cap_micro_usd),
    )])
    .expect("mixed policy");
    handle.swap(RoutingSnapshot::new(policy_mixed, reg_mixed));

    for i in 1..=3 {
        let free_res = router
            .dispatch(&make_route_req(BASE_NOW_MS + i * 100), |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                assert_eq!(target.reserved_micro_usd, 0);
                async {
                    UpstreamOutcome::Success {
                        value: "free-ok",
                        actual_prompt_tokens: 500,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect("Tier1Free call must succeed even when paid spend exceeded cap");
        assert_eq!(free_res.cost_tier, CostTier::Tier1Free);
        assert_eq!(free_res.actual_micro_usd, 0);
        assert!(
            free_res.alerts.is_empty(),
            "Tier1Free call must never emit BudgetCapExceeded alert spam: {:?}",
            free_res.alerts
        );
    }
}

#[tokio::test]
async fn durable_outbox_reconciles_paid_spend_after_redis_outage_and_lease_ttl_expiry() {
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("groq", "free-1", CostTier::Tier1Free, 100))
        .expect("free");
    reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");

    // PaidOnly cap = 2_000 micro-USD.
    let policy_paid =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
            .expect("paid policy");
    let handle = RouterHandle::new(RoutingSnapshot::new(policy_paid.clone(), reg.clone()));
    let store = InMemoryQuotaStore::new();
    let outbox = InMemorySettlementOutbox::new();
    let router = Router::with_virtual_clock(handle.clone(), store.clone())
        .with_settlement_outbox(outbox.clone());

    // 1. Paid dispatch succeeds (reserves 2_000, actual = 1_500), then Redis suffers outage during settlement.
    let store_for_cb = store.clone();
    let err = router
        .dispatch(&make_route_req(BASE_NOW_MS), |target| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
            assert_eq!(target.reserved_micro_usd, 2_000);
            store_for_cb.set_unavailable(true);
            async {
                UpstreamOutcome::Success {
                    value: "paid-ok",
                    actual_prompt_tokens: 1_000,
                    actual_output_tokens: 250,
                }
            }
        })
        .await
        .expect_err("Redis outage during paid settlement must fail closed");

    let pending_lease_id = match err {
        RouteError::SettlementFailed { alerts } => {
            assert_eq!(alerts.len(), 1);
            match &alerts[0] {
                OperatorAlert::SettlementPending {
                    tenant,
                    provider_id,
                    key_id,
                    lease_id,
                    actual_micro_usd: 1_500,
                } => {
                    assert_eq!(*tenant, tenant_a_ns());
                    assert_eq!(provider_id, "openai");
                    assert_eq!(key_id, "paid-1");
                    lease_id.clone()
                }
                other => panic!("expected SettlementPending alert, got {other:?}"),
            }
        }
        other => panic!("expected RouteError::SettlementFailed, got {other:?}"),
    };

    // Durable outbox captured the exact pending settlement record.
    let pending = outbox
        .list_pending(tenant_a_ns(), 16)
        .await
        .expect("list pending outbox records");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease_id, pending_lease_id);
    assert_eq!(pending[0].reserved_micro_usd, 2_000);
    assert_eq!(pending[0].actual_micro_usd, 1_500);

    // 2. Redis recovers AFTER clock advances past DEFAULT_LEASE_TTL_MS (300_000ms + 1_000ms),
    //    and a lease call triggers lazy TTL reaping of the expired reservation!
    store.set_unavailable(false);
    let t_after_ttl = BASE_NOW_MS + DEFAULT_LEASE_TTL_MS + 1_000;
    let policy_free = CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)])
        .expect("free policy");
    handle.swap(RoutingSnapshot::new(policy_free, reg.clone()));
    router
        .dispatch(&make_route_req(t_after_ttl), |_| async {
            UpstreamOutcome::Success {
                value: "trigger-reap",
                actual_prompt_tokens: 10,
                actual_output_tokens: 5,
            }
        })
        .await
        .expect("free call triggers lazy lease reaping");

    // Reservation was reaped before settlement ran (reserved=0, spent=0).
    let reaped_snap = store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("reaped snapshot");
    assert_eq!(reaped_snap.reserved_micro_usd, 0);
    assert_eq!(reaped_snap.spent_micro_usd, 0);

    // 3. Reconciler replays pending outbox record -> exact actual spend (1_500) is recorded!
    let report = reconcile_pending_settlements(&outbox, &store, t_after_ttl)
        .await
        .expect("reconciliation succeeds");
    assert_eq!(
        report,
        ReconcileReport {
            attempted: 1,
            reconciled: 1,
            already_settled: 0,
            failed: 0,
        }
    );
    assert_eq!(outbox.pending_count(tenant_a_ns()), 0);

    let reconciled_snap = store
        .budget_snapshot(tenant_a_ns())
        .await
        .expect("reconciled snapshot");
    assert_eq!(reconciled_snap.spent_micro_usd, 1_500);
    assert_eq!(reconciled_snap.reserved_micro_usd, 0);

    // 4. Second reconcile pass is an idempotent no-op.
    let second_report = reconcile_pending_settlements(&outbox, &store, t_after_ttl + 500)
        .await
        .expect("second reconcile succeeds");
    assert_eq!(second_report, ReconcileReport::default());
    assert_eq!(
        store
            .budget_snapshot(tenant_a_ns())
            .await
            .expect("post-noop snapshot")
            .spent_micro_usd,
        1_500
    );

    // 5. Next paid request exceeding remaining cap (1_500 + 2_000 > 2_000) is rejected fail-closed!
    handle.swap(RoutingSnapshot::new(policy_paid, reg));
    let blocked = router
        .dispatch::<(), _, _>(&make_route_req(t_after_ttl + 1_000), |_| async {
            panic!("must not dispatch paid request exceeding reconciled cap");
        })
        .await
        .expect_err("reconciled spend must block over-cap paid dispatch");
    assert_eq!(blocked, RouteError::BudgetExceeded);
}

#[tokio::test]
async fn post_dispatch_paid_pricing_overflow_never_releases_reservation_and_emits_settlement_pending()
 {
    for is_success in [true, false] {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
            .expect("paid");
        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                .expect("policy");
        let store = InMemoryQuotaStore::new();
        let outbox = InMemorySettlementOutbox::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        )
        .with_settlement_outbox(outbox.clone());

        let err = router
            .dispatch(&make_route_req(BASE_NOW_MS), |target| {
                assert_eq!(target.reserved_micro_usd, 2_000);
                async move {
                    if is_success {
                        UpstreamOutcome::Success {
                            value: "overflow-success",
                            actual_prompt_tokens: u64::MAX,
                            actual_output_tokens: u64::MAX,
                        }
                    } else {
                        UpstreamOutcome::Failed {
                            status: 500,
                            first_byte_emitted: true,
                            actual_prompt_tokens: u64::MAX,
                            actual_output_tokens: u64::MAX,
                        }
                    }
                }
            })
            .await
            .expect_err("post-dispatch paid pricing overflow must fail closed");

        match err {
            RouteError::SettlementFailed { alerts } => {
                assert!(alerts.iter().any(|alert| matches!(
                    alert,
                    OperatorAlert::SettlementPending {
                        tenant,
                        provider_id,
                        key_id,
                        actual_micro_usd: 2_000,
                        ..
                    } if *tenant == tenant_a_ns()
                        && provider_id == "openai"
                        && key_id == "paid-1"
                )));
            }
            other => panic!("expected RouteError::SettlementFailed, got {other:?}"),
        }

        // Zero unintended release: reservation remains locked at 2_000 and blocks further paid spend.
        let snap = store
            .budget_snapshot(tenant_a_ns())
            .await
            .expect("snapshot");
        assert_eq!(snap.reserved_micro_usd, 2_000);
        assert_eq!(snap.spent_micro_usd, 0);
        assert_eq!(outbox.pending_count(tenant_a_ns()), 1);

        let blocked = router
            .dispatch::<(), _, _>(&make_route_req(BASE_NOW_MS + 10), |_| async {
                panic!(
                    "locked reservation from post-dispatch overflow must block further paid spend"
                );
            })
            .await
            .expect_err("locked reservation blocks over-cap spend");
        assert_eq!(blocked, RouteError::BudgetExceeded);
    }
}

#[tokio::test]
async fn unavailable_settlement_outbox_never_swallows_errors_and_blocks_subsequent_paid_spend() {
    let mut reg = ModelRegistry::new();
    reg.register(make_endpoint("groq", "free-1", CostTier::Tier1Free, 100))
        .expect("free");
    reg.register(make_endpoint("openai", "paid-1", CostTier::Tier2Paid, 100))
        .expect("paid");

    let policy_paid =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(10_000))])
            .expect("paid policy");
    let policy_mixed =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, Some(10_000))])
            .expect("mixed policy");
    let handle = RouterHandle::new(RoutingSnapshot::new(policy_paid.clone(), reg.clone()));
    let store = InMemoryQuotaStore::new();
    let outbox = InMemorySettlementOutbox::new();
    let router = Router::with_virtual_clock(handle.clone(), store.clone())
        .with_settlement_outbox(outbox.clone());
    let gw = GatewayRouter::new(router.clone(), PrefixAffinityKey::new([0x79; 32]));
    let auth = build_auth();
    let http_req = authed_request();

    // Outbox is unavailable when Redis fails during paid settlement: must NOT swallow error!
    outbox.set_unavailable(true);
    let store_for_cb = store.clone();
    let err = gw
        .dispatch_http(&auth, &http_req, &make_input(BASE_NOW_MS), |target, _| {
            assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
            store_for_cb.set_unavailable(true);
            async {
                UpstreamOutcome::Success {
                    value: "paid-ok",
                    actual_prompt_tokens: 1_000,
                    actual_output_tokens: 250,
                }
            }
        })
        .await
        .expect_err("unavailable outbox during failed settlement must fail closed");

    assert_eq!(err.status_code(), 503);
    assert!(matches!(
        err,
        GatewayRouteError::SettlementOutboxUnavailable { ref alerts }
            if alerts.iter().any(|alert| matches!(
                alert,
                OperatorAlert::OutboxUnavailable {
                    tenant,
                    provider_id,
                    key_id,
                    actual_micro_usd: 1_500,
                    ..
                } if *tenant == tenant_a_ns()
                    && provider_id == "openai"
                    && key_id == "paid-1"
            ))
    ));
    assert!(router.is_outbox_degraded());

    // Redis heals, but outbox is still degraded: subsequent Tier2Paid requests MUST fail closed!
    store.set_unavailable(false);
    let blocked_paid = gw
        .dispatch_http::<(), (), _, _>(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 100),
            |_, _| async {
                panic!("Tier2Paid must be blocked while durable settlement outbox is degraded");
            },
        )
        .await
        .expect_err("degraded outbox must block subsequent paid requests");
    assert_eq!(
        blocked_paid,
        GatewayRouteError::SettlementOutboxUnavailable { alerts: Vec::new() }
    );
    assert_eq!(blocked_paid.status_code(), 503);

    // Tier1Free remains unaffected while paid routing is fail-closed.
    handle.swap(RoutingSnapshot::new(policy_mixed, reg.clone()));
    let free_res = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 200),
            |target, _| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                async {
                    UpstreamOutcome::Success {
                        value: "free-ok",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                }
            },
        )
        .await
        .expect("Tier1Free must stay available when outbox is degraded");
    assert_eq!(free_res.cost_tier, CostTier::Tier1Free);

    // Outbox recovers -> health check clears degraded latch -> Tier2Paid resumes cleanly!
    outbox.set_unavailable(false);
    router
        .check_outbox_health()
        .await
        .expect("outbox health check succeeds after recovery");
    assert!(!router.is_outbox_degraded());

    handle.swap(RoutingSnapshot::new(policy_paid, reg));
    let paid_recovered = gw
        .dispatch_http(
            &auth,
            &http_req,
            &make_input(BASE_NOW_MS + 300),
            |target, _| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
                async {
                    UpstreamOutcome::Success {
                        value: "paid-recovered",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 250,
                    }
                }
            },
        )
        .await
        .expect("Tier2Paid resumes after outbox recovery");
    assert_eq!(paid_recovered.value, "paid-recovered");
}
