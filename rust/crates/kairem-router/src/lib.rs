//! Deterministic, fail-closed, quota-aware, multi-tier LLM routing engine
//! (ADR-004, ADR-006, I-01, I-03, I-09, I-16, I-17, I-18).

#![forbid(unsafe_code)]

mod affinity;
mod executor;
mod selector;
mod snapshot;

pub use affinity::{PrefixAffinityKey, affinity_score, prefix_fingerprint};
pub use executor::{
    DispatchResult, OperatorAlert, RouteError, RouteRequest, Router, SelectedTarget,
    UpstreamOutcome,
};
pub use selector::{
    DEFAULT_LEASE_TTL_MARGIN_MS, DEFAULT_MAX_REQUEST_TIMEOUT_MS, can_retry, is_tier_allowed,
    lease_ttl_for_timeout_ms, ordered_candidates, reconcile_budget,
};
pub use snapshot::{RouterHandle, RoutingSnapshot};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kairem_ir::Dialect;
    use kairem_profiles::{
        CircuitBreakerPolicy, CompiledPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode,
    };
    use kairem_registry::{
        Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
        RequiredCapabilities,
    };
    use kairem_storage::lua::{InMemoryQuotaStore, QuotaStore};
    use kairem_storage::outbox::{
        InMemorySettlementOutbox, SettlementOutbox, reconcile_pending_settlements,
    };
    use kairem_storage::redis::TenantNamespace;

    use super::*;

    const TENANT_A: [u8; 16] = [0xAA; 16];
    const TENANT_B: [u8; 16] = [0xBB; 16];
    const BASE_NOW_MS: u64 = 1_700_000_000_000;

    fn tenant_ns(id: [u8; 16]) -> TenantNamespace {
        TenantNamespace::try_new(id).expect("non-nil tenant id")
    }

    fn make_endpoint(
        provider: &str,
        key: &str,
        tier: CostTier,
        tenant_owner: Option<[u8; 16]>,
        weight: u32,
    ) -> ModelEndpoint {
        ModelEndpoint {
            provider_id: provider.to_owned(),
            key_id: key.to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            upstream_model: format!("{provider}/gpt-4o"),
            dialect: Dialect::OpenAi,
            cost_tier: tier,
            tenant_owner,
            weight,
            capabilities: Capabilities {
                tools: true,
                vision: false,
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
                rpm: 100,
                tpm: 100_000,
                rpd: 1_000,
            },
        }
    }

    fn make_rule(spend_mode: SpendMode, cap: Option<u64>) -> RoutingRule {
        RoutingRule {
            name: "gpt-4o-default".to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            priority: 1,
            spend_mode,
            hard_budget_cap: cap.map(|v| HardBudgetCap::try_new(v).expect("valid cap")),
            retry: RetryPolicy::try_new(3, 50, 500).expect("valid retry"),
            breaker: CircuitBreakerPolicy::try_new(2, 10_000, 1).expect("valid breaker"),
            preferred_providers: Vec::new(),
        }
    }

    fn make_req(tenant_id: [u8; 16]) -> RouteRequest {
        RouteRequest {
            tenant: tenant_ns(tenant_id),
            tenant_id,
            canonical_model: "gpt-4o".to_owned(),
            required: RequiredCapabilities::default(),
            estimated_prompt_tokens: 1_000,
            max_output_tokens: 500,
            prefix_fingerprint: None,
            now_ms: BASE_NOW_MS,
            jitter_seed: 42,
        }
    }

    #[test]
    fn shuffled_registry_insertion_produces_identical_deterministic_candidate_order() {
        let mut rule = make_rule(SpendMode::FreeThenPaid, Some(1_000_000));
        rule.preferred_providers = vec!["groq".to_owned(), "openai".to_owned()];

        let endpoints = [
            make_endpoint("openai", "paid-2", CostTier::Tier2Paid, None, 50),
            make_endpoint("groq", "free-b", CostTier::Tier1Free, None, 100),
            make_endpoint("groq", "free-a", CostTier::Tier1Free, None, 100),
            make_endpoint("anthropic", "free-z", CostTier::Tier1Free, None, 200),
            make_endpoint("openai", "paid-1", CostTier::Tier2Paid, None, 50),
            make_endpoint("groq", "free-hi", CostTier::Tier1Free, None, 150),
        ];

        let permutations = [
            [0, 1, 2, 3, 4, 5],
            [5, 4, 3, 2, 1, 0],
            [3, 0, 5, 2, 4, 1],
            [2, 4, 1, 5, 0, 3],
        ];

        let expected_no_fp = vec![
            ("groq", "free-hi"),
            ("groq", "free-a"),
            ("groq", "free-b"),
            ("anthropic", "free-z"),
            ("openai", "paid-1"),
            ("openai", "paid-2"),
        ];

        let key = PrefixAffinityKey::new([0x11; 32]);
        let fp = prefix_fingerprint(&key, TENANT_A, b"system:you are helpful");
        let mut baseline_with_fp: Option<Vec<(String, String)>> = None;

        for perm in permutations {
            let mut reg = ModelRegistry::new();
            for idx in perm {
                reg.register(endpoints[idx].clone()).expect("register");
            }
            let ordered = ordered_candidates(
                &rule,
                &reg,
                TENANT_A,
                &RequiredCapabilities::default(),
                None,
            )
            .expect("ordered candidates");
            let pairs: Vec<(&str, &str)> = ordered
                .iter()
                .map(|ep| (ep.provider_id.as_str(), ep.key_id.as_str()))
                .collect();
            assert_eq!(pairs, expected_no_fp);

            let ordered_fp = ordered_candidates(
                &rule,
                &reg,
                TENANT_A,
                &RequiredCapabilities::default(),
                Some(&fp),
            )
            .expect("ordered with fp");
            let fp_pairs: Vec<(String, String)> = ordered_fp
                .iter()
                .map(|ep| (ep.provider_id.clone(), ep.key_id.clone()))
                .collect();
            if let Some(ref prev) = baseline_with_fp {
                assert_eq!(prev, &fp_pairs);
            } else {
                baseline_with_fp = Some(fp_pairs);
            }
        }
    }

    #[tokio::test]
    async fn strict_free_never_dispatches_tier2_under_429_503_preemption_or_disablement() {
        let mut reg = ModelRegistry::new();
        let mut free_ep = make_endpoint("groq", "free-1", CostTier::Tier1Free, None, 100);
        free_ep.quota.rpm = 10;
        let paid_ep = make_endpoint("openai", "paid-1", CostTier::Tier2Paid, None, 100);
        reg.register(free_ep).expect("register free");
        reg.register(paid_ep).expect("register paid");

        let rule = make_rule(SpendMode::StrictFree, Some(10_000_000));
        let policy = CompiledPolicy::compile_rules(vec![rule]).expect("compile policy");
        let handle = RouterHandle::new(RoutingSnapshot::new(policy, reg));
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(handle, store.clone());

        // 1. Upstream returns 429 then 503 -> exhausts retries on Tier 1 only, NEVER calls Tier 2.
        let req = make_req(TENANT_A);
        let err = router
            .dispatch(&req, |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                assert_eq!(target.endpoint.provider_id, "groq");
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
            .expect_err("must fail without touching Tier 2");
        assert!(matches!(err, RouteError::RetriesExhausted { .. }));

        // 2. Now free-1 is in cooldown (breaker threshold=2 tripped above). Dispatch fails with
        //    NoEligibleCandidate and NEVER dispatches paid-1.
        let mut req2 = make_req(TENANT_A);
        req2.now_ms = BASE_NOW_MS + 1_000;
        let err2 = router
            .dispatch::<(), _, _>(&req2, |_target| async {
                panic!("paid endpoint must never be called under strict-free");
            })
            .await
            .expect_err("must fail closed");
        assert_eq!(err2, RouteError::NoEligibleCandidate);

        // 3. After cooldown expires, drive free-1 to 85% preemption (9 of 10 RPM in a fresh minute),
        //    then verify next request fails with NoEligibleCandidate and NEVER spills to Tier 2.
        let fresh_minute = BASE_NOW_MS + 120_000;
        for i in 0..9 {
            let mut r = make_req(TENANT_A);
            r.now_ms = fresh_minute + i;
            let res = router
                .dispatch(&r, |target| {
                    assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                    async {
                        UpstreamOutcome::Success {
                            value: "ok",
                            actual_prompt_tokens: 100,
                            actual_output_tokens: 50,
                        }
                    }
                })
                .await
                .expect("free call succeeds below 85%");
            assert_eq!(res.cost_tier, CostTier::Tier1Free);
        }
        let mut preempted_req = make_req(TENANT_A);
        preempted_req.now_ms = fresh_minute + 100;
        let err3 = router
            .dispatch::<(), _, _>(&preempted_req, |_target| async {
                panic!("paid endpoint must never be called on Tier 1 preemption under strict-free");
            })
            .await
            .expect_err("preempted Tier 1 under strict-free");
        assert_eq!(err3, RouteError::NoEligibleCandidate);

        // 4. In next minute, free-1 returns 401 -> permanently disabled; subsequent request fails
        //    with NoEligibleCandidate and NEVER spills to Tier 2.
        let next_minute = fresh_minute + 120_000;
        let mut auth_req = make_req(TENANT_A);
        auth_req.now_ms = next_minute;
        let err4 = router
            .dispatch(&auth_req, |target| {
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
            .expect_err("401 non-retryable");
        assert!(matches!(
            err4,
            RouteError::UpstreamNonRetryable { status: 401, .. }
        ));

        let mut after_disable = make_req(TENANT_A);
        after_disable.now_ms = next_minute + 10;
        let err5 = router
            .dispatch::<(), _, _>(&after_disable, |_target| async {
                panic!("paid endpoint must never be called when Tier 1 key is disabled");
            })
            .await
            .expect_err("disabled Tier 1 under strict-free");
        assert_eq!(err5, RouteError::NoEligibleCandidate);

        // Zero paid spend ever occurred.
        let snap = store
            .budget_snapshot(tenant_ns(TENANT_A))
            .await
            .expect("budget snapshot");
        assert_eq!(snap.spent_micro_usd, 0);
        assert_eq!(snap.reserved_micro_usd, 0);
    }

    #[tokio::test]
    async fn free_then_paid_tiers_fail_closed_on_unset_cap_and_store_outage_and_reconcile_refund() {
        let mut reg = ModelRegistry::new();
        let mut free_ep = make_endpoint("groq", "free-1", CostTier::Tier1Free, None, 100);
        free_ep.quota.rpm = 1; // 1 RPM -> after 1 request, next request is RateLimited/Preempted
        let paid_ep = make_endpoint("openai", "paid-1", CostTier::Tier2Paid, None, 100);
        reg.register(free_ep).expect("register free");
        reg.register(paid_ep).expect("register paid");

        // Phase A: FreeThenPaid with NO cap set.
        let policy_no_cap =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, None)])
                .expect("policy");
        let handle = RouterHandle::new(RoutingSnapshot::new(policy_no_cap, reg.clone()));
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(handle.clone(), store.clone());

        // First call uses Tier 1 Free successfully.
        let req = make_req(TENANT_A);
        let first = router
            .dispatch(&req, |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                assert_eq!(target.reserved_micro_usd, 0);
                async {
                    UpstreamOutcome::Success {
                        value: "from-free",
                        actual_prompt_tokens: 500,
                        actual_output_tokens: 100,
                    }
                }
            })
            .await
            .expect("first call uses Tier 1");
        assert_eq!(first.cost_tier, CostTier::Tier1Free);
        assert_eq!(first.value, "from-free");

        // Second call in same minute: Tier 1 exhausted -> cap unset -> fails closed with BudgetCapUnset!
        let err = router
            .dispatch::<(), _, _>(&req, |_target| async {
                panic!("paid endpoint must never be called when hard_budget_cap is unset");
            })
            .await
            .expect_err("must fail closed with BudgetCapUnset");
        assert_eq!(err, RouteError::BudgetCapUnset);

        // Phase B: Hot-swap policy to FreeThenPaid WITH hard budget cap = 5_000 micro-USD.
        let policy_with_cap =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, Some(5_000))])
                .expect("policy with cap");
        handle.swap(RoutingSnapshot::new(policy_with_cap, reg));

        // Store outage -> fails closed with BudgetStoreUnavailable (never dispatches!).
        store.set_unavailable(true);
        let outage_err = router
            .dispatch::<(), _, _>(&req, |_target| async {
                panic!("must never dispatch during store outage");
            })
            .await
            .expect_err("store outage must fail closed");
        assert_eq!(outage_err, RouteError::BudgetStoreUnavailable);
        store.set_unavailable(false);

        // Store recovers -> Tier 1 still exhausted -> spills to Tier 2 with atomic pre-flight
        // reservation (1000 input @ 1000/1k + 500 max_out @ 2000/1k = 2000 micro_usd),
        // actual usage (500 input @ 1000/1k + 250 out @ 2000/1k = 1000 micro_usd) -> 1000 refunded!
        let paid_res = router
            .dispatch(&req, |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
                assert_eq!(target.reserved_micro_usd, 2_000);
                async {
                    UpstreamOutcome::Success {
                        value: "from-paid",
                        actual_prompt_tokens: 500,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect("paid spillover with cap succeeds");
        assert_eq!(paid_res.cost_tier, CostTier::Tier2Paid);
        assert_eq!(paid_res.provider_id, "openai");
        assert_eq!(paid_res.reserved_micro_usd, 2_000);
        assert_eq!(paid_res.actual_micro_usd, 1_000);
        assert_eq!(paid_res.refunded_micro_usd, 1_000);

        let snap = store
            .budget_snapshot(tenant_ns(TENANT_A))
            .await
            .expect("budget snapshot");
        assert_eq!(snap.reserved_micro_usd, 0);
        assert_eq!(snap.spent_micro_usd, 1_000);
    }

    #[tokio::test]
    async fn paid_only_fails_closed_without_cap_on_outage_and_on_budget_exceeded() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "groq",
            "free-1",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .expect("free");
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .expect("paid");

        // 1. No cap -> BudgetCapUnset.
        let policy_no_cap =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, None)])
                .expect("policy");
        let handle = RouterHandle::new(RoutingSnapshot::new(policy_no_cap, reg.clone()));
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(handle.clone(), store.clone());

        let req = make_req(TENANT_A);
        let err = router
            .dispatch::<(), _, _>(&req, |_| async { panic!("must not dispatch") })
            .await
            .expect_err("cap unset");
        assert_eq!(err, RouteError::BudgetCapUnset);

        // 2. Cap = 2_500 micro-USD.
        let policy_capped =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_500))])
                .expect("policy");
        handle.swap(RoutingSnapshot::new(policy_capped, reg));

        // Outage -> BudgetStoreUnavailable.
        store.set_unavailable(true);
        assert_eq!(
            router
                .dispatch::<(), _, _>(&req, |_| async { panic!("must not dispatch") })
                .await
                .expect_err("outage"),
            RouteError::BudgetStoreUnavailable
        );
        store.set_unavailable(false);

        // First call reserves 2_000 <= 2_500, spends 1_500 (refunds 500).
        let res = router
            .dispatch(&req, |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
                assert_eq!(target.reserved_micro_usd, 2_000);
                async {
                    UpstreamOutcome::Success {
                        value: 1,
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect("first paid call succeeds");
        assert_eq!(res.actual_micro_usd, 1_500);
        assert_eq!(res.refunded_micro_usd, 500);

        // Second call needs 2_000 reserve; 1_500 + 2_000 = 3_500 > 2_500 -> BudgetExceeded!
        let err2 = router
            .dispatch::<(), _, _>(&req, |_| async {
                panic!("must not dispatch when budget exceeded")
            })
            .await
            .expect_err("budget exceeded");
        assert_eq!(err2, RouteError::BudgetExceeded);
    }

    #[tokio::test]
    async fn preemptive_85_percent_rotation_across_rpm_tpm_and_rpd() {
        // Test each quota axis independently: RPM, TPM, and RPD.
        for axis in ["rpm", "tpm", "rpd"] {
            let mut reg = ModelRegistry::new();
            let mut primary = make_endpoint("alpha", "k1", CostTier::Tier1Free, None, 200);
            let backup = make_endpoint("beta", "k2", CostTier::Tier1Free, None, 100);
            match axis {
                "rpm" => {
                    primary.quota = EndpointQuota {
                        rpm: 10,
                        tpm: 1_000_000,
                        rpd: 10_000,
                    };
                }
                "tpm" => {
                    primary.quota = EndpointQuota {
                        rpm: 10_000,
                        tpm: 10_000,
                        rpd: 10_000,
                    };
                }
                "rpd" => {
                    primary.quota = EndpointQuota {
                        rpm: 10_000,
                        tpm: 1_000_000,
                        rpd: 10,
                    };
                }
                _ => unreachable!(),
            }
            reg.register(primary).expect("primary");
            reg.register(backup).expect("backup");

            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)])
                    .expect("policy");
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                InMemoryQuotaStore::new(),
            );

            // Drive primary to >= 85% on the chosen axis without hitting 100%.
            let warmup_calls = match axis {
                "rpm" | "rpd" => 9, // 9/10 = 90% >= 85%, still < 100%
                "tpm" => 6,         // 6 * 1500 = 9000/10000 = 90% >= 85%, still < 100%
                _ => unreachable!(),
            };

            for i in 0..warmup_calls {
                let mut req = make_req(TENANT_A);
                req.now_ms = BASE_NOW_MS + i;
                let res = router
                    .dispatch(&req, |_| async {
                        UpstreamOutcome::Success {
                            value: "warm",
                            actual_prompt_tokens: 1_000,
                            actual_output_tokens: 500,
                        }
                    })
                    .await
                    .expect("warmup call succeeds on primary");
                assert_eq!(res.provider_id, "alpha", "axis={axis} call={i}");
            }

            // Next call MUST pre-emptively rotate to backup ("beta") at >= 85% utilization!
            let mut rotated_req = make_req(TENANT_A);
            rotated_req.now_ms = BASE_NOW_MS + 100;
            let rotated = router
                .dispatch(&rotated_req, |_| async {
                    UpstreamOutcome::Success {
                        value: "rotated",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 500,
                    }
                })
                .await
                .expect("preemptive rotation succeeds");
            assert_eq!(
                rotated.provider_id, "beta",
                "axis={axis} must pre-emptively rotate at 85%"
            );
        }
    }

    #[tokio::test]
    async fn i09_retries_408_429_503_blocks_post_first_byte_and_4xx_and_handles_auth_and_breaker() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint("alpha", "k1", CostTier::Tier1Free, None, 200))
            .expect("k1");
        reg.register(make_endpoint("beta", "k2", CostTier::Tier1Free, None, 100))
            .expect("k2");

        let mut rule = make_rule(SpendMode::StrictFree, None);
        rule.retry = RetryPolicy::try_new(4, 10, 100).expect("retry");
        rule.breaker = CircuitBreakerPolicy::try_new(2, 5_000, 1).expect("breaker");
        let policy = CompiledPolicy::compile_rules(vec![rule]).expect("policy");
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        );

        // 1. Pre-first-byte retry across 408 -> 429 -> 503 -> Success on attempt 4.
        let req = make_req(TENANT_A);
        let res = router
            .dispatch(&req, |target| {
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
                        status: 503,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    },
                    _ => UpstreamOutcome::Success {
                        value: "recovered",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    },
                };
                async move { outcome }
            })
            .await
            .expect("succeeds on attempt 4");
        assert_eq!(res.attempts, 4);
        assert_eq!(res.value, "recovered");

        // 2. NEVER retry after first_byte_emitted == true (even for 503!).
        let post_byte_calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&post_byte_calls);
        let mut req_post = make_req(TENANT_A);
        req_post.now_ms = BASE_NOW_MS + 60_000;
        let err_post = router
            .dispatch(&req_post, |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                async {
                    UpstreamOutcome::<&str>::Failed {
                        status: 503,
                        first_byte_emitted: true,
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 10,
                    }
                }
            })
            .await
            .expect_err("must not retry after first byte");
        assert_eq!(post_byte_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            err_post,
            RouteError::UpstreamFailedAfterFirstByte {
                status: 503,
                alerts: Vec::new(),
            }
        );

        // 3. NEVER retry 400, 404, 422 (single attempt, no breaker trip).
        for status in [400u16, 404, 422] {
            let calls = Arc::new(AtomicUsize::new(0));
            let c = Arc::clone(&calls);
            let mut r = make_req(TENANT_A);
            r.now_ms = BASE_NOW_MS + 120_000;
            let err = router
                .dispatch(&r, |_| {
                    c.fetch_add(1, Ordering::SeqCst);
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
                .expect_err("4xx must not retry");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                err,
                RouteError::UpstreamNonRetryable {
                    status,
                    alerts: Vec::new(),
                }
            );
        }

        // 4. 401 and 403 permanently disable keys and emit OperatorAlert::KeyDisabled without retrying.
        let mut r_auth = make_req(TENANT_A);
        r_auth.now_ms = BASE_NOW_MS + 180_000;
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let ac = Arc::clone(&auth_calls);
        let err_401 = router
            .dispatch(&r_auth, |target| {
                assert_eq!(target.endpoint.provider_id, "alpha");
                ac.fetch_add(1, Ordering::SeqCst);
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
            .expect_err("401 non-retryable");
        assert_eq!(auth_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            err_401,
            RouteError::UpstreamNonRetryable {
                status: 401,
                alerts: vec![OperatorAlert::KeyDisabled {
                    tenant: tenant_ns(TENANT_A),
                    provider_id: "alpha".to_owned(),
                    key_id: "k1".to_owned(),
                    status: 401,
                }],
            }
        );

        // Next call skips permanently disabled alpha/k1 and dispatches beta/k2!
        let ok_beta = router
            .dispatch(&r_auth, |target| {
                assert_eq!(target.endpoint.provider_id, "beta");
                async {
                    UpstreamOutcome::Success {
                        value: "beta-ok",
                        actual_prompt_tokens: 10,
                        actual_output_tokens: 10,
                    }
                }
            })
            .await
            .expect("routes to healthy beta");
        assert_eq!(ok_beta.provider_id, "beta");

        // 5. Circuit breaker on beta/k2: 2 consecutive 503s open breaker for 5_000ms,
        //    requests during cooldown fail, and after cooldown a half-open probe recovers it.
        let mut r_cb = make_req(TENANT_A);
        r_cb.now_ms = BASE_NOW_MS + 240_000;
        let err_cb = router
            .dispatch(&r_cb, |target| {
                assert_eq!(target.endpoint.provider_id, "beta");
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
            .expect_err("breaker opens after threshold=2");
        assert!(matches!(
            err_cb,
            RouteError::RetriesExhausted {
                last_status: 503,
                attempts: 2,
                ..
            }
        ));

        // During cooldown (+1000ms < 5000ms): no eligible candidate!
        let mut r_cool = make_req(TENANT_A);
        r_cool.now_ms = BASE_NOW_MS + 241_000;
        assert_eq!(
            router
                .dispatch::<(), _, _>(&r_cool, |_| async {
                    panic!("must not dispatch during cooldown")
                })
                .await
                .expect_err("in cooldown"),
            RouteError::NoEligibleCandidate
        );

        // After cooldown (+10_000ms > 5_000ms): half-open probe succeeds and closes breaker!
        let mut r_probe = make_req(TENANT_A);
        r_probe.now_ms = BASE_NOW_MS + 250_000;
        let recovered = router
            .dispatch(&r_probe, |target| {
                assert_eq!(target.endpoint.provider_id, "beta");
                async {
                    UpstreamOutcome::Success {
                        value: "half-open-ok",
                        actual_prompt_tokens: 10,
                        actual_output_tokens: 10,
                    }
                }
            })
            .await
            .expect("half-open probe recovers breaker");
        assert_eq!(recovered.value, "half-open-ok");

        // 403 also permanently disables beta/k2 and emits alert.
        let mut r_403 = make_req(TENANT_A);
        r_403.now_ms = BASE_NOW_MS + 251_000;
        let err_403 = router
            .dispatch(&r_403, |_| async {
                UpstreamOutcome::<&str>::Failed {
                    status: 403,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            })
            .await
            .expect_err("403 disables key");
        assert_eq!(
            err_403,
            RouteError::UpstreamNonRetryable {
                status: 403,
                alerts: vec![OperatorAlert::KeyDisabled {
                    tenant: tenant_ns(TENANT_A),
                    provider_id: "beta".to_owned(),
                    key_id: "k2".to_owned(),
                    status: 403,
                }],
            }
        );
    }

    #[tokio::test]
    async fn i18_capability_parity_and_cross_tenant_byok_isolation() {
        let mut reg = ModelRegistry::new();
        let shared = make_endpoint("groq", "shared-1", CostTier::Tier1Free, None, 100);
        let mut byok_a =
            make_endpoint("openai", "byok-a", CostTier::Tier2Paid, Some(TENANT_A), 100);
        byok_a.capabilities.vision = true;
        byok_a.capabilities.max_context_tokens = 256_000;

        let mut byok_b = make_endpoint(
            "anthropic",
            "byok-b",
            CostTier::Tier2Paid,
            Some(TENANT_B),
            100,
        );
        byok_b.dialect = Dialect::Anthropic;
        byok_b.capabilities.vision = true;
        byok_b.capabilities.max_context_tokens = 256_000;

        reg.register(shared).expect("shared");
        reg.register(byok_a).expect("byok_a");
        reg.register(byok_b).expect("byok_b");

        let policy = CompiledPolicy::compile_rules(vec![make_rule(
            SpendMode::FreeThenPaid,
            Some(1_000_000),
        )])
        .expect("policy");
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        );

        // Tenant A requiring vision MUST land on byok-a (shared lacks vision, byok-b belongs to Tenant B).
        let mut req_a = make_req(TENANT_A);
        req_a.required = RequiredCapabilities {
            vision: true,
            min_context_tokens: 200_000,
            ..RequiredCapabilities::default()
        };
        let res_a = router
            .dispatch(&req_a, |target| {
                assert_eq!(target.endpoint.key_id, "byok-a");
                assert_eq!(target.endpoint.tenant_owner, Some(TENANT_A));
                async {
                    UpstreamOutcome::Success {
                        value: "ok-a",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                }
            })
            .await
            .expect("tenant A vision routed to BYOK A");
        assert_eq!(res_a.key_id, "byok-a");

        // Tenant B requiring vision MUST land on byok-b (never byok-a).
        let mut req_b = make_req(TENANT_B);
        req_b.required = req_a.required;
        let res_b = router
            .dispatch(&req_b, |target| {
                assert_eq!(target.endpoint.key_id, "byok-b");
                assert_eq!(target.endpoint.tenant_owner, Some(TENANT_B));
                async {
                    UpstreamOutcome::Success {
                        value: "ok-b",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                }
            })
            .await
            .expect("tenant B vision routed to BYOK B");
        assert_eq!(res_b.key_id, "byok-b");

        // Request exceeding all context windows fails with NoEligibleCandidate.
        let mut req_too_large = make_req(TENANT_A);
        req_too_large.required.min_context_tokens = 1_000_000;
        assert_eq!(
            router
                .dispatch::<(), _, _>(&req_too_large, |_| async { panic!("must not dispatch") })
                .await
                .expect_err("no eligible candidate"),
            RouteError::NoEligibleCandidate
        );

        // Mismatched tenant_id vs TenantNamespace fails closed with InvalidQuotaKey (I-03).
        let mut mismatched = make_req(TENANT_A);
        mismatched.tenant_id = TENANT_B;
        assert_eq!(
            router
                .dispatch::<(), _, _>(&mismatched, |_| async { panic!("must not dispatch") })
                .await
                .expect_err("mismatched tenant rejected"),
            RouteError::InvalidQuotaKey
        );
    }

    #[test]
    fn i01_i03_prefix_affinity_isolates_tenants_redacts_key_and_arc_swap_handles_concurrent_reload()
    {
        let secret_bytes = [0x5A; 32];
        let key = PrefixAffinityKey::new(secret_bytes);
        assert_eq!(format!("{key:?}"), "PrefixAffinityKey([redacted])");
        assert_eq!(format!("{key}"), "[redacted]");

        let prefix = b"system:classify support tickets concisely";
        let fp_a1 = prefix_fingerprint(&key, TENANT_A, prefix);
        let fp_a2 = prefix_fingerprint(&key, TENANT_A, prefix);
        let fp_b = prefix_fingerprint(&key, TENANT_B, prefix);
        let fp_diff_prefix = prefix_fingerprint(&key, TENANT_A, b"system:different prompt");

        assert_eq!(fp_a1, fp_a2, "fingerprint must be deterministic");
        assert_ne!(
            fp_a1, fp_b,
            "identical prefixes for distinct tenants must produce distinct fingerprints (I-03)"
        );
        assert_ne!(fp_a1, fp_diff_prefix);

        // Consistent-hash affinity score is deterministic and zero-weight returns 0.
        let s1 = affinity_score(&fp_a1, "openai", "k1", 100);
        let s2 = affinity_score(&fp_a1, "openai", "k1", 100);
        let s_b = affinity_score(&fp_b, "openai", "k1", 100);
        assert_eq!(s1, s2);
        assert_ne!(s1, s_b);
        assert_eq!(affinity_score(&fp_a1, "openai", "k1", 0), 0);

        // Multi-threaded ArcSwap concurrent reads while writer swaps snapshots continuously.
        let mut reg_v1 = ModelRegistry::new();
        reg_v1
            .register(make_endpoint(
                "v1-provider",
                "k1",
                CostTier::Tier1Free,
                None,
                100,
            ))
            .expect("v1");
        let mut reg_v2 = ModelRegistry::new();
        reg_v2
            .register(make_endpoint(
                "v2-provider",
                "k2",
                CostTier::Tier1Free,
                None,
                100,
            ))
            .expect("v2");

        let pol_v1 =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)]).unwrap();
        let pol_v2 =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, Some(50_000))])
                .unwrap();

        let snap_v1 = RoutingSnapshot::new(pol_v1, reg_v1);
        let snap_v2 = RoutingSnapshot::new(pol_v2, reg_v2);
        let handle = RouterHandle::new(snap_v1.clone());

        let reader_count = 4;
        let reads_per_thread = 500;
        let mut threads = Vec::with_capacity(reader_count + 1);

        for _ in 0..reader_count {
            let h = handle.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..reads_per_thread {
                    let s = h.load();
                    let rule = s.policy.rule_for("gpt-4o").expect("rule always present");
                    let ep = &s.registry.endpoints()[0];
                    // Snapshot consistency: policy and registry always transition atomically together.
                    if rule.spend_mode == SpendMode::StrictFree {
                        assert_eq!(ep.provider_id, "v1-provider");
                    } else {
                        assert_eq!(ep.provider_id, "v2-provider");
                    }
                }
            }));
        }

        let writer_handle = handle.clone();
        threads.push(std::thread::spawn(move || {
            for i in 0..200 {
                if i % 2 == 0 {
                    writer_handle.swap(snap_v2.clone());
                } else {
                    writer_handle.swap(snap_v1.clone());
                }
            }
        }));

        for t in threads {
            t.join().expect("thread finished cleanly");
        }
    }

    #[test]
    fn route_error_display_and_unknown_model_and_pricing_overflow_coverage() {
        let errs = [
            RouteError::UnknownModel,
            RouteError::NoEligibleCandidate,
            RouteError::BudgetCapUnset,
            RouteError::BudgetExceeded,
            RouteError::BudgetStoreUnavailable,
            RouteError::PricingOverflow,
            RouteError::UpstreamNonRetryable {
                status: 400,
                alerts: Vec::new(),
            },
            RouteError::UpstreamFailedAfterFirstByte {
                status: 500,
                alerts: Vec::new(),
            },
            RouteError::RetriesExhausted {
                last_status: 503,
                attempts: 3,
                alerts: Vec::new(),
            },
            RouteError::SettlementFailed { alerts: Vec::new() },
            RouteError::InvalidRequest,
            RouteError::InvalidQuotaKey,
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
        }

        let key_alert = OperatorAlert::KeyDisabled {
            tenant: tenant_ns(TENANT_A),
            provider_id: "openai".to_owned(),
            key_id: "k1".to_owned(),
            status: 401,
        };
        let key_rendered = key_alert.to_string();
        assert!(key_rendered.contains(&tenant_ns(TENANT_A).prefix()));
        assert!(key_rendered.contains("openai"));
        assert!(key_rendered.contains("k1"));
        assert!(key_rendered.contains("401"));

        let cap_alert = OperatorAlert::BudgetCapExceeded {
            tenant: tenant_ns(TENANT_A),
            spent_micro_usd: 1_500,
            cap_micro_usd: 1_000,
        };
        let cap_rendered = cap_alert.to_string();
        assert!(cap_rendered.contains(&tenant_ns(TENANT_A).prefix()));
        assert!(cap_rendered.contains("1500"));
        assert!(cap_rendered.contains("1000"));

        let settle_alert = OperatorAlert::SettlementPending {
            tenant: tenant_ns(TENANT_A),
            provider_id: "openai".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: "lease-99".to_owned(),
            actual_micro_usd: 750,
        };
        let settle_rendered = settle_alert.to_string();
        assert!(settle_rendered.contains(&tenant_ns(TENANT_A).prefix()));
        assert!(settle_rendered.contains("openai"));
        assert!(settle_rendered.contains("paid-1"));
        assert!(settle_rendered.contains("lease-99"));
        assert!(settle_rendered.contains("750"));

        // Lease TTL invariant helper boundaries.
        assert_eq!(
            lease_ttl_for_timeout_ms(0, DEFAULT_LEASE_TTL_MARGIN_MS),
            None
        );
        assert_eq!(
            lease_ttl_for_timeout_ms(DEFAULT_MAX_REQUEST_TIMEOUT_MS, 0),
            None
        );
        assert_eq!(lease_ttl_for_timeout_ms(u64::MAX, 1), None);
        assert_eq!(
            lease_ttl_for_timeout_ms(DEFAULT_MAX_REQUEST_TIMEOUT_MS, DEFAULT_LEASE_TTL_MARGIN_MS),
            Some(kairem_storage::lua::DEFAULT_LEASE_TTL_MS)
        );
        assert_eq!(lease_ttl_for_timeout_ms(1, 1), Some(2));

        // Pure helper sanity checks.
        assert_eq!(
            reconcile_budget(500, 100, 300, 200, Some(1_000)),
            (200, 300, 100, false)
        );
        assert_eq!(
            reconcile_budget(100, 100, 300, 400, Some(499)),
            (0, 500, 0, true)
        );
        // Refunded must be computed from actual release (min(current_reserved, lease_reserved)),
        // not caller-supplied lease_reserved.
        assert_eq!(
            reconcile_budget(100, 0, 300, 50, Some(50)),
            (0, 50, 50, false)
        );
        assert_eq!(reconcile_budget(100, 0, 300, 50, None), (0, 50, 50, false));
        assert!(can_retry(false, 1, 3, 503));
        assert!(!can_retry(true, 1, 3, 503));
        assert!(!can_retry(false, 3, 3, 503));
        assert!(!can_retry(false, 1, 3, 400));
    }

    #[tokio::test]
    async fn unknown_model_and_pricing_overflow_fail_closed() {
        let mut reg = ModelRegistry::new();
        let mut extreme = make_endpoint("openai", "paid-max", CostTier::Tier2Paid, None, 100);
        extreme.pricing = ModelPricing {
            input_micro_usd_per_1k: u64::MAX,
            output_micro_usd_per_1k: u64::MAX,
        };
        reg.register(extreme).expect("register extreme");

        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(1_000_000))])
                .expect("policy");
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        );

        let mut unknown = make_req(TENANT_A);
        unknown.canonical_model = "does-not-exist".to_owned();
        assert_eq!(
            router
                .dispatch::<(), _, _>(&unknown, |_| async { panic!("must not dispatch") })
                .await
                .expect_err("unknown model"),
            RouteError::UnknownModel
        );

        let mut overflow = make_req(TENANT_A);
        overflow.estimated_prompt_tokens = 2_000;
        assert_eq!(
            router
                .dispatch::<(), _, _>(&overflow, |_| async { panic!("must not dispatch") })
                .await
                .expect_err("pricing overflow"),
            RouteError::PricingOverflow
        );
    }

    #[tokio::test]
    async fn affinity_key_bytes_weighted_score_and_debug_formatting() {
        let key_a = PrefixAffinityKey::new([0x11; 32]);
        let key_b = PrefixAffinityKey::new([0x22; 32]);
        assert_eq!(key_a.as_bytes(), &[0x11; 32]);
        assert_ne!(key_a.as_bytes(), key_b.as_bytes());
        assert_eq!(format!("{key_a:?}"), "PrefixAffinityKey([redacted])");
        assert_eq!(format!("{key_a}"), "[redacted]");

        let fp_a = prefix_fingerprint(&key_a, TENANT_A, b"sys");
        let fp_b = prefix_fingerprint(&key_b, TENANT_A, b"sys");
        assert_ne!(fp_a, fp_b);

        // Weighted score scales proportionally with weight and shifts cleanly.
        let low = affinity_score(&fp_a, "openai", "k1", 1);
        let high = affinity_score(&fp_a, "openai", "k1", 10_000);
        assert!(high > low);
        assert_eq!(affinity_score(&fp_a, "openai", "k1", 0), 0);

        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)]).unwrap();
        let handle = RouterHandle::new(RoutingSnapshot::new(policy, ModelRegistry::new()));
        assert!(format!("{handle:?}").contains("RouterHandle"));
        let router = Router::new(handle, InMemoryQuotaStore::new());
        assert!(format!("{router:?}").contains("Router"));
    }

    #[tokio::test]
    async fn free_then_paid_no_candidates_vs_paid_only_unset_cap_and_failed_paid_billing() {
        // 1. FreeThenPaid with unset cap and NO candidates at all -> NoEligibleCandidate.
        let policy_unset =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, None)]).unwrap();
        let empty_router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(
                policy_unset.clone(),
                ModelRegistry::new(),
            )),
            InMemoryQuotaStore::new(),
        );
        assert_eq!(
            empty_router
                .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async { panic!("none") })
                .await
                .expect_err("no candidates"),
            RouteError::NoEligibleCandidate
        );

        // 2. FreeThenPaid with unset cap and ONLY Tier2Paid endpoints -> BudgetCapUnset.
        let mut paid_only_reg = ModelRegistry::new();
        paid_only_reg
            .register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
        let paid_unset_router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy_unset, paid_only_reg)),
            InMemoryQuotaStore::new(),
        );
        assert_eq!(
            paid_unset_router
                .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async { panic!("unset cap") })
                .await
                .expect_err("cap unset"),
            RouteError::BudgetCapUnset
        );

        // 3. Failed paid attempt with partial prompt tokens still records actual paid spend.
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "openai",
            "paid-bill",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();
        let policy_paid =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(100_000))])
                .unwrap();
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy_paid, reg)),
            store.clone(),
        );
        let err = router
            .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async {
                UpstreamOutcome::Failed {
                    status: 400,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 1_000,
                    actual_output_tokens: 0,
                }
            })
            .await
            .expect_err("400 non-retryable");
        assert!(matches!(
            err,
            RouteError::UpstreamNonRetryable { status: 400, .. }
        ));
        let snap = store
            .budget_snapshot(TenantNamespace::try_new(TENANT_A).unwrap())
            .await
            .expect("snapshot");
        assert!(snap.spent_micro_usd > 0);
        assert_eq!(snap.reserved_micro_usd, 0);
    }

    #[tokio::test]
    async fn retry_wraps_across_candidates_and_honors_backoff_sleep() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "prov-a",
            "k1",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .unwrap();
        reg.register(make_endpoint("prov-b", "k2", CostTier::Tier1Free, None, 50))
            .unwrap();

        let mut rule = make_rule(SpendMode::StrictFree, None);
        rule.retry = RetryPolicy::try_new(3, 1, 2).unwrap();
        rule.breaker = CircuitBreakerPolicy::try_new(5, 10_000, 1).unwrap();
        let policy = CompiledPolicy::compile_rules(vec![rule]).unwrap();

        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        )
        .with_backoff_sleep(true);

        let visited = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let visited_ref = Arc::clone(&visited);
        let res = router
            .dispatch(&make_req(TENANT_A), |target| {
                let id = target.endpoint.key_id.clone();
                let attempt = target.attempt;
                let visited_ref = Arc::clone(&visited_ref);
                async move {
                    visited_ref.lock().unwrap().push(id);
                    if attempt < 3 {
                        UpstreamOutcome::Failed {
                            status: 503,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    } else {
                        UpstreamOutcome::Success {
                            value: "ok",
                            actual_prompt_tokens: 10,
                            actual_output_tokens: 5,
                        }
                    }
                }
            })
            .await
            .expect("succeeds on 3rd attempt after wrapping");

        assert_eq!(res.attempts, 3);
        assert_eq!(*visited.lock().unwrap(), vec!["k1", "k2", "k1"]);
    }

    #[derive(Clone)]
    struct InterceptingQuotaStore {
        inner: InMemoryQuotaStore,
        outcome_error: Option<kairem_storage::lua::QuotaStoreError>,
        fail_outcome_times: Arc<AtomicUsize>,
        outcome_calls: Arc<AtomicUsize>,
        recorded_lease_now_ms: Arc<std::sync::Mutex<Vec<u64>>>,
        recorded_lease_ttl_ms: Arc<std::sync::Mutex<Vec<u64>>>,
        recorded_outcome_now_ms: Arc<std::sync::Mutex<Vec<u64>>>,
        release_calls: Arc<AtomicUsize>,
    }

    impl InterceptingQuotaStore {
        fn new(
            inner: InMemoryQuotaStore,
            outcome_error: Option<kairem_storage::lua::QuotaStoreError>,
        ) -> Self {
            Self {
                inner,
                outcome_error,
                fail_outcome_times: Arc::new(AtomicUsize::new(usize::MAX)),
                outcome_calls: Arc::new(AtomicUsize::new(0)),
                recorded_lease_now_ms: Arc::new(std::sync::Mutex::new(Vec::new())),
                recorded_lease_ttl_ms: Arc::new(std::sync::Mutex::new(Vec::new())),
                recorded_outcome_now_ms: Arc::new(std::sync::Mutex::new(Vec::new())),
                release_calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn with_outcome_failures(
            inner: InMemoryQuotaStore,
            outcome_error: kairem_storage::lua::QuotaStoreError,
            fail_times: usize,
        ) -> Self {
            let store = Self::new(inner, Some(outcome_error));
            store.fail_outcome_times.store(fail_times, Ordering::SeqCst);
            store
        }
    }

    impl QuotaStore for InterceptingQuotaStore {
        async fn lease_and_reserve(
            &self,
            req: &kairem_storage::lua::LeaseRequest,
        ) -> Result<kairem_storage::lua::LeaseOutcome, kairem_storage::lua::QuotaStoreError>
        {
            self.recorded_lease_now_ms.lock().unwrap().push(req.now_ms);
            self.recorded_lease_ttl_ms
                .lock()
                .unwrap()
                .push(req.lease_ttl_ms);
            self.inner.lease_and_reserve(req).await
        }

        async fn record_outcome(
            &self,
            req: &kairem_storage::lua::OutcomeRequest,
        ) -> Result<kairem_storage::lua::OutcomeResult, kairem_storage::lua::QuotaStoreError>
        {
            let call_idx = self.outcome_calls.fetch_add(1, Ordering::SeqCst);
            self.recorded_outcome_now_ms
                .lock()
                .unwrap()
                .push(req.now_ms);
            if let Some(err) = self.outcome_error
                && call_idx < self.fail_outcome_times.load(Ordering::SeqCst)
            {
                return Err(err);
            }
            self.inner.record_outcome(req).await
        }

        async fn release_lease(
            &self,
            req: &kairem_storage::lua::ReleaseRequest,
        ) -> Result<kairem_storage::lua::ReleaseResult, kairem_storage::lua::QuotaStoreError>
        {
            self.release_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.release_lease(req).await
        }

        async fn budget_snapshot(
            &self,
            tenant: TenantNamespace,
        ) -> Result<kairem_storage::lua::BudgetSnapshot, kairem_storage::lua::QuotaStoreError>
        {
            self.inner.budget_snapshot(tenant).await
        }
    }

    #[tokio::test]
    async fn future_cancellation_mid_upstream_releases_paid_reservation_and_half_open_probe() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();

        // Cap = 2_000 (exact fit for one 1000in/500out reservation), failure_threshold = 1,
        // cooldown = 5_000ms, half_open_probes = 1 (exact fit for one half-open probe).
        let mut rule = make_rule(SpendMode::PaidOnly, Some(2_000));
        rule.retry = RetryPolicy::try_new(1, 10, 100).unwrap();
        rule.breaker = CircuitBreakerPolicy::try_new(1, 5_000, 1).unwrap();
        let policy = CompiledPolicy::compile_rules(vec![rule]).unwrap();
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        );

        // Step 1: Trip breaker with a 503 failure.
        let req1 = make_req(TENANT_A);
        let err = router
            .dispatch(&req1, |_| async {
                UpstreamOutcome::<&str>::Failed {
                    status: 503,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            })
            .await
            .expect_err("503 trips breaker");
        assert!(matches!(err, RouteError::RetriesExhausted { .. }));

        // Step 2: Advance past cooldown into half-open state, acquire lease, then cancel mid-call.
        let mut req_half_open = make_req(TENANT_A);
        req_half_open.now_ms = BASE_NOW_MS + 6_000;
        let started = Arc::new(tokio::sync::Notify::new());
        let started_inner = Arc::clone(&started);
        let router_clone = router.clone();
        let req_clone = req_half_open.clone();

        let task = tokio::spawn(async move {
            router_clone
                .dispatch(&req_clone, |_| {
                    let started_inner = Arc::clone(&started_inner);
                    async move {
                        started_inner.notify_one();
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        UpstreamOutcome::Success {
                            value: "never",
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    }
                })
                .await
        });

        let abort_handle = task.abort_handle();
        tokio::pin!(task);
        tokio::select! {
            () = started.notified() => {}
            early = &mut task => {
                panic!("half-open dispatch exited before entering upstream: {early:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                abort_handle.abort();
                panic!("timed out waiting for half-open dispatch to enter upstream");
            }
        }
        let mid_snap = store
            .budget_snapshot(tenant_ns(TENANT_A))
            .await
            .expect("mid snapshot");
        assert_eq!(mid_snap.reserved_micro_usd, 2_000);

        // Cancel in-flight request -> LeaseGuard::drop spawns release_lease.
        abort_handle.abort();
        let _ = task.await;

        // Wait briefly for the spawned Drop release_lease task to settle.
        for _ in 0..50 {
            let snap = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            if snap.reserved_micro_usd == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let after_snap = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
        assert_eq!(after_snap.reserved_micro_usd, 0);
        assert_eq!(after_snap.spent_micro_usd, 0);

        // Step 3: Next request immediately leases the half-open key and succeeds (proving BOTH
        // reserved_micro_usd AND half_open_inflight were released cleanly without tripping breaker!).
        let res = router
            .dispatch(&req_half_open, |target| {
                assert_eq!(target.reserved_micro_usd, 2_000);
                async {
                    UpstreamOutcome::Success {
                        value: "recovered-after-cancel",
                        actual_prompt_tokens: 500,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect("half-open key must be immediately leasable after cancel");
        assert_eq!(res.value, "recovered-after-cancel");
        assert_eq!(res.actual_micro_usd, 1_000);
    }

    #[tokio::test]
    async fn post_call_pricing_overflow_releases_only_pre_first_byte_failed_and_fails_closed_for_paid_dispatch()
     {
        // 1. Pre-first-byte Failed pricing overflow releases reservation & half-open probe cleanly.
        {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();

            let mut rule = make_rule(SpendMode::PaidOnly, Some(2_000));
            rule.retry = RetryPolicy::try_new(1, 10, 100).unwrap();
            rule.breaker = CircuitBreakerPolicy::try_new(1, 5_000, 1).unwrap();
            let policy = CompiledPolicy::compile_rules(vec![rule]).unwrap();
            let store = InMemoryQuotaStore::new();
            let outbox = InMemorySettlementOutbox::new();
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            )
            .with_settlement_outbox(outbox.clone());

            // Open breaker first so the overflowing call runs as a half-open probe.
            let _ = router
                .dispatch(&make_req(TENANT_A), |_| async {
                    UpstreamOutcome::<&str>::Failed {
                        status: 503,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    }
                })
                .await
                .expect_err("trip breaker");

            let mut probe_req = make_req(TENANT_A);
            probe_req.now_ms = BASE_NOW_MS + 6_000;
            let err = router
                .dispatch::<&str, _, _>(&probe_req, |_| async {
                    UpstreamOutcome::Failed {
                        status: 500,
                        first_byte_emitted: false,
                        actual_prompt_tokens: u64::MAX,
                        actual_output_tokens: u64::MAX,
                    }
                })
                .await
                .expect_err("pre-first-byte failed pricing overflow");
            assert_eq!(err, RouteError::PricingOverflow);
            assert_eq!(outbox.pending_count(tenant_ns(TENANT_A)), 0);

            // Synchronously released BEFORE returning Err(PricingOverflow).
            let snap = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.reserved_micro_usd, 0);
            assert_eq!(snap.spent_micro_usd, 0);

            // Key is immediately leasable again (half-open probe slot was also released!).
            let ok = router
                .dispatch(&probe_req, |_| async {
                    UpstreamOutcome::Success {
                        value: "ok",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                })
                .await
                .expect("must lease immediately after synchronous release");
            assert_eq!(ok.value, "ok");
        }

        // 2. Post-dispatch paid Success AND post-first-byte paid Failed pricing overflow MUST fail
        //    closed (never release_now!), enqueue conservative PendingSettlementRecord, and return
        //    RouteError::SettlementFailed with OperatorAlert::SettlementPending.
        for is_success in [true, false] {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();

            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                    .unwrap();
            let store = InMemoryQuotaStore::new();
            let outbox = InMemorySettlementOutbox::new();
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            )
            .with_settlement_outbox(outbox.clone());

            let err = router
                .dispatch(&make_req(TENANT_A), |_| async move {
                    if is_success {
                        UpstreamOutcome::Success {
                            value: "overflow",
                            actual_prompt_tokens: u64::MAX,
                            actual_output_tokens: u64::MAX,
                        }
                    } else {
                        UpstreamOutcome::Failed {
                            status: 502,
                            first_byte_emitted: true,
                            actual_prompt_tokens: u64::MAX,
                            actual_output_tokens: u64::MAX,
                        }
                    }
                })
                .await
                .expect_err("post-dispatch paid pricing overflow must fail closed");

            match err {
                RouteError::SettlementFailed { alerts } => {
                    assert_eq!(alerts.len(), 1);
                    assert!(matches!(
                        &alerts[0],
                        OperatorAlert::SettlementPending {
                            tenant,
                            provider_id,
                            key_id,
                            actual_micro_usd: 2_000,
                            ..
                        } if *tenant == tenant_ns(TENANT_A)
                            && provider_id == "openai"
                            && key_id == "paid-1"
                    ));
                }
                other => panic!("expected SettlementFailed, got {other:?}"),
            }

            // Reservation MUST remain locked (zero unintended release!).
            let locked = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(locked.reserved_micro_usd, 2_000);
            assert_eq!(locked.spent_micro_usd, 0);

            // Durable outbox holds conservative pending settlement with actual == reserved (2_000).
            let pending = outbox.list_pending(tenant_ns(TENANT_A), 16).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].reserved_micro_usd, 2_000);
            assert_eq!(pending[0].actual_micro_usd, 2_000);

            // Reconciliation settles conservative floor cleanly and unlocks reservation into spent.
            let report = reconcile_pending_settlements(&outbox, &store, BASE_NOW_MS + 1_000)
                .await
                .unwrap();
            assert_eq!(report.reconciled, 1);
            assert_eq!(report.failed, 0);
            let settled = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(settled.reserved_micro_usd, 0);
            assert_eq!(settled.spent_micro_usd, 2_000);
        }

        // 3. Post-dispatch paid cost where MAX_LUA_SAFE_INT < cost <= u64::MAX (i.e. Some(cost)
        //    outside Lua 5.1 exact integer range) MUST also route into the fail-closed overflow
        //    path: SettlementFailed + SettlementPending + durable outbox enqueue (never refunded!).
        {
            let ep = make_endpoint("openai", "paid-1", CostTier::Tier2Paid, None, 100);
            let over_lua_tokens = kairem_storage::lua::MAX_LUA_SAFE_INT + 1;
            assert_eq!(
                ep.pricing.worst_case_micro_usd(over_lua_tokens, 0),
                Some(over_lua_tokens),
                "test inputs must exercise Some(cost) > MAX_LUA_SAFE_INT rather than None"
            );

            let mut reg = ModelRegistry::new();
            reg.register(ep).unwrap();
            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                    .unwrap();
            let store = InMemoryQuotaStore::new();
            let outbox = InMemorySettlementOutbox::new();
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            )
            .with_settlement_outbox(outbox.clone());

            let err = router
                .dispatch(&make_req(TENANT_A), |_| async move {
                    UpstreamOutcome::Success {
                        value: "over-lua-safe-int",
                        actual_prompt_tokens: over_lua_tokens,
                        actual_output_tokens: 0,
                    }
                })
                .await
                .expect_err("cost > MAX_LUA_SAFE_INT must fail closed with SettlementFailed");

            match err {
                RouteError::SettlementFailed { alerts } => {
                    assert_eq!(alerts.len(), 1);
                    assert!(matches!(
                        &alerts[0],
                        OperatorAlert::SettlementPending {
                            tenant,
                            provider_id,
                            key_id,
                            actual_micro_usd: 2_000,
                            ..
                        } if *tenant == tenant_ns(TENANT_A)
                            && provider_id == "openai"
                            && key_id == "paid-1"
                    ));
                }
                other => panic!("expected RouteError::SettlementFailed, got {other:?}"),
            }

            let locked = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(locked.reserved_micro_usd, 2_000);
            assert_eq!(locked.spent_micro_usd, 0);

            let pending = outbox.list_pending(tenant_ns(TENANT_A), 16).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].actual_micro_usd, 2_000);
            assert_eq!(
                pending[0].actual_tokens,
                kairem_storage::lua::MAX_LUA_SAFE_INT
            );

            let report = reconcile_pending_settlements(&outbox, &store, BASE_NOW_MS + 1_000)
                .await
                .unwrap();
            assert_eq!(report.reconciled, 1);
            assert_eq!(report.failed, 0);
            let settled = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(settled.reserved_micro_usd, 0);
            assert_eq!(settled.spent_micro_usd, 2_000);
        }
    }

    #[derive(Clone)]
    struct CommitThenFailOnceStore {
        inner: InMemoryQuotaStore,
        failed_once: Arc<std::sync::atomic::AtomicBool>,
        outcome_calls: Arc<AtomicUsize>,
    }

    impl CommitThenFailOnceStore {
        fn new(inner: InMemoryQuotaStore) -> Self {
            Self {
                inner,
                failed_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                outcome_calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl QuotaStore for CommitThenFailOnceStore {
        async fn lease_and_reserve(
            &self,
            req: &kairem_storage::lua::LeaseRequest,
        ) -> Result<kairem_storage::lua::LeaseOutcome, kairem_storage::lua::QuotaStoreError>
        {
            self.inner.lease_and_reserve(req).await
        }

        async fn record_outcome(
            &self,
            req: &kairem_storage::lua::OutcomeRequest,
        ) -> Result<kairem_storage::lua::OutcomeResult, kairem_storage::lua::QuotaStoreError>
        {
            self.outcome_calls.fetch_add(1, Ordering::SeqCst);
            let committed = self.inner.record_outcome(req).await?;
            if !self.failed_once.swap(true, Ordering::SeqCst) {
                return Err(kairem_storage::lua::QuotaStoreError::StoreUnavailable);
            }
            Ok(committed)
        }

        async fn release_lease(
            &self,
            req: &kairem_storage::lua::ReleaseRequest,
        ) -> Result<kairem_storage::lua::ReleaseResult, kairem_storage::lua::QuotaStoreError>
        {
            self.inner.release_lease(req).await
        }

        async fn budget_snapshot(
            &self,
            tenant: TenantNamespace,
        ) -> Result<kairem_storage::lua::BudgetSnapshot, kairem_storage::lua::QuotaStoreError>
        {
            self.inner.budget_snapshot(tenant).await
        }
    }

    #[tokio::test]
    async fn commit_then_fail_once_retry_preserves_refund_alerts_and_single_charge() {
        // Case 1: Partial refund preserved across commit-then-disconnect retry, charged once.
        {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(5_000))])
                    .unwrap();
            let inner = InMemoryQuotaStore::new();
            let store = CommitThenFailOnceStore::new(inner.clone());
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            );

            let res = router
                .dispatch(&make_req(TENANT_A), |_| async {
                    UpstreamOutcome::Success {
                        value: "partial-refund-ok",
                        actual_prompt_tokens: 500,
                        actual_output_tokens: 250,
                    }
                })
                .await
                .expect("retry succeeds and preserves refund");
            assert_eq!(store.outcome_calls.load(Ordering::SeqCst), 2);
            assert_eq!(res.reserved_micro_usd, 2_000);
            assert_eq!(res.actual_micro_usd, 1_000);
            assert_eq!(res.refunded_micro_usd, 1_000);
            assert!(res.alerts.is_empty());

            let snap = inner.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.spent_micro_usd, 1_000);
            assert_eq!(snap.reserved_micro_usd, 0);
        }

        // Case 2: BudgetCapExceeded alert preserved across commit-then-disconnect retry, charged once.
        {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                    .unwrap();
            let inner = InMemoryQuotaStore::new();
            let store = CommitThenFailOnceStore::new(inner.clone());
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            );

            let res = router
                .dispatch(&make_req(TENANT_A), |_| async {
                    UpstreamOutcome::Success {
                        value: "over-cap-retry-ok",
                        actual_prompt_tokens: 2_000,
                        actual_output_tokens: 1_000,
                    }
                })
                .await
                .expect("retry preserves BudgetCapExceeded alert");
            assert_eq!(store.outcome_calls.load(Ordering::SeqCst), 2);
            assert_eq!(res.actual_micro_usd, 4_000);
            assert_eq!(res.refunded_micro_usd, 0);
            assert_eq!(
                res.alerts,
                vec![OperatorAlert::BudgetCapExceeded {
                    tenant: tenant_ns(TENANT_A),
                    spent_micro_usd: 4_000,
                    cap_micro_usd: 2_000,
                }]
            );

            let snap = inner.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.spent_micro_usd, 4_000);
            assert_eq!(snap.reserved_micro_usd, 0);
        }

        // Case 3: KeyDisabled + BudgetCapExceeded alerts preserved on paid 401 failure retry.
        {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-auth",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                    .unwrap();
            let inner = InMemoryQuotaStore::new();
            let store = CommitThenFailOnceStore::new(inner.clone());
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            );

            let err = router
                .dispatch::<&str, _, _>(&make_req(TENANT_A), |_| async {
                    UpstreamOutcome::Failed {
                        status: 401,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 2_500,
                        actual_output_tokens: 0,
                    }
                })
                .await
                .expect_err("401 non-retryable with preserved alerts");
            assert_eq!(store.outcome_calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                err,
                RouteError::UpstreamNonRetryable {
                    status: 401,
                    alerts: vec![
                        OperatorAlert::KeyDisabled {
                            tenant: tenant_ns(TENANT_A),
                            provider_id: "openai".to_owned(),
                            key_id: "paid-auth".to_owned(),
                            status: 401,
                        },
                        OperatorAlert::BudgetCapExceeded {
                            tenant: tenant_ns(TENANT_A),
                            spent_micro_usd: 2_500,
                            cap_micro_usd: 2_000,
                        },
                    ],
                }
            );

            let snap = inner.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.spent_micro_usd, 2_500);
            assert_eq!(snap.reserved_micro_usd, 0);
        }
    }

    #[tokio::test]
    async fn record_outcome_error_releases_zero_spend_and_fails_closed_for_paid_spend() {
        // 1. Zero-spend outcomes (both Tier 1 Free Success and 0-token Failed) release cleanly.
        for is_free_success in [true, false] {
            let mut reg = ModelRegistry::new();
            let (tier, mode, cap) = if is_free_success {
                (CostTier::Tier1Free, SpendMode::StrictFree, None)
            } else {
                (CostTier::Tier2Paid, SpendMode::PaidOnly, Some(2_000))
            };
            reg.register(make_endpoint("openai", "k1", tier, None, 100))
                .unwrap();
            let policy = CompiledPolicy::compile_rules(vec![make_rule(mode, cap)]).unwrap();
            let inner = InMemoryQuotaStore::new();
            let store = InterceptingQuotaStore::new(
                inner.clone(),
                Some(kairem_storage::lua::QuotaStoreError::StoreUnavailable),
            );
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            );

            let err = router
                .dispatch(&make_req(TENANT_A), |_| async move {
                    if is_free_success {
                        UpstreamOutcome::Success {
                            value: "ok",
                            actual_prompt_tokens: 500,
                            actual_output_tokens: 250,
                        }
                    } else {
                        UpstreamOutcome::Failed {
                            status: 503,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    }
                })
                .await
                .expect_err("record_outcome error must propagate");
            assert_eq!(err, RouteError::BudgetStoreUnavailable);
            assert_eq!(store.outcome_calls.load(Ordering::SeqCst), 1);
            assert_eq!(store.release_calls.load(Ordering::SeqCst), 1);

            let snap = inner.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.reserved_micro_usd, 0);
            assert_eq!(snap.spent_micro_usd, 0);
        }

        // 2. Paid spend (>0) with transient record_outcome failure recovers on 1st idempotent retry!
        {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-retry",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                    .unwrap();
            let inner = InMemoryQuotaStore::new();
            let store = InterceptingQuotaStore::with_outcome_failures(
                inner.clone(),
                kairem_storage::lua::QuotaStoreError::StoreUnavailable,
                1,
            );
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            );

            let res = router
                .dispatch(&make_req(TENANT_A), |_| async {
                    UpstreamOutcome::Success {
                        value: "recovered-settlement",
                        actual_prompt_tokens: 500,
                        actual_output_tokens: 250,
                    }
                })
                .await
                .expect("idempotent retry settles paid outcome cleanly");
            assert_eq!(res.value, "recovered-settlement");
            assert_eq!(res.actual_micro_usd, 1_000);
            assert_eq!(res.refunded_micro_usd, 1_000);
            assert_eq!(store.outcome_calls.load(Ordering::SeqCst), 2);
            assert_eq!(store.release_calls.load(Ordering::SeqCst), 0);

            let snap = inner.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.reserved_micro_usd, 0);
            assert_eq!(snap.spent_micro_usd, 1_000);
        }

        // 3. Paid spend (>0) where retry ALSO fails keeps reservation locked fail-closed (no spend
        //    leakage!) and emits OperatorAlert::SettlementPending in RouteError::SettlementFailed.
        for is_success in [true, false] {
            let mut reg = ModelRegistry::new();
            reg.register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
            let policy =
                CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                    .unwrap();
            let inner = InMemoryQuotaStore::new();
            let store = InterceptingQuotaStore::new(
                inner.clone(),
                Some(kairem_storage::lua::QuotaStoreError::StoreUnavailable),
            );
            let router = Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            );

            let err = router
                .dispatch(&make_req(TENANT_A), |_| async move {
                    if is_success {
                        UpstreamOutcome::Success {
                            value: "ok",
                            actual_prompt_tokens: 500,
                            actual_output_tokens: 250,
                        }
                    } else {
                        UpstreamOutcome::Failed {
                            status: 503,
                            first_byte_emitted: true,
                            actual_prompt_tokens: 500,
                            actual_output_tokens: 250,
                        }
                    }
                })
                .await
                .expect_err("persistent paid settlement error must fail closed");

            assert_eq!(store.outcome_calls.load(Ordering::SeqCst), 2);
            assert_eq!(store.release_calls.load(Ordering::SeqCst), 0);
            match err {
                RouteError::SettlementFailed { alerts } => {
                    assert_eq!(alerts.len(), 1);
                    match &alerts[0] {
                        OperatorAlert::SettlementPending {
                            tenant,
                            provider_id,
                            key_id,
                            lease_id,
                            actual_micro_usd,
                        } => {
                            assert_eq!(*tenant, tenant_ns(TENANT_A));
                            assert_eq!(provider_id, "openai");
                            assert_eq!(key_id, "paid-1");
                            assert!(!lease_id.is_empty());
                            assert_eq!(*actual_micro_usd, 1_000);
                        }
                        other => panic!("expected SettlementPending alert, got {other:?}"),
                    }
                }
                other => panic!("expected SettlementFailed, got {other:?}"),
            }

            // Reservation MUST stay locked at 2_000 so subsequent paid calls cannot double-spend!
            let snap = inner.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
            assert_eq!(snap.reserved_micro_usd, 2_000);
            assert_eq!(snap.spent_micro_usd, 0);
        }
    }

    #[tokio::test]
    async fn actual_spend_over_cap_emits_budget_cap_exceeded_alert_and_blocks_next_request() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();

        // Cap = 2_000 micro-USD. Request estimates 1000 in + 500 out = 2_000 (fits cap),
        // but upstream actually bills 2_000 in + 1_000 out = 4_000 > 2_000!
        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                .unwrap();
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg.clone())),
            store.clone(),
        );

        let res = router
            .dispatch(&make_req(TENANT_A), |_| async {
                UpstreamOutcome::Success {
                    value: "over-cap-ok",
                    actual_prompt_tokens: 2_000,
                    actual_output_tokens: 1_000,
                }
            })
            .await
            .expect("first call returns response with over-cap alert");
        assert_eq!(res.actual_micro_usd, 4_000);
        assert_eq!(res.refunded_micro_usd, 0);
        assert_eq!(
            res.alerts,
            vec![OperatorAlert::BudgetCapExceeded {
                tenant: tenant_ns(TENANT_A),
                spent_micro_usd: 4_000,
                cap_micro_usd: 2_000,
            }]
        );

        // Next paid request is immediately refused with BudgetExceeded!
        let err = router
            .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async {
                panic!("must not dispatch after actual spend exceeded cap")
            })
            .await
            .expect_err("subsequent paid call blocked");
        assert_eq!(err, RouteError::BudgetExceeded);

        // Also verify Failed path emits BudgetCapExceeded AND preserves alert when retry hits BudgetExceeded!
        let mut rule_fail = make_rule(SpendMode::PaidOnly, Some(2_000));
        rule_fail.retry = RetryPolicy::try_new(3, 10, 50).unwrap();
        let policy_fail = CompiledPolicy::compile_rules(vec![rule_fail]).unwrap();
        let router_fail = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy_fail, reg)),
            InMemoryQuotaStore::new(),
        );
        let err_fail = router_fail
            .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async {
                UpstreamOutcome::Failed {
                    status: 503,
                    first_byte_emitted: false,
                    actual_prompt_tokens: 2_000,
                    actual_output_tokens: 1_000,
                }
            })
            .await
            .expect_err("retry after over-cap failure preserves BudgetCapExceeded alert");
        assert_eq!(
            err_fail,
            RouteError::RetriesExhausted {
                last_status: 503,
                attempts: 1,
                alerts: vec![OperatorAlert::BudgetCapExceeded {
                    tenant: tenant_ns(TENANT_A),
                    spent_micro_usd: 4_000,
                    cap_micro_usd: 2_000,
                }],
            }
        );
    }

    #[tokio::test]
    async fn free_then_paid_error_precedence_preserves_retries_exhausted_and_distinguishes_no_paid_pool()
     {
        // Case 1: FreeThenPaid without cap, both free and paid endpoints exist.
        // Free endpoint fails with 429 then 503 (tripping breaker -> cooldown), leaving no leasable
        // candidates. Must return RetriesExhausted (preserving last_status=503), NOT BudgetCapUnset!
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "groq",
            "free-1",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .unwrap();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();

        let mut rule = make_rule(SpendMode::FreeThenPaid, None);
        rule.retry = RetryPolicy::try_new(4, 10, 50).unwrap();
        rule.breaker = CircuitBreakerPolicy::try_new(2, 10_000, 1).unwrap();
        let policy = CompiledPolicy::compile_rules(vec![rule.clone()]).unwrap();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        );

        let err = router
            .dispatch(&make_req(TENANT_A), |target| {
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
            .expect_err("must report RetriesExhausted, not BudgetCapUnset");
        assert_eq!(
            err,
            RouteError::RetriesExhausted {
                last_status: 503,
                attempts: 2,
                alerts: Vec::new(),
            }
        );

        // Next call while free-1 is in cooldown (attempt=0, no last_status) WITH paid fallback present
        // and no cap -> BudgetCapUnset.
        let mut req_cool = make_req(TENANT_A);
        req_cool.now_ms = BASE_NOW_MS + 1_000;
        let err_cap = router
            .dispatch::<(), _, _>(&req_cool, |_| async { panic!("must not dispatch") })
            .await
            .expect_err("unconfigured paid fallback");
        assert_eq!(err_cap, RouteError::BudgetCapUnset);

        // Case 2: FreeThenPaid without cap, ONLY free endpoint exists (NO paid endpoints in registry).
        // When free-1 is rate-limited (attempt=0), must return NoEligibleCandidate, NOT BudgetCapUnset!
        let mut free_only_reg = ModelRegistry::new();
        let mut free_ep = make_endpoint("groq", "free-only", CostTier::Tier1Free, None, 100);
        free_ep.quota.rpm = 1;
        free_only_reg.register(free_ep).unwrap();
        let policy_free_only = CompiledPolicy::compile_rules(vec![rule]).unwrap();
        let router_free_only = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy_free_only, free_only_reg)),
            InMemoryQuotaStore::new(),
        );

        router_free_only
            .dispatch(&make_req(TENANT_A), |_| async {
                UpstreamOutcome::Success {
                    value: "ok",
                    actual_prompt_tokens: 10,
                    actual_output_tokens: 10,
                }
            })
            .await
            .expect("first call uses 1 RPM");
        let err_no_paid = router_free_only
            .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async { panic!("rate limited") })
            .await
            .expect_err("no paid fallback exists -> NoEligibleCandidate");
        assert_eq!(err_no_paid, RouteError::NoEligibleCandidate);
    }

    #[tokio::test]
    async fn map_store_error_buckets_and_checked_token_addition_overflow() {
        use kairem_storage::lua::QuotaStoreError;
        use kairem_storage::redis::KeyError;

        // Verify all 7 QuotaStoreError variants map to the exact expected RouteError bucket.
        assert_eq!(
            executor::map_store_error(QuotaStoreError::PermissionDenied),
            RouteError::BudgetStoreUnavailable
        );
        assert_eq!(
            executor::map_store_error(QuotaStoreError::StoreUnavailable),
            RouteError::BudgetStoreUnavailable
        );
        assert_eq!(
            executor::map_store_error(QuotaStoreError::ProtocolError),
            RouteError::BudgetStoreUnavailable
        );
        assert_eq!(
            executor::map_store_error(QuotaStoreError::CrossTenantKey),
            RouteError::BudgetStoreUnavailable
        );
        assert_eq!(
            executor::map_store_error(QuotaStoreError::DuplicateLease),
            RouteError::BudgetStoreUnavailable
        );
        assert_eq!(
            executor::map_store_error(QuotaStoreError::InvalidInput("bad input")),
            RouteError::InvalidRequest
        );
        assert_eq!(
            executor::map_store_error(QuotaStoreError::InvalidKey(KeyError::NilTenantId)),
            RouteError::InvalidQuotaKey
        );

        // Checked token addition overflow must fail closed with RouteError::InvalidRequest (HTTP 400).
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "groq",
            "free-1",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .unwrap();
        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)]).unwrap();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        );

        let mut overflow_req = make_req(TENANT_A);
        overflow_req.estimated_prompt_tokens = u64::MAX;
        overflow_req.max_output_tokens = 1;
        let err = router
            .dispatch::<(), _, _>(&overflow_req, |_| async {
                panic!("token overflow must fail before dispatch")
            })
            .await
            .expect_err("checked_add overflow returns InvalidRequest");
        assert_eq!(err, RouteError::InvalidRequest);
    }

    #[tokio::test]
    async fn router_new_default_uses_real_wall_clock_and_real_backoff_sleep() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint("alpha", "k1", CostTier::Tier1Free, None, 200))
            .unwrap();
        reg.register(make_endpoint("beta", "k2", CostTier::Tier1Free, None, 100))
            .unwrap();

        let mut rule = make_rule(SpendMode::StrictFree, None);
        rule.retry = RetryPolicy::try_new(2, 40, 40).unwrap();
        let expected_delay_ms = rule.retry.backoff_ms(1, 42);
        assert!(expected_delay_ms >= 20, "delay must be measurable");

        let policy = CompiledPolicy::compile_rules(vec![rule]).unwrap();
        let store = InterceptingQuotaStore::new(InMemoryQuotaStore::new(), None);
        // Default production constructor: real wall-clock + real backoff sleep!
        let router = Router::new(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        );

        // Pass an intentionally bogus historical timestamp in req.now_ms to prove Router::new ignores it.
        let mut req = make_req(TENANT_A);
        req.now_ms = 123_456;

        let before_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let started = std::time::Instant::now();

        let res = router
            .dispatch(&req, |target| {
                let attempt = target.attempt;
                async move {
                    if attempt == 1 {
                        UpstreamOutcome::Failed {
                            status: 503,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    } else {
                        UpstreamOutcome::Success {
                            value: "real-clock-ok",
                            actual_prompt_tokens: 10,
                            actual_output_tokens: 10,
                        }
                    }
                }
            })
            .await
            .expect("retry succeeds on attempt 2");

        let elapsed = started.elapsed();
        let after_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        assert_eq!(res.attempts, 2);
        assert_eq!(res.value, "real-clock-ok");
        assert!(
            elapsed >= std::time::Duration::from_millis(expected_delay_ms),
            "Router::new must sleep at least {expected_delay_ms}ms, got {elapsed:?}"
        );

        let lease_ts = store.recorded_lease_now_ms.lock().unwrap().clone();
        let outcome_ts = store.recorded_outcome_now_ms.lock().unwrap().clone();
        assert_eq!(lease_ts.len(), 2);
        assert_eq!(outcome_ts.len(), 2);
        for ts in lease_ts.iter().chain(outcome_ts.iter()) {
            assert!(
                *ts >= before_ms && *ts <= after_ms,
                "timestamp {ts} must be real wall-clock within [{before_ms}, {after_ms}], never fabricated"
            );
        }
        assert!(lease_ts[1] >= lease_ts[0]);
        // Normal settlement disarms LeaseGuard: release_lease must NOT be called.
        assert_eq!(store.release_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn max_request_timeout_enforces_lease_ttl_invariant_and_aborts_hung_upstreams() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint("alpha", "k1", CostTier::Tier1Free, None, 200))
            .unwrap();
        reg.register(make_endpoint("beta", "k2", CostTier::Tier1Free, None, 100))
            .unwrap();

        let mut rule = make_rule(SpendMode::StrictFree, None);
        rule.retry = RetryPolicy::try_new(2, 1, 5).unwrap();
        let policy = CompiledPolicy::compile_rules(vec![rule]).unwrap();
        let store = InterceptingQuotaStore::new(InMemoryQuotaStore::new(), None);
        let handle = RouterHandle::new(RoutingSnapshot::new(policy, reg));

        // Default timeout, clamping 0 -> 1, and fail-closed rejection when timeout + margin overflows u64.
        let default_router = Router::with_virtual_clock(handle.clone(), store.clone());
        assert_eq!(
            default_router.max_request_timeout_ms(),
            DEFAULT_MAX_REQUEST_TIMEOUT_MS
        );
        let clamped_router = default_router.clone().with_max_request_timeout_ms(0);
        assert_eq!(clamped_router.max_request_timeout_ms(), 1);
        let overflow_router = default_router.with_max_request_timeout_ms(u64::MAX);
        assert_eq!(
            overflow_router
                .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async {
                    panic!("overflowing timeout must fail closed before leasing or dispatch")
                })
                .await
                .expect_err("overflowing lease_ttl_ms must fail closed"),
            RouteError::InvalidRequest
        );

        // 1. Pre-first-byte hang aborts at 25ms as retryable 504 and succeeds on attempt 2.
        let router =
            Router::with_virtual_clock(handle, store.clone()).with_max_request_timeout_ms(25);
        assert_eq!(router.max_request_timeout_ms(), 25);

        let res = router
            .dispatch(&make_req(TENANT_A), |target| {
                assert!(!target.was_first_byte_emitted());
                let attempt = target.attempt;
                async move {
                    if attempt == 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    UpstreamOutcome::Success {
                        value: "recovered-from-timeout",
                        actual_prompt_tokens: 10,
                        actual_output_tokens: 5,
                    }
                }
            })
            .await
            .expect("pre-first-byte timeout retries and succeeds");
        assert_eq!(res.attempts, 2);
        assert_eq!(res.value, "recovered-from-timeout");

        // Verify lease_ttl_ms strictly exceeds max_request_timeout_ms by DEFAULT_LEASE_TTL_MARGIN_MS!
        let ttls = store.recorded_lease_ttl_ms.lock().unwrap().clone();
        assert_eq!(ttls.len(), 2);
        assert!(
            ttls.iter()
                .all(|&ttl| ttl == 25 + DEFAULT_LEASE_TTL_MARGIN_MS)
        );

        // 2. Post-first-byte hang aborts at 25ms as UpstreamFailedAfterFirstByte { status: 504 } (zero retry!).
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let err = router
            .dispatch::<&str, _, _>(&make_req(TENANT_A), |target| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                target.mark_first_byte_emitted();
                assert!(target.was_first_byte_emitted());
                assert_eq!(target, target.clone());
                async {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    UpstreamOutcome::Success {
                        value: "never",
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    }
                }
            })
            .await
            .expect_err("post-first-byte timeout must not retry");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            err,
            RouteError::UpstreamFailedAfterFirstByte {
                status: 504,
                alerts: Vec::new(),
            }
        );
    }

    #[tokio::test]
    async fn post_first_byte_paid_timeout_and_zero_token_failure_charge_conservative_reservation() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();

        let mut rule = make_rule(SpendMode::PaidOnly, Some(10_000));
        rule.retry = RetryPolicy::try_new(3, 1, 5).unwrap();
        let policy = CompiledPolicy::compile_rules(vec![rule]).unwrap();
        let store = InMemoryQuotaStore::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        )
        .with_max_request_timeout_ms(25);

        // 1. Tier 2 Paid 504 timeout AFTER mark_first_byte_emitted():
        //    - MUST NOT retry (UpstreamFailedAfterFirstByte { status: 504 })
        //    - MUST conservatively charge reserved_micro_usd (2_000), NOT refund to 0!
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let err_timeout = router
            .dispatch::<&str, _, _>(&make_req(TENANT_A), |target| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                assert_eq!(target.reserved_micro_usd, 2_000);
                target.mark_first_byte_emitted();
                async {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    UpstreamOutcome::Success {
                        value: "never",
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    }
                }
            })
            .await
            .expect_err("post-first-byte paid 504 timeout must not retry");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            err_timeout,
            RouteError::UpstreamFailedAfterFirstByte {
                status: 504,
                alerts: Vec::new(),
            }
        );

        let snap_after_timeout = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
        assert_eq!(snap_after_timeout.spent_micro_usd, 2_000);
        assert_eq!(snap_after_timeout.reserved_micro_usd, 0);

        // 2. Tier 2 Paid mid-stream failure reporting 0 tokens after first byte ALSO charges
        //    conservative reserved_micro_usd (2_000) instead of refunding to 0!
        let mut req2 = make_req(TENANT_A);
        req2.now_ms = BASE_NOW_MS + 60_000;
        let err_reset = router
            .dispatch::<&str, _, _>(&req2, |_| async {
                UpstreamOutcome::Failed {
                    status: 502,
                    first_byte_emitted: true,
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                }
            })
            .await
            .expect_err("mid-stream reset after first byte must not retry");
        assert_eq!(
            err_reset,
            RouteError::UpstreamFailedAfterFirstByte {
                status: 502,
                alerts: Vec::new(),
            }
        );

        let snap_after_reset = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
        assert_eq!(snap_after_reset.spent_micro_usd, 4_000);
        assert_eq!(snap_after_reset.reserved_micro_usd, 0);
    }

    #[tokio::test]
    async fn post_first_byte_paid_cancel_retains_reservation_while_free_cancel_releases() {
        // 1. Paid request cancelled AFTER mark_first_byte_emitted() MUST NOT release reservation!
        let mut paid_reg = ModelRegistry::new();
        paid_reg
            .register(make_endpoint(
                "openai",
                "paid-1",
                CostTier::Tier2Paid,
                None,
                100,
            ))
            .unwrap();
        let paid_policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(2_000))])
                .unwrap();
        let paid_inner = InMemoryQuotaStore::new();
        let paid_store = InterceptingQuotaStore::new(paid_inner.clone(), None);
        let paid_router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(paid_policy, paid_reg)),
            paid_store.clone(),
        );

        let emitted = Arc::new(tokio::sync::Notify::new());
        let emitted_inner = Arc::clone(&emitted);
        let router_clone = paid_router.clone();
        let req_clone = make_req(TENANT_A);

        let task = tokio::spawn(async move {
            router_clone
                .dispatch(&req_clone, |target| {
                    target.mark_first_byte_emitted();
                    let emitted_inner = Arc::clone(&emitted_inner);
                    async move {
                        emitted_inner.notify_one();
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        UpstreamOutcome::Success {
                            value: "never",
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    }
                })
                .await
        });

        let abort_handle = task.abort_handle();
        tokio::pin!(task);
        tokio::select! {
            () = emitted.notified() => {}
            early = &mut task => {
                panic!("paid dispatch exited early: {early:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                abort_handle.abort();
                panic!("timed out waiting for paid dispatch to emit first byte");
            }
        }

        abort_handle.abort();
        let _ = task.await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        assert_eq!(paid_store.release_calls.load(Ordering::SeqCst), 0);
        let snap = paid_inner
            .budget_snapshot(tenant_ns(TENANT_A))
            .await
            .unwrap();
        assert_eq!(snap.reserved_micro_usd, 2_000);
        assert_eq!(snap.spent_micro_usd, 0);

        // 2. Free-tier request cancelled AFTER mark_first_byte_emitted() STILL releases cleanly!
        let mut free_reg = ModelRegistry::new();
        free_reg
            .register(make_endpoint(
                "groq",
                "free-1",
                CostTier::Tier1Free,
                None,
                100,
            ))
            .unwrap();
        let free_policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)]).unwrap();
        let free_store = InterceptingQuotaStore::new(InMemoryQuotaStore::new(), None);
        let free_router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(free_policy, free_reg)),
            free_store.clone(),
        );

        let free_emitted = Arc::new(tokio::sync::Notify::new());
        let free_emitted_inner = Arc::clone(&free_emitted);
        let free_router_clone = free_router.clone();
        let free_req_clone = make_req(TENANT_A);

        let free_task = tokio::spawn(async move {
            free_router_clone
                .dispatch(&free_req_clone, |target| {
                    target.mark_first_byte_emitted();
                    let free_emitted_inner = Arc::clone(&free_emitted_inner);
                    async move {
                        free_emitted_inner.notify_one();
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        UpstreamOutcome::Success {
                            value: "never",
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        }
                    }
                })
                .await
        });

        let free_abort = free_task.abort_handle();
        tokio::pin!(free_task);
        tokio::select! {
            () = free_emitted.notified() => {}
            early = &mut free_task => {
                panic!("free dispatch exited early: {early:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                free_abort.abort();
                panic!("timed out waiting for free dispatch to emit first byte");
            }
        }

        free_abort.abort();
        let _ = free_task.await;

        for _ in 0..50 {
            if free_store.release_calls.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert_eq!(free_store.release_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ordered_candidates_deterministic_tie_break_between_shared_and_byok() {
        let rule = make_rule(SpendMode::FreeThenPaid, Some(1_000_000));
        let shared = make_endpoint("openai", "same-key", CostTier::Tier2Paid, None, 100);
        let byok = make_endpoint(
            "openai",
            "same-key",
            CostTier::Tier2Paid,
            Some(TENANT_A),
            100,
        );

        let key = PrefixAffinityKey::new([0x22; 32]);
        let fp = prefix_fingerprint(&key, TENANT_A, b"same-prefix");

        for pair in [[shared.clone(), byok.clone()], [byok, shared]] {
            let mut reg = ModelRegistry::new();
            for ep in pair {
                reg.register(ep).expect("register distinct owner");
            }

            let ordered_no_fp = ordered_candidates(
                &rule,
                &reg,
                TENANT_A,
                &RequiredCapabilities::default(),
                None,
            )
            .expect("ordered without fp");
            let owners_no_fp: Vec<Option<[u8; 16]>> =
                ordered_no_fp.iter().map(|ep| ep.tenant_owner).collect();
            assert_eq!(owners_no_fp, vec![None, Some(TENANT_A)]);

            let ordered_with_fp = ordered_candidates(
                &rule,
                &reg,
                TENANT_A,
                &RequiredCapabilities::default(),
                Some(&fp),
            )
            .expect("ordered with fp");
            let owners_with_fp: Vec<Option<[u8; 16]>> =
                ordered_with_fp.iter().map(|ep| ep.tenant_owner).collect();
            assert_eq!(owners_with_fp, vec![None, Some(TENANT_A)]);
        }
    }

    #[tokio::test]
    async fn unavailable_outbox_emits_alert_fails_closed_for_paid_and_preserves_free_tier() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "groq",
            "free-1",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .unwrap();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();

        let policy_paid =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(10_000))])
                .unwrap();
        let policy_mixed =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, Some(10_000))])
                .unwrap();
        let handle = RouterHandle::new(RoutingSnapshot::new(policy_paid.clone(), reg.clone()));
        let store = InMemoryQuotaStore::new();
        let outbox = InMemorySettlementOutbox::new();
        let router = Router::with_virtual_clock(handle.clone(), store.clone())
            .with_settlement_outbox(outbox.clone());

        assert!(!router.is_outbox_degraded());
        assert_eq!(router.check_outbox_health().await, Ok(()));

        // 1. Outbox is unavailable when Redis fails during paid settlement:
        //    MUST NOT swallow enqueue error — emits OutboxUnavailable, returns
        //    RouteError::SettlementOutboxUnavailable, and trips outbox_degraded!
        outbox.set_unavailable(true);
        let store_for_cb = store.clone();
        let err = router
            .dispatch(&make_req(TENANT_A), |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
                store_for_cb.set_unavailable(true);
                async {
                    UpstreamOutcome::Success {
                        value: "paid-response",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect_err("unavailable outbox during failed settlement must fail closed");

        match err {
            RouteError::SettlementOutboxUnavailable { ref alerts } => {
                assert_eq!(alerts.len(), 1);
                assert!(matches!(
                    &alerts[0],
                    OperatorAlert::OutboxUnavailable {
                        tenant,
                        provider_id,
                        key_id,
                        actual_micro_usd: 1_500,
                        ..
                    } if *tenant == tenant_ns(TENANT_A)
                        && provider_id == "openai"
                        && key_id == "paid-1"
                ));
                assert!(alerts[0].to_string().contains("outbox unavailable"));
            }
            other => panic!("expected SettlementOutboxUnavailable, got {other:?}"),
        }
        assert!(err.to_string().contains("outbox unavailable"));
        assert!(router.is_outbox_degraded());
        assert!(format!("{router:?}").contains("outbox_degraded: true"));

        // 2. Even after Redis recovers, subsequent Tier2Paid requests MUST fail closed
        //    immediately without leasing while outbox_degraded is true!
        store.set_unavailable(false);
        let blocked_paid = router
            .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async {
                panic!("Tier2Paid must never be leased while outbox_degraded is true");
            })
            .await
            .expect_err("paid routing must fail closed while outbox is degraded");
        assert_eq!(
            blocked_paid,
            RouteError::SettlementOutboxUnavailable { alerts: Vec::new() }
        );

        // 3. Tier1Free requests remain completely unaffected while outbox is degraded!
        handle.swap(RoutingSnapshot::new(policy_mixed, reg.clone()));
        let free_ok = router
            .dispatch(&make_req(TENANT_A), |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier1Free);
                async {
                    UpstreamOutcome::Success {
                        value: "free-still-works",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                }
            })
            .await
            .expect("Tier1Free must stay unaffected when outbox is degraded");
        assert_eq!(free_ok.cost_tier, CostTier::Tier1Free);
        assert_eq!(free_ok.value, "free-still-works");

        // 4. Health check & reconcile fail while outbox is still unavailable (keeping latch tripped).
        assert!(router.check_outbox_health().await.is_err());
        assert!(router.reconcile_outbox(BASE_NOW_MS + 1_000).await.is_err());
        assert!(router.is_outbox_degraded());

        // 5. Once outbox recovers, check_outbox_health / reconcile_outbox clears outbox_degraded
        //    and Tier2Paid resumes!
        outbox.set_unavailable(false);
        assert_eq!(router.check_outbox_health().await, Ok(()));
        assert!(!router.is_outbox_degraded());

        handle.swap(RoutingSnapshot::new(policy_paid, reg));
        let paid_ok = router
            .dispatch(&make_req(TENANT_A), |target| {
                assert_eq!(target.endpoint.cost_tier, CostTier::Tier2Paid);
                async {
                    UpstreamOutcome::Success {
                        value: "paid-recovered",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect("Tier2Paid resumes after outbox recovery");
        assert_eq!(paid_ok.value, "paid-recovered");

        // 6. Post-dispatch paid PricingOverflow (both Success and post-first-byte Failed) also
        //    propagates OutboxUnavailable, buffers in spill queue, and trips outbox_degraded!
        for (idx, is_success) in [true, false].into_iter().enumerate() {
            router.clear_outbox_degraded();
            outbox.set_unavailable(true);
            let mut ov_req = make_req(TENANT_A);
            ov_req.now_ms = BASE_NOW_MS + ((idx as u64) + 1) * 120_000;
            let ov_err = router
                .dispatch(&ov_req, |_| async move {
                    if is_success {
                        UpstreamOutcome::Success {
                            value: "overflow",
                            actual_prompt_tokens: u64::MAX,
                            actual_output_tokens: u64::MAX,
                        }
                    } else {
                        UpstreamOutcome::Failed {
                            status: 502,
                            first_byte_emitted: true,
                            actual_prompt_tokens: u64::MAX,
                            actual_output_tokens: u64::MAX,
                        }
                    }
                })
                .await
                .expect_err("post-dispatch overflow with unavailable outbox must fail closed");
            assert!(matches!(
                ov_err,
                RouteError::SettlementOutboxUnavailable { ref alerts }
                    if matches!(alerts.first(), Some(OperatorAlert::OutboxUnavailable { actual_micro_usd: 2_000, .. }))
            ));
            assert!(router.is_outbox_degraded());
            assert_eq!(router.outbox_spill_len(), 1);
            outbox.set_unavailable(false);
            let report = router
                .reconcile_outbox(ov_req.now_ms + 2_000)
                .await
                .expect("reconcile clears degraded latch");
            assert!(report.reconciled >= 1);
            assert_eq!(report.failed, 0);
            assert_eq!(router.outbox_spill_len(), 0);
            assert!(!router.is_outbox_degraded());
        }
    }

    #[tokio::test]
    async fn outbox_spill_queue_and_reconcile_failed_guard_protect_paid_spend() {
        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();
        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(10_000))])
                .unwrap();
        let store = InMemoryQuotaStore::new();
        let outbox = InMemorySettlementOutbox::new();
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        )
        .with_settlement_outbox(outbox.clone());

        // 1. Paid dispatch succeeds upstream, then BOTH Redis and outbox are unavailable:
        //    failed record MUST be buffered in outbox_spill and trip degraded state!
        outbox.set_unavailable(true);
        let store_for_cb = store.clone();
        let err = router
            .dispatch(&make_req(TENANT_A), |_| {
                store_for_cb.set_unavailable(true);
                async {
                    UpstreamOutcome::Success {
                        value: "paid-spilled",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect_err("must fail closed with SettlementOutboxUnavailable");
        assert!(matches!(
            err,
            RouteError::SettlementOutboxUnavailable { .. }
        ));
        assert!(router.is_outbox_degraded());
        assert_eq!(router.outbox_spill_len(), 1);
        assert_eq!(outbox.pending_count(tenant_ns(TENANT_A)), 0);

        // 2. While outbox is still down, reconcile_outbox fails and preserves spill record intact!
        assert!(router.reconcile_outbox(BASE_NOW_MS + 500).await.is_err());
        assert_eq!(router.outbox_spill_len(), 1);
        assert!(router.is_outbox_degraded());

        // 3. Outbox recovers while Redis is STILL unavailable:
        //    reconcile_outbox flushes spill into durable outbox, attempts reconciliation against
        //    Redis (report.failed == 1), and MUST KEEP outbox_degraded == true because report.failed > 0!
        outbox.set_unavailable(false);
        let partial = router
            .reconcile_outbox(BASE_NOW_MS + 1_000)
            .await
            .expect("outbox recovered so reconcile runs");
        assert_eq!(partial.attempted, 1);
        assert_eq!(partial.reconciled, 0);
        assert_eq!(partial.failed, 1);
        assert_eq!(router.outbox_spill_len(), 0);
        assert_eq!(outbox.pending_count(tenant_ns(TENANT_A)), 1);
        assert!(
            router.is_outbox_degraded(),
            "report.failed > 0 MUST keep outbox_degraded true"
        );

        // Tier2Paid remains blocked while degraded!
        let still_blocked = router
            .dispatch::<(), _, _>(&make_req(TENANT_A), |_| async {
                panic!("Tier2Paid must remain blocked when report.failed > 0 kept degraded latch");
            })
            .await
            .expect_err("still blocked");
        assert_eq!(
            still_blocked,
            RouteError::SettlementOutboxUnavailable { alerts: Vec::new() }
        );

        // 4. Redis recovers -> reconcile_outbox reconciles the spilled record cleanly, clears
        //    degraded latch via epoch CAS, records exact 1_500 spent, and unlocks Tier2Paid!
        store.set_unavailable(false);
        let ok_report = router
            .reconcile_outbox(BASE_NOW_MS + 2_000)
            .await
            .expect("reconcile succeeds once both stores are healthy");
        assert_eq!(ok_report.attempted, 1);
        assert_eq!(ok_report.reconciled, 1);
        assert_eq!(ok_report.failed, 0);
        assert!(!router.is_outbox_degraded());
        assert_eq!(outbox.pending_count(tenant_ns(TENANT_A)), 0);

        let snap = store.budget_snapshot(tenant_ns(TENANT_A)).await.unwrap();
        assert_eq!(snap.spent_micro_usd, 1_500);
        assert_eq!(snap.reserved_micro_usd, 0);

        // Subsequent Tier2Paid succeeds now that spill is flushed & reconciled!
        let paid_ok = router
            .dispatch(&make_req(TENANT_A), |_| async {
                UpstreamOutcome::Success {
                    value: "paid-unlocked",
                    actual_prompt_tokens: 1_000,
                    actual_output_tokens: 250,
                }
            })
            .await
            .expect("Tier2Paid resumes after full recovery");
        assert_eq!(paid_ok.value, "paid-unlocked");
    }

    #[tokio::test]
    async fn concurrent_outbox_failure_epoch_prevents_stale_recovery_from_clearing_degraded() {
        use kairem_storage::outbox::{BoxFuture, PendingSettlementRecord, SettlementOutboxError};

        struct RacingOutbox {
            inner: InMemorySettlementOutbox,
            pause_health: Arc<std::sync::atomic::AtomicBool>,
            health_entered: Arc<tokio::sync::Notify>,
            health_release: Arc<tokio::sync::Notify>,
        }

        impl SettlementOutbox for RacingOutbox {
            fn enqueue_pending<'a>(
                &'a self,
                record: PendingSettlementRecord,
            ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
                self.inner.enqueue_pending(record)
            }

            fn list_pending<'a>(
                &'a self,
                tenant: TenantNamespace,
                limit: usize,
            ) -> BoxFuture<'a, Result<Vec<PendingSettlementRecord>, SettlementOutboxError>>
            {
                self.inner.list_pending(tenant, limit)
            }

            fn mark_reconciled<'a>(
                &'a self,
                tenant: TenantNamespace,
                lease_id: &'a str,
            ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
                self.inner.mark_reconciled(tenant, lease_id)
            }

            fn list_tenants_with_pending<'a>(
                &'a self,
                limit: usize,
            ) -> BoxFuture<'a, Result<Vec<TenantNamespace>, SettlementOutboxError>> {
                self.inner.list_tenants_with_pending(limit)
            }

            fn health_check<'a>(&'a self) -> BoxFuture<'a, Result<(), SettlementOutboxError>> {
                Box::pin(async move {
                    if self.pause_health.swap(false, Ordering::AcqRel) {
                        self.health_entered.notify_one();
                        self.health_release.notified().await;
                    }
                    self.inner.health_check().await
                })
            }
        }

        let mut reg = ModelRegistry::new();
        reg.register(make_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
            100,
        ))
        .unwrap();
        let policy =
            CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(20_000))])
                .unwrap();
        let store = InMemoryQuotaStore::new();
        let inner_outbox = InMemorySettlementOutbox::new();
        let pause_health = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let health_entered = Arc::new(tokio::sync::Notify::new());
        let health_release = Arc::new(tokio::sync::Notify::new());

        let racing_outbox = Arc::new(RacingOutbox {
            inner: inner_outbox.clone(),
            pause_health: Arc::clone(&pause_health),
            health_entered: Arc::clone(&health_entered),
            health_release: Arc::clone(&health_release),
        });
        let router = Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            store.clone(),
        )
        .with_settlement_outbox(Arc::clone(&racing_outbox));

        // 1. Trigger initial outbox failure (epoch 1) via failed settlement.
        inner_outbox.set_unavailable(true);
        let store_cb = store.clone();
        let _ = router
            .dispatch(&make_req(TENANT_A), |_| {
                store_cb.set_unavailable(true);
                async {
                    UpstreamOutcome::Success {
                        value: "fail-1",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 250,
                    }
                }
            })
            .await
            .expect_err("initial outbox failure");
        assert!(router.is_outbox_degraded());

        // 2. Recover stores and start reconcile_outbox (which snapshots epoch 1), pausing right
        //    inside its final health_check() before the epoch CAS!
        inner_outbox.set_unavailable(false);
        store.set_unavailable(false);
        pause_health.store(true, Ordering::Release);

        let router_reconcile = router.clone();
        let reconcile_task =
            tokio::spawn(
                async move { router_reconcile.reconcile_outbox(BASE_NOW_MS + 1_000).await },
            );

        health_entered.notified().await;

        // 3. While the stale recovery is paused inside health_check(), a NEW concurrent outbox
        //    failure occurs (bumping epoch 1 -> epoch 2)!
        inner_outbox.set_unavailable(true);
        assert!(router.check_outbox_health().await.is_err());

        // Restore inner_outbox so the paused health_check returns Ok(()), attempting its stale CAS!
        inner_outbox.set_unavailable(false);
        health_release.notify_one();

        let report = reconcile_task
            .await
            .expect("join reconcile task")
            .expect("reconcile completed");
        assert_eq!(report.reconciled, 1);

        // Stale epoch-1 CAS MUST NOT have cleared epoch-2 degraded state!
        assert!(
            router.is_outbox_degraded(),
            "stale recovery observing epoch 1 MUST NOT clear newer failure epoch 2"
        );

        // A fresh recovery pass observing epoch 2 clears degraded cleanly.
        let clean = router
            .reconcile_outbox(BASE_NOW_MS + 2_000)
            .await
            .expect("fresh reconcile succeeds");
        assert_eq!(clean.failed, 0);
        assert!(!router.is_outbox_degraded());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use kairem_profiles::{HardBudgetCap, SpendMode};
    use kairem_registry::CostTier;

    use crate::{can_retry, is_tier_allowed, lease_ttl_for_timeout_ms, reconcile_budget};

    fn any_spend_mode() -> SpendMode {
        match kani::any::<u8>() % 3 {
            0 => SpendMode::StrictFree,
            1 => SpendMode::FreeThenPaid,
            _ => SpendMode::PaidOnly,
        }
    }

    fn any_cost_tier() -> CostTier {
        if kani::any::<bool>() {
            CostTier::Tier1Free
        } else {
            CostTier::Tier2Paid
        }
    }

    fn any_opt_cap() -> Option<HardBudgetCap> {
        if kani::any::<bool>() {
            let v: u64 = kani::any();
            kani::assume(v > 0);
            Some(HardBudgetCap::try_new(v).expect("positive cap"))
        } else {
            None
        }
    }

    #[kani::proof]
    fn prove_strict_free_never_allows_paid_tier() {
        let cap = any_opt_cap();
        assert!(!is_tier_allowed(
            SpendMode::StrictFree,
            CostTier::Tier2Paid,
            cap
        ));
        assert!(is_tier_allowed(
            SpendMode::StrictFree,
            CostTier::Tier1Free,
            cap
        ));
    }

    #[kani::proof]
    fn prove_paid_modes_fail_closed_without_cap() {
        let mode = any_spend_mode();
        let tier = any_cost_tier();

        // Without a budget cap, Tier2Paid is never allowed in any spend mode,
        // and PaidOnly allows no tier at all.
        assert!(!is_tier_allowed(mode, CostTier::Tier2Paid, None));
        assert!(!is_tier_allowed(SpendMode::PaidOnly, tier, None));

        // With a positive budget cap, PaidOnly allows strictly Tier2Paid,
        // and FreeThenPaid allows both tiers.
        let cap_val: u64 = kani::any();
        kani::assume(cap_val > 0);
        let cap = Some(HardBudgetCap::try_new(cap_val).expect("positive cap"));
        assert!(is_tier_allowed(
            SpendMode::FreeThenPaid,
            CostTier::Tier1Free,
            cap
        ));
        assert!(is_tier_allowed(
            SpendMode::FreeThenPaid,
            CostTier::Tier2Paid,
            cap
        ));
        assert!(!is_tier_allowed(
            SpendMode::PaidOnly,
            CostTier::Tier1Free,
            cap
        ));
        assert!(is_tier_allowed(
            SpendMode::PaidOnly,
            CostTier::Tier2Paid,
            cap
        ));
    }

    #[kani::proof]
    fn prove_retry_guard_enforces_i09() {
        let first_byte_emitted: bool = kani::any();
        let attempt: u8 = kani::any();
        let max_attempts: u8 = kani::any();
        let status: u16 = kani::any();

        let allowed = can_retry(first_byte_emitted, attempt, max_attempts, status);

        if first_byte_emitted {
            assert!(!allowed);
        }
        if attempt >= max_attempts {
            assert!(!allowed);
        }
        if (400..=499).contains(&status) && status != 408 && status != 429 {
            assert!(!allowed);
        }
        if allowed {
            assert!(!first_byte_emitted);
            assert!(attempt < max_attempts);
            assert!(status == 408 || status == 429 || (500..=599).contains(&status));
        }
    }

    #[kani::proof]
    fn prove_budget_reconciliation_never_underflows() {
        let current_reserved: u64 = kani::any();
        let spent: u64 = kani::any();
        let lease_reserved: u64 = kani::any();
        let actual_cost: u64 = kani::any();
        let budget_cap: Option<u64> = if kani::any::<bool>() {
            Some(kani::any::<u64>())
        } else {
            None
        };

        let (new_reserved, new_spent, refunded, over_cap) = reconcile_budget(
            current_reserved,
            spent,
            lease_reserved,
            actual_cost,
            budget_cap,
        );

        let release = if current_reserved < lease_reserved {
            current_reserved
        } else {
            lease_reserved
        };

        assert!(new_reserved <= current_reserved);
        assert!(new_spent >= spent);
        assert!(refunded <= release);
        assert!(refunded <= lease_reserved);

        if current_reserved >= lease_reserved {
            assert_eq!(new_reserved, current_reserved - lease_reserved);
        } else {
            assert_eq!(new_reserved, 0);
        }

        if actual_cost <= release {
            assert_eq!(actual_cost + refunded, release);
        } else {
            assert_eq!(refunded, 0);
        }

        match budget_cap {
            Some(cap) => assert_eq!(over_cap, new_spent > cap),
            None => assert!(!over_cap),
        }
    }

    #[kani::proof]
    fn prove_lease_ttl_strictly_exceeds_max_request_timeout() {
        let timeout: u64 = kani::any();
        let margin: u64 = kani::any();

        match lease_ttl_for_timeout_ms(timeout, margin) {
            Some(ttl) => {
                assert!(ttl > timeout);
                assert!(ttl >= margin);
                assert!(timeout > 0);
                assert!(margin > 0);
            }
            None => {
                assert!(timeout == 0 || margin == 0 || timeout.checked_add(margin).is_none());
            }
        }
    }
}
