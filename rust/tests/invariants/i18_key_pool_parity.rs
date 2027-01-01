//! Invariant I-18: Cross-tenant BYOK key pool isolation, full capability parity matrix,
//! deterministic tie-breaking, 85% pre-emptive rotation across RPM/TPM/RPD, tenant-keyed
//! prefix affinity (`I-01`/`I-03`), and concurrent wait-free `ArcSwap` hot reload.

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
    PrefixAffinityKey, Router, RouterHandle, RoutingSnapshot, UpstreamOutcome, ordered_candidates,
    prefix_fingerprint,
};
use kairem_security::auth::{ActiveKey, Authenticator};
use kairem_security::{Uuid, Zeroizing};
use kairem_storage::lua::InMemoryQuotaStore;

const TOKEN_A: &str = "krm_live_i18_tenant_a_token";
const TOKEN_B: &str = "krm_live_i18_tenant_b_token";
const BASE_NOW_MS: u64 = 1_700_000_000_000;

fn tenant_a() -> Uuid {
    Uuid::from_u128(0x1818_000A)
}

fn tenant_b() -> Uuid {
    Uuid::from_u128(0x1818_000B)
}

fn build_auth() -> Authenticator {
    let pepper = Zeroizing::new([0x38u8; 32]);
    let seeder = Authenticator::new(pepper.clone(), []).expect("seeder");
    let key_a = ActiveKey::new(
        seeder.digest(TOKEN_A.as_bytes()),
        tenant_a(),
        Uuid::from_u128(1),
    )
    .expect("key A");
    let key_b = ActiveKey::new(
        seeder.digest(TOKEN_B.as_bytes()),
        tenant_b(),
        Uuid::from_u128(2),
    )
    .expect("key B");
    Authenticator::new(pepper, [key_a, key_b]).expect("authenticator")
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
                input_micro_usd_per_1k: 500,
                output_micro_usd_per_1k: 1_000,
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
        name: "i18-rule".to_owned(),
        canonical_model: "gpt-4o".to_owned(),
        priority: 1,
        spend_mode,
        hard_budget_cap: cap.map(|v| HardBudgetCap::try_new(v).expect("valid cap")),
        retry: RetryPolicy::try_new(3, 10, 100).expect("retry"),
        breaker: CircuitBreakerPolicy::try_new(3, 5_000, 1).expect("breaker"),
        preferred_providers: Vec::new(),
    }
}

#[tokio::test]
async fn cross_tenant_byok_isolation_ignores_spoofed_headers() {
    let auth = build_auth();
    let mut reg = ModelRegistry::new();

    // Only Tenant B owns a private BYOK endpoint; Tenant A has none and no shared pool exists.
    reg.register(make_endpoint(
        "anthropic",
        "tenant-b-private-byok",
        CostTier::Tier2Paid,
        Some(tenant_b().into_bytes()),
        100,
    ))
    .expect("byok-b");

    let policy =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(1_000_000))])
            .expect("policy");
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        ),
        PrefixAffinityKey::new([0x81; 32]),
    );

    // Tenant A sends spoofed `x-tenant-id` header and query param claiming Tenant B.
    let spoofed_a = Request::builder()
        .uri(format!("/v1/chat/completions?tenant_id={}", tenant_b()))
        .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
        .header("x-tenant-id", tenant_b().to_string())
        .body(())
        .expect("req");

    let input = GatewayRoutingInput {
        canonical_model: "gpt-4o".to_owned(),
        required: RequiredCapabilities::default(),
        estimated_prompt_tokens: 500,
        max_output_tokens: 200,
        normalized_prefix: None,
        now_ms: BASE_NOW_MS,
        jitter_seed: 1,
    };

    let err = gw
        .dispatch_http::<(), (), _, _>(&auth, &spoofed_a, &input, |_, _| async {
            panic!("Tenant A must NEVER dispatch Tenant B's private BYOK key");
        })
        .await
        .expect_err("Tenant A sees zero candidates");
    assert_eq!(err, GatewayRouteError::NoEligibleCandidate);
    assert_eq!(err.status_code(), 503);

    // Genuine Tenant B credential routes to Tenant B's private BYOK key.
    let genuine_b = Request::builder()
        .uri("/v1/chat/completions")
        .header("x-api-key", TOKEN_B)
        .body(())
        .expect("req");

    let res_b = gw
        .dispatch_http(&auth, &genuine_b, &input, |target, _| {
            assert_eq!(target.endpoint.key_id, "tenant-b-private-byok");
            assert_eq!(target.endpoint.tenant_owner, Some(tenant_b().into_bytes()));
            async {
                UpstreamOutcome::Success {
                    value: "b-ok",
                    actual_prompt_tokens: 100,
                    actual_output_tokens: 50,
                }
            }
        })
        .await
        .expect("Tenant B uses its own BYOK key");
    assert_eq!(res_b.key_id, "tenant-b-private-byok");
}

#[tokio::test]
async fn full_capability_parity_matrix_filters_and_rejects_incompatible_endpoints() {
    let auth = build_auth();
    let mut reg = ModelRegistry::new();

    // Base endpoint: no tools, no vision, no structured_json, 32k context.
    let mut ep_basic = make_endpoint("basic", "k-basic", CostTier::Tier1Free, None, 400);
    ep_basic.capabilities = Capabilities {
        tools: false,
        vision: false,
        structured_json: false,
        max_context_tokens: 32_000,
    };

    // Tools-only endpoint: tools=true, 64k context.
    let mut ep_tools = make_endpoint("tools-prov", "k-tools", CostTier::Tier1Free, None, 300);
    ep_tools.capabilities = Capabilities {
        tools: true,
        vision: false,
        structured_json: false,
        max_context_tokens: 64_000,
    };

    // Vision + JSON endpoint: vision=true, structured_json=true, 128k context.
    let mut ep_vision = make_endpoint("vision-prov", "k-vision", CostTier::Tier1Free, None, 200);
    ep_vision.capabilities = Capabilities {
        tools: false,
        vision: true,
        structured_json: true,
        max_context_tokens: 128_000,
    };

    // Full-featured endpoint: all capabilities + 256k context.
    let mut ep_full = make_endpoint("full-prov", "k-full", CostTier::Tier1Free, None, 100);
    ep_full.capabilities = Capabilities {
        tools: true,
        vision: true,
        structured_json: true,
        max_context_tokens: 256_000,
    };

    for ep in [ep_basic, ep_tools, ep_vision, ep_full] {
        reg.register(ep).expect("register");
    }

    let policy = CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)])
        .expect("policy");
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        ),
        PrefixAffinityKey::new([0x82; 32]),
    );
    let http_req = Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
        .body(())
        .expect("req");

    let matrix = [
        (
            RequiredCapabilities {
                tools: false,
                vision: false,
                structured_json: false,
                min_context_tokens: 16_000,
            },
            Some("basic"),
        ),
        (
            RequiredCapabilities {
                tools: true,
                vision: false,
                structured_json: false,
                min_context_tokens: 64_000,
            },
            Some("tools-prov"),
        ),
        (
            RequiredCapabilities {
                tools: false,
                vision: true,
                structured_json: true,
                min_context_tokens: 128_000,
            },
            Some("vision-prov"),
        ),
        (
            RequiredCapabilities {
                tools: true,
                vision: true,
                structured_json: true,
                min_context_tokens: 200_000,
            },
            Some("full-prov"),
        ),
        (
            RequiredCapabilities {
                tools: true,
                vision: true,
                structured_json: true,
                min_context_tokens: 512_000,
            },
            None,
        ),
    ];

    for (idx, (required, expected_provider)) in matrix.into_iter().enumerate() {
        let input = GatewayRoutingInput {
            canonical_model: "gpt-4o".to_owned(),
            required,
            estimated_prompt_tokens: 100,
            max_output_tokens: 100,
            normalized_prefix: None,
            now_ms: BASE_NOW_MS + (idx as u64),
            jitter_seed: 18,
        };

        match expected_provider {
            Some(expected) => {
                let res = gw
                    .dispatch_http(&auth, &http_req, &input, |target, _| {
                        assert!(target.endpoint.capabilities.satisfies(&required));
                        async {
                            UpstreamOutcome::Success {
                                value: "ok",
                                actual_prompt_tokens: 10,
                                actual_output_tokens: 10,
                            }
                        }
                    })
                    .await
                    .expect("matching capability endpoint must succeed");
                assert_eq!(res.provider_id, expected);
            }
            None => {
                let err = gw
                    .dispatch_http::<(), (), _, _>(&auth, &http_req, &input, |_, _| async {
                        panic!("incompatible endpoints must never be dispatched");
                    })
                    .await
                    .expect_err("unsatisfied capability must fail closed");
                assert_eq!(err, GatewayRouteError::NoEligibleCandidate);
                assert_eq!(err.status_code(), 503);
            }
        }
    }
}

#[test]
fn deterministic_tie_breaking_is_invariant_across_shuffled_registrations() {
    let mut rule = make_rule(SpendMode::FreeThenPaid, Some(500_000));
    rule.preferred_providers = vec!["groq".to_owned(), "openai".to_owned()];

    let endpoints = [
        make_endpoint("openai", "paid-b", CostTier::Tier2Paid, None, 100),
        make_endpoint("groq", "free-2", CostTier::Tier1Free, None, 100),
        make_endpoint("groq", "free-1", CostTier::Tier1Free, None, 100),
        make_endpoint("mistral", "free-hi", CostTier::Tier1Free, None, 500),
        make_endpoint("openai", "paid-a", CostTier::Tier2Paid, None, 100),
        make_endpoint("groq", "free-top", CostTier::Tier1Free, None, 200),
    ];

    let permutations = [
        [0, 1, 2, 3, 4, 5],
        [5, 4, 3, 2, 1, 0],
        [2, 5, 0, 4, 1, 3],
        [3, 1, 4, 0, 5, 2],
    ];

    let expected_no_fp = vec![
        ("groq", "free-top"),
        ("groq", "free-1"),
        ("groq", "free-2"),
        ("mistral", "free-hi"),
        ("openai", "paid-a"),
        ("openai", "paid-b"),
    ];

    let tenant_bytes = tenant_a().into_bytes();
    let affinity_key = PrefixAffinityKey::new([0x83; 32]);
    let fp = prefix_fingerprint(&affinity_key, tenant_bytes, b"system:shared prompt prefix");
    let mut baseline_fp: Option<Vec<(String, String)>> = None;

    for perm in permutations {
        let mut reg = ModelRegistry::new();
        for idx in perm {
            reg.register(endpoints[idx].clone()).expect("register");
        }

        let ordered = ordered_candidates(
            &rule,
            &reg,
            tenant_bytes,
            &RequiredCapabilities::default(),
            None,
        )
        .expect("ordered");
        let pairs: Vec<(&str, &str)> = ordered
            .iter()
            .map(|e| (e.provider_id.as_str(), e.key_id.as_str()))
            .collect();
        assert_eq!(pairs, expected_no_fp);

        let ordered_fp = ordered_candidates(
            &rule,
            &reg,
            tenant_bytes,
            &RequiredCapabilities::default(),
            Some(&fp),
        )
        .expect("ordered with fp");
        let fp_pairs: Vec<(String, String)> = ordered_fp
            .iter()
            .map(|e| (e.provider_id.clone(), e.key_id.clone()))
            .collect();
        if let Some(ref expected) = baseline_fp {
            assert_eq!(expected, &fp_pairs);
        } else {
            baseline_fp = Some(fp_pairs);
        }
    }
}

#[tokio::test]
async fn preemptive_85_percent_rotation_across_rpm_tpm_and_rpd_windows() {
    let auth = build_auth();
    let http_req = Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
        .body(())
        .expect("req");

    for axis in ["rpm", "tpm", "rpd"] {
        let mut reg = ModelRegistry::new();
        let mut primary = make_endpoint("primary", "k1", CostTier::Tier1Free, None, 200);
        let backup = make_endpoint("backup", "k2", CostTier::Tier1Free, None, 100);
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

        let policy = CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)])
            .expect("policy");
        let gw = GatewayRouter::new(
            Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                InMemoryQuotaStore::new(),
            ),
            PrefixAffinityKey::new([0x84; 32]),
        );

        // Drive primary to 90% (>= 85% preemption threshold, < 100% hard limit).
        let warmup = match axis {
            "rpm" | "rpd" => 9,
            "tpm" => 6,
            _ => unreachable!(),
        };

        for i in 0..warmup {
            let input = GatewayRoutingInput {
                canonical_model: "gpt-4o".to_owned(),
                required: RequiredCapabilities::default(),
                estimated_prompt_tokens: 1_000,
                max_output_tokens: 500,
                normalized_prefix: None,
                now_ms: BASE_NOW_MS + i,
                jitter_seed: i,
            };
            let res = gw
                .dispatch_http(&auth, &http_req, &input, |_, _| async {
                    UpstreamOutcome::Success {
                        value: "warm",
                        actual_prompt_tokens: 1_000,
                        actual_output_tokens: 500,
                    }
                })
                .await
                .expect("warmup succeeds on primary");
            assert_eq!(res.provider_id, "primary", "axis={axis} step={i}");
        }

        let rotated_input = GatewayRoutingInput {
            canonical_model: "gpt-4o".to_owned(),
            required: RequiredCapabilities::default(),
            estimated_prompt_tokens: 1_000,
            max_output_tokens: 500,
            normalized_prefix: None,
            now_ms: BASE_NOW_MS + 100,
            jitter_seed: 100,
        };
        let rotated = gw
            .dispatch_http(&auth, &http_req, &rotated_input, |_, _| async {
                UpstreamOutcome::Success {
                    value: "rotated",
                    actual_prompt_tokens: 1_000,
                    actual_output_tokens: 500,
                }
            })
            .await
            .expect("85% preemptive rotation succeeds");
        assert_eq!(
            rotated.provider_id, "backup",
            "axis={axis} must pre-emptively rotate to backup at >= 85%"
        );
    }
}

#[tokio::test]
async fn tenant_keyed_prefix_affinity_isolates_tenants_and_routes_consistently() {
    let key = PrefixAffinityKey::new([0x85; 32]);
    let prefix = b"system:you are an exact deterministic assistant";

    // Identical prefix hashes differently for Tenant A vs Tenant B (I-01/I-03).
    let fp_a = prefix_fingerprint(&key, tenant_a().into_bytes(), prefix);
    let fp_b = prefix_fingerprint(&key, tenant_b().into_bytes(), prefix);
    assert_ne!(fp_a, fp_b);
    assert_eq!(
        fp_a,
        prefix_fingerprint(&key, tenant_a().into_bytes(), prefix)
    );

    // Build a multi-key pool and verify repeated requests with the same prefix route consistently
    // to the exact same endpoint for Tenant A via GatewayRouter::dispatch_http.
    let mut reg = ModelRegistry::new();
    for idx in 0..8 {
        reg.register(make_endpoint(
            &format!("prov-{idx}"),
            &format!("k-{idx}"),
            CostTier::Tier1Free,
            None,
            100,
        ))
        .expect("register");
    }

    let policy = CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)])
        .expect("policy");
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg)),
            InMemoryQuotaStore::new(),
        ),
        key,
    );
    let auth = build_auth();
    let http_req = Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
        .body(())
        .expect("req");

    let mut sticky_provider: Option<String> = None;
    for i in 0..5 {
        let input = GatewayRoutingInput {
            canonical_model: "gpt-4o".to_owned(),
            required: RequiredCapabilities::default(),
            estimated_prompt_tokens: 100,
            max_output_tokens: 50,
            normalized_prefix: Some(prefix),
            now_ms: BASE_NOW_MS + i,
            jitter_seed: i,
        };
        let res = gw
            .dispatch_http(&auth, &http_req, &input, |_, _| async {
                UpstreamOutcome::Success {
                    value: "sticky",
                    actual_prompt_tokens: 10,
                    actual_output_tokens: 10,
                }
            })
            .await
            .expect("prefix-affinity dispatch succeeds");
        if let Some(ref prev) = sticky_provider {
            assert_eq!(prev, &res.provider_id, "prefix affinity must be consistent");
        } else {
            sticky_provider = Some(res.provider_id);
        }
    }
}

#[test]
fn arc_swap_concurrent_wait_free_hot_reload_preserves_atomic_snapshot_consistency() {
    let mut reg_v1 = ModelRegistry::new();
    reg_v1
        .register(make_endpoint(
            "pool-v1",
            "k1",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .expect("v1");
    let mut reg_v2 = ModelRegistry::new();
    reg_v2
        .register(make_endpoint(
            "pool-v2",
            "k2",
            CostTier::Tier1Free,
            None,
            100,
        ))
        .expect("v2");

    let pol_v1 = CompiledPolicy::compile_rules(vec![make_rule(SpendMode::StrictFree, None)])
        .expect("pol_v1");
    let pol_v2 =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::FreeThenPaid, Some(50_000))])
            .expect("pol_v2");

    let snap_v1 = RoutingSnapshot::new(pol_v1, reg_v1);
    let snap_v2 = RoutingSnapshot::new(pol_v2, reg_v2);
    let handle = RouterHandle::new(snap_v1.clone());

    let mut threads = Vec::with_capacity(5);
    for _ in 0..4 {
        let h = handle.clone();
        threads.push(std::thread::spawn(move || {
            for _ in 0..1_000 {
                let s = h.load();
                let rule = s.policy.rule_for("gpt-4o").expect("rule exists");
                let ep = &s.registry.endpoints()[0];
                // Atomic policy + registry consistency: never observe torn v1/v2 state.
                if rule.spend_mode == SpendMode::StrictFree {
                    assert_eq!(ep.provider_id, "pool-v1");
                } else {
                    assert_eq!(ep.provider_id, "pool-v2");
                }
            }
        }));
    }

    let writer = handle.clone();
    threads.push(std::thread::spawn(move || {
        for i in 0..300 {
            if i % 2 == 0 {
                writer.swap(snap_v2.clone());
            } else {
                writer.swap(snap_v1.clone());
            }
        }
    }));

    for t in threads {
        t.join().expect("thread finished cleanly");
    }
}

#[tokio::test]
async fn multi_tenant_byok_same_key_id_labels_coexist_isolated_and_deterministic() {
    let auth = build_auth();
    let mut byok_a = make_endpoint(
        "openai",
        "default",
        CostTier::Tier2Paid,
        Some(tenant_a().into_bytes()),
        100,
    );
    byok_a.upstream_model = "openai/gpt-4o-tenant-a".to_owned();

    let mut byok_b = make_endpoint(
        "openai",
        "default",
        CostTier::Tier2Paid,
        Some(tenant_b().into_bytes()),
        100,
    );
    byok_b.upstream_model = "openai/gpt-4o-tenant-b".to_owned();

    let shared = make_endpoint("openai", "default", CostTier::Tier1Free, None, 100);

    // Deterministic across shuffled insertions.
    let mut reg_ab = ModelRegistry::new();
    reg_ab.register(byok_a.clone()).expect("byok_a");
    reg_ab.register(byok_b.clone()).expect("byok_b");
    reg_ab.register(shared.clone()).expect("shared");

    let mut reg_ba = ModelRegistry::new();
    reg_ba.register(shared).expect("shared");
    reg_ba.register(byok_b).expect("byok_b");
    reg_ba.register(byok_a).expect("byok_a");

    assert_eq!(reg_ab, reg_ba);

    let req_caps = RequiredCapabilities::default();
    let a_owners: Vec<Option<[u8; 16]>> = reg_ab
        .candidates("gpt-4o", tenant_a().into_bytes(), &req_caps)
        .into_iter()
        .map(|ep| ep.tenant_owner)
        .collect();
    assert_eq!(a_owners, vec![None, Some(tenant_a().into_bytes())]);

    let b_owners: Vec<Option<[u8; 16]>> = reg_ab
        .candidates("gpt-4o", tenant_b().into_bytes(), &req_caps)
        .into_iter()
        .map(|ep| ep.tenant_owner)
        .collect();
    assert_eq!(b_owners, vec![None, Some(tenant_b().into_bytes())]);

    // PaidOnly routing dispatches each tenant exclusively to its own ("openai", "default") BYOK key.
    let policy =
        CompiledPolicy::compile_rules(vec![make_rule(SpendMode::PaidOnly, Some(1_000_000))])
            .expect("policy");
    let gw = GatewayRouter::new(
        Router::with_virtual_clock(
            RouterHandle::new(RoutingSnapshot::new(policy, reg_ab)),
            InMemoryQuotaStore::new(),
        ),
        PrefixAffinityKey::new([0x86; 32]),
    );

    let input = GatewayRoutingInput {
        canonical_model: "gpt-4o".to_owned(),
        required: req_caps,
        estimated_prompt_tokens: 100,
        max_output_tokens: 100,
        normalized_prefix: None,
        now_ms: BASE_NOW_MS,
        jitter_seed: 7,
    };

    let req_a = Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {TOKEN_A}"))
        .body(())
        .expect("req a");
    let res_a = gw
        .dispatch_http(&auth, &req_a, &input, |target, _| {
            assert_eq!(target.endpoint.tenant_owner, Some(tenant_a().into_bytes()));
            assert_eq!(target.endpoint.upstream_model, "openai/gpt-4o-tenant-a");
            async {
                UpstreamOutcome::Success {
                    value: "a-ok",
                    actual_prompt_tokens: 10,
                    actual_output_tokens: 10,
                }
            }
        })
        .await
        .expect("Tenant A dispatches own BYOK key");
    assert_eq!(res_a.key_id, "default");

    let req_b = Request::builder()
        .uri("/v1/chat/completions")
        .header(AUTHORIZATION, format!("Bearer {TOKEN_B}"))
        .body(())
        .expect("req b");
    let res_b = gw
        .dispatch_http(&auth, &req_b, &input, |target, _| {
            assert_eq!(target.endpoint.tenant_owner, Some(tenant_b().into_bytes()));
            assert_eq!(target.endpoint.upstream_model, "openai/gpt-4o-tenant-b");
            async {
                UpstreamOutcome::Success {
                    value: "b-ok",
                    actual_prompt_tokens: 10,
                    actual_output_tokens: 10,
                }
            }
        })
        .await
        .expect("Tenant B dispatches own BYOK key");
    assert_eq!(res_b.key_id, "default");
}
