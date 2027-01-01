//! Capability-aware, pricing-aware, BYOK-isolated model endpoint registry.

#![forbid(unsafe_code)]

mod error;
mod registry;
mod types;

pub use error::RegistryError;
pub use registry::ModelRegistry;
pub use types::{
    Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, RequiredCapabilities,
};

#[cfg(test)]
mod tests {
    use kairem_ir::Dialect;

    use super::*;

    const TENANT_A: [u8; 16] = [0xAA; 16];
    const TENANT_B: [u8; 16] = [0xBB; 16];
    const NIL_TENANT: [u8; 16] = [0u8; 16];

    fn sample_endpoint(
        provider: &str,
        key: &str,
        model: &str,
        tenant_owner: Option<[u8; 16]>,
    ) -> ModelEndpoint {
        ModelEndpoint {
            provider_id: provider.to_owned(),
            key_id: key.to_owned(),
            canonical_model: model.to_owned(),
            upstream_model: format!("{provider}/{model}"),
            dialect: Dialect::OpenAi,
            cost_tier: if tenant_owner.is_some() {
                CostTier::Tier2Paid
            } else {
                CostTier::Tier1Free
            },
            tenant_owner,
            weight: 100,
            capabilities: Capabilities {
                tools: true,
                vision: false,
                structured_json: true,
                max_context_tokens: 128_000,
            },
            pricing: ModelPricing {
                input_micro_usd_per_1k: 500,
                output_micro_usd_per_1k: 1_500,
            },
            quota: EndpointQuota {
                rpm: 60,
                tpm: 100_000,
                rpd: 1_000,
            },
        }
    }

    #[test]
    fn capabilities_satisfies_exhaustive_boolean_and_context_boundaries() {
        for cap_bits in 0u8..8 {
            let caps = Capabilities {
                tools: (cap_bits & 1) != 0,
                vision: (cap_bits & 2) != 0,
                structured_json: (cap_bits & 4) != 0,
                max_context_tokens: 32_768,
            };
            for req_bits in 0u8..8 {
                for min_ctx in [0u32, 32_767, 32_768, 32_769, u32::MAX] {
                    let req = RequiredCapabilities {
                        tools: (req_bits & 1) != 0,
                        vision: (req_bits & 2) != 0,
                        structured_json: (req_bits & 4) != 0,
                        min_context_tokens: min_ctx,
                    };
                    let expected = (!req.tools || caps.tools)
                        && (!req.vision || caps.vision)
                        && (!req.structured_json || caps.structured_json)
                        && caps.max_context_tokens >= req.min_context_tokens;
                    assert_eq!(caps.satisfies(&req), expected);
                }
            }
        }
    }

    #[test]
    fn cost_tier_ordering_and_serde() {
        assert!(CostTier::Tier1Free < CostTier::Tier2Paid);
        let free_json = serde_json::to_string(&CostTier::Tier1Free).expect("serialize");
        let paid_json = serde_json::to_string(&CostTier::Tier2Paid).expect("serialize");
        assert_eq!(free_json, "\"tier1-free\"");
        assert_eq!(paid_json, "\"tier2-paid\"");
        assert_eq!(
            serde_json::from_str::<CostTier>(&free_json).expect("deserialize"),
            CostTier::Tier1Free
        );
        assert_eq!(
            serde_json::from_str::<CostTier>(&paid_json).expect("deserialize"),
            CostTier::Tier2Paid
        );
    }

    #[test]
    fn model_pricing_ceiling_and_overflow_safety() {
        let free = ModelPricing {
            input_micro_usd_per_1k: 0,
            output_micro_usd_per_1k: 0,
        };
        assert_eq!(free.worst_case_micro_usd(u64::MAX, u64::MAX), Some(0));

        let paid = ModelPricing {
            input_micro_usd_per_1k: 1,
            output_micro_usd_per_1k: 1,
        };
        assert_eq!(paid.worst_case_micro_usd(0, 0), Some(0));
        assert_eq!(paid.worst_case_micro_usd(1, 0), Some(1));
        assert_eq!(paid.worst_case_micro_usd(0, 1), Some(1));
        assert_eq!(paid.worst_case_micro_usd(1, 1), Some(2));
        assert_eq!(paid.worst_case_micro_usd(1_000, 1_000), Some(2));
        assert_eq!(paid.worst_case_micro_usd(1_001, 1_000), Some(3));
        assert_eq!(paid.worst_case_micro_usd(1_001, 1_001), Some(4));

        // Realistic pricing: $2.50 / 1M input = 2.5 micro_usd / 1k -> 2500 micro_usd / 1M -> 3 micro_usd / 1k
        let gpt = ModelPricing {
            input_micro_usd_per_1k: 2_500,
            output_micro_usd_per_1k: 10_000,
        };
        assert_eq!(gpt.worst_case_micro_usd(500, 250), Some(1_250 + 2_500));
        assert_eq!(gpt.worst_case_micro_usd(1, 1), Some(3 + 10));

        // Overflow past u64::MAX returns None cleanly without panicking.
        let extreme = ModelPricing {
            input_micro_usd_per_1k: u64::MAX,
            output_micro_usd_per_1k: u64::MAX,
        };
        assert_eq!(extreme.worst_case_micro_usd(u64::MAX, u64::MAX), None);
        assert_eq!(extreme.worst_case_micro_usd(1_001, 0), None);
        assert_eq!(extreme.worst_case_micro_usd(1_000, 0), Some(u64::MAX));
        assert_eq!(extreme.worst_case_micro_usd(1_000, 1), None);
    }

    #[test]
    fn endpoint_quota_validation() {
        assert_eq!(
            EndpointQuota::try_new(0, 10, 10),
            Err(RegistryError::ZeroQuotaLimit("rpm"))
        );
        assert_eq!(
            EndpointQuota::try_new(10, 0, 10),
            Err(RegistryError::ZeroQuotaLimit("tpm"))
        );
        assert_eq!(
            EndpointQuota::try_new(10, 10, 0),
            Err(RegistryError::ZeroQuotaLimit("rpd"))
        );
        assert!(EndpointQuota::try_new(1, 1, 1).is_ok());
    }

    #[test]
    fn registry_rejects_invalid_and_duplicate_endpoints() {
        let mut reg = ModelRegistry::new();
        assert!(reg.is_empty());

        let mut bad = sample_endpoint(" ", "k1", "gpt-4o", None);
        assert_eq!(
            reg.register(bad.clone()),
            Err(RegistryError::EmptyField("provider_id"))
        );

        bad = sample_endpoint("openai", "", "gpt-4o", None);
        assert_eq!(reg.register(bad), Err(RegistryError::EmptyField("key_id")));

        bad = sample_endpoint("openai", "k1", "  ", None);
        assert_eq!(
            reg.register(bad),
            Err(RegistryError::EmptyField("canonical_model"))
        );

        bad = sample_endpoint("openai", "k1", "gpt-4o", None);
        bad.upstream_model = "".to_owned();
        assert_eq!(
            reg.register(bad),
            Err(RegistryError::EmptyField("upstream_model"))
        );

        bad = sample_endpoint("openai", "k1", "gpt-4o", Some(NIL_TENANT));
        assert_eq!(reg.register(bad), Err(RegistryError::NilTenantOwner));

        bad = sample_endpoint("openai", "k1", "gpt-4o", None);
        bad.weight = 0;
        assert_eq!(reg.register(bad), Err(RegistryError::ZeroWeight));

        bad = sample_endpoint("openai", "k1", "gpt-4o", None);
        bad.quota.rpm = 0;
        assert_eq!(reg.register(bad), Err(RegistryError::ZeroQuotaLimit("rpm")));

        let ep1 = sample_endpoint("openai", "k1", "gpt-4o", None);
        reg.register(ep1.clone()).expect("first insert");
        assert_eq!(reg.len(), 1);
        assert!(!reg.is_empty());

        // Duplicate (provider_id, key_id, canonical_model) rejected.
        assert_eq!(
            reg.register(ep1),
            Err(RegistryError::DuplicateEndpoint {
                provider_id: "openai".to_owned(),
                key_id: "k1".to_owned(),
                canonical_model: "gpt-4o".to_owned(),
            })
        );

        // Same provider + key serving a DIFFERENT canonical_model is allowed.
        reg.register(sample_endpoint("openai", "k1", "gpt-4o-mini", None))
            .expect("different canonical_model allowed");
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn registry_candidates_enforce_byok_isolation_and_capabilities() {
        let mut reg = ModelRegistry::new();

        let shared = sample_endpoint("groq", "shared-1", "gpt-4o", None);
        let mut byok_a = sample_endpoint("openai", "key-a", "gpt-4o", Some(TENANT_A));
        byok_a.capabilities.vision = true;
        byok_a.capabilities.max_context_tokens = 200_000;

        let mut byok_b = sample_endpoint("anthropic", "key-b", "gpt-4o", Some(TENANT_B));
        byok_b.dialect = Dialect::Anthropic;
        byok_b.capabilities.vision = true;

        let other_model = sample_endpoint("openai", "key-a", "claude-sonnet", Some(TENANT_A));

        reg.register(byok_b).expect("insert b");
        reg.register(shared).expect("insert shared");
        reg.register(byok_a).expect("insert a");
        reg.register(other_model).expect("insert other");

        let any_req = RequiredCapabilities::default();

        // Fail-closed for nil tenant_id or empty model.
        assert!(reg.candidates("gpt-4o", NIL_TENANT, &any_req).is_empty());
        assert!(reg.candidates("", TENANT_A, &any_req).is_empty());

        // Tenant A sees shared + BYOK A only (never BYOK B), sorted by (provider_id, key_id).
        let a_cands = reg.candidates("gpt-4o", TENANT_A, &any_req);
        let a_ids: Vec<(&str, &str)> = a_cands
            .iter()
            .map(|e| (e.provider_id.as_str(), e.key_id.as_str()))
            .collect();
        assert_eq!(a_ids, vec![("groq", "shared-1"), ("openai", "key-a")]);
        assert!(a_cands.iter().all(|e| e.tenant_owner != Some(TENANT_B)));

        // Tenant B sees BYOK B + shared only (never BYOK A), sorted by (provider_id, key_id).
        let b_cands = reg.candidates("gpt-4o", TENANT_B, &any_req);
        let b_ids: Vec<(&str, &str)> = b_cands
            .iter()
            .map(|e| (e.provider_id.as_str(), e.key_id.as_str()))
            .collect();
        assert_eq!(b_ids, vec![("anthropic", "key-b"), ("groq", "shared-1")]);
        assert!(b_cands.iter().all(|e| e.tenant_owner != Some(TENANT_A)));

        // Vision requirement filters out shared groq endpoint for Tenant A.
        let vision_req = RequiredCapabilities {
            vision: true,
            ..RequiredCapabilities::default()
        };
        let a_vision = reg.candidates("gpt-4o", TENANT_A, &vision_req);
        assert_eq!(a_vision.len(), 1);
        assert_eq!(a_vision[0].key_id, "key-a");

        // Context exceeding all endpoints returns empty.
        let huge_ctx = RequiredCapabilities {
            min_context_tokens: 500_000,
            ..RequiredCapabilities::default()
        };
        assert!(reg.candidates("gpt-4o", TENANT_A, &huge_ctx).is_empty());
    }

    #[test]
    fn registry_ordering_is_deterministic_across_shuffled_insertions() {
        let eps = [
            sample_endpoint("z-prov", "k2", "gpt-4o", None),
            sample_endpoint("a-prov", "k9", "gpt-4o", None),
            sample_endpoint("a-prov", "k1", "gpt-4o", Some(TENANT_A)),
            sample_endpoint("m-prov", "k3", "gpt-4o", None),
        ];
        let orders = [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1], [1, 3, 0, 2]];
        let expected = [
            ("a-prov", "k1"),
            ("a-prov", "k9"),
            ("m-prov", "k3"),
            ("z-prov", "k2"),
        ];

        let mut baseline: Option<ModelRegistry> = None;
        for order in orders {
            let mut reg = ModelRegistry::new();
            for idx in order {
                reg.register(eps[idx].clone()).expect("insert");
            }
            let cands = reg.candidates("gpt-4o", TENANT_A, &RequiredCapabilities::default());
            let pairs: Vec<(&str, &str)> = cands
                .iter()
                .map(|e| (e.provider_id.as_str(), e.key_id.as_str()))
                .collect();
            assert_eq!(pairs, expected);

            if let Some(ref prev) = baseline {
                assert_eq!(prev, &reg);
                assert_eq!(prev.endpoints(), reg.endpoints());
            } else {
                baseline = Some(reg);
            }
        }
    }

    #[test]
    fn registry_allows_same_key_id_across_tenants_and_shared_with_deterministic_order() {
        let shared = sample_endpoint("openai", "default", "gpt-5", None);
        let byok_a = sample_endpoint("openai", "default", "gpt-5", Some(TENANT_A));
        let byok_b = sample_endpoint("openai", "default", "gpt-5", Some(TENANT_B));
        let eps = [shared.clone(), byok_a.clone(), byok_b.clone()];
        let perms = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];

        let mut baseline: Option<ModelRegistry> = None;
        for perm in perms {
            let mut reg = ModelRegistry::new();
            for idx in perm {
                reg.register(eps[idx].clone())
                    .expect("tenant-scoped BYOK and shared keys must coexist");
            }
            assert_eq!(reg.len(), 3);

            // Re-registering with the same tenant_owner still fails as DuplicateEndpoint.
            assert_eq!(
                reg.register(byok_a.clone()),
                Err(RegistryError::DuplicateEndpoint {
                    provider_id: "openai".to_owned(),
                    key_id: "default".to_owned(),
                    canonical_model: "gpt-5".to_owned(),
                })
            );
            assert_eq!(
                reg.register(shared.clone()),
                Err(RegistryError::DuplicateEndpoint {
                    provider_id: "openai".to_owned(),
                    key_id: "default".to_owned(),
                    canonical_model: "gpt-5".to_owned(),
                })
            );

            // Endpoints are totally ordered with tenant_owner tie-breaker: None < TENANT_A < TENANT_B.
            let owners: Vec<Option<[u8; 16]>> =
                reg.endpoints().iter().map(|e| e.tenant_owner).collect();
            assert_eq!(owners, vec![None, Some(TENANT_A), Some(TENANT_B)]);

            // Candidates isolate each tenant strictly to shared + own key, in deterministic order.
            let req = RequiredCapabilities::default();
            let a_owners: Vec<Option<[u8; 16]>> = reg
                .candidates("gpt-5", TENANT_A, &req)
                .into_iter()
                .map(|e| e.tenant_owner)
                .collect();
            assert_eq!(a_owners, vec![None, Some(TENANT_A)]);

            let b_owners: Vec<Option<[u8; 16]>> = reg
                .candidates("gpt-5", TENANT_B, &req)
                .into_iter()
                .map(|e| e.tenant_owner)
                .collect();
            assert_eq!(b_owners, vec![None, Some(TENANT_B)]);

            if let Some(ref prev) = baseline {
                assert_eq!(prev, &reg);
            } else {
                baseline = Some(reg);
            }
        }
    }

    #[test]
    fn registry_error_display_messages_are_non_empty() {
        let errs = [
            RegistryError::EmptyField("provider_id"),
            RegistryError::NilTenantOwner,
            RegistryError::ZeroWeight,
            RegistryError::ZeroQuotaLimit("tpm"),
            RegistryError::DuplicateEndpoint {
                provider_id: "p".to_owned(),
                key_id: "k".to_owned(),
                canonical_model: "m".to_owned(),
            },
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Capabilities, ModelPricing, RequiredCapabilities};

    #[kani::proof]
    fn prove_capabilities_satisfies_exact() {
        let caps = Capabilities {
            tools: kani::any(),
            vision: kani::any(),
            structured_json: kani::any(),
            max_context_tokens: kani::any(),
        };
        let req = RequiredCapabilities {
            tools: kani::any(),
            vision: kani::any(),
            structured_json: kani::any(),
            min_context_tokens: kani::any(),
        };

        let actual = caps.satisfies(&req);
        let expected = (!req.tools || caps.tools)
            && (!req.vision || caps.vision)
            && (!req.structured_json || caps.structured_json)
            && caps.max_context_tokens >= req.min_context_tokens;

        assert_eq!(actual, expected);

        let self_req = RequiredCapabilities {
            tools: caps.tools,
            vision: caps.vision,
            structured_json: caps.structured_json,
            min_context_tokens: caps.max_context_tokens,
        };
        assert!(caps.satisfies(&self_req));
    }

    #[kani::proof]
    fn prove_worst_case_micro_usd_no_overflow_and_monotone() {
        // 1. Symbolic monotonicity and ceiling non-underestimation for both input and
        //    output token pricing (products span 0..=65_025, covering every remainder
        //    mod 1000 and 65 full 1k-token buckets).
        let pricing = ModelPricing {
            input_micro_usd_per_1k: u64::from(kani::any::<u8>()),
            output_micro_usd_per_1k: u64::from(kani::any::<u8>()),
        };
        let prompt1 = u64::from(kani::any::<u8>());
        let prompt2 = u64::from(kani::any::<u8>());
        let out1 = u64::from(kani::any::<u8>());
        let out2 = u64::from(kani::any::<u8>());
        kani::assume(prompt1 <= prompt2);
        kani::assume(out1 <= out2);

        let c1 = pricing.worst_case_micro_usd(prompt1, out1);
        let c_mid = pricing.worst_case_micro_usd(prompt2, out1);
        let c2 = pricing.worst_case_micro_usd(prompt2, out2);

        let v1 = c1.expect("bounded cost fits in u64");
        let v_mid = c_mid.expect("bounded cost fits in u64");
        let v2 = c2.expect("bounded cost fits in u64");
        assert!(v1 <= v_mid);
        assert!(v_mid <= v2);

        let exact = u128::from(prompt1) * u128::from(pricing.input_micro_usd_per_1k)
            + u128::from(out1) * u128::from(pricing.output_micro_usd_per_1k);
        assert!(u128::from(v1) * 1000 >= exact);

        // 2. Overflow boundary at u64::MAX: checked u128->u64 conversion never panics
        //    and returns None when exceeding u64::MAX.
        let max_pricing = ModelPricing {
            input_micro_usd_per_1k: u64::MAX,
            output_micro_usd_per_1k: u64::MAX,
        };
        assert_eq!(max_pricing.worst_case_micro_usd(1_000, 0), Some(u64::MAX));
        assert_eq!(max_pricing.worst_case_micro_usd(1_001, 0), None);
        assert_eq!(max_pricing.worst_case_micro_usd(u64::MAX, u64::MAX), None);
    }
}
