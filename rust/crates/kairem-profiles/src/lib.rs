//! Declarative routing profiles, spend caps, quota preemption, retry, and circuit breaker policies.

#![forbid(unsafe_code)]

mod compiler;
mod error;
mod types;

pub use compiler::{CompiledPolicy, compile_policy_json};
pub use error::PolicyError;
pub use types::{
    CircuitBreakerPolicy, DEFAULT_PREEMPTIVE_PCT, HardBudgetCap, MAX_RETRY_ATTEMPTS,
    MIN_RETRY_ATTEMPTS, QuotaLimits, RetryPolicy, RoutingRule, SpendMode,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_mode_serde_roundtrip_and_aliases() {
        let cases = [
            (SpendMode::StrictFree, "\"strict-free\""),
            (SpendMode::FreeThenPaid, "\"free-then-paid\""),
            (SpendMode::PaidOnly, "\"paid-only\""),
        ];
        for (mode, expected_json) in cases {
            let encoded = serde_json::to_string(&mode).expect("serialize SpendMode");
            assert_eq!(encoded, expected_json);
            let decoded: SpendMode = serde_json::from_str(&encoded).expect("deserialize SpendMode");
            assert_eq!(decoded, mode);
        }

        assert_eq!(
            serde_json::from_str::<SpendMode>("\"strict_free\"").expect("snake_case alias"),
            SpendMode::StrictFree
        );
        assert_eq!(
            serde_json::from_str::<SpendMode>("\"free_then_paid\"").expect("snake_case alias"),
            SpendMode::FreeThenPaid
        );
        assert_eq!(
            serde_json::from_str::<SpendMode>("\"paid_only\"").expect("snake_case alias"),
            SpendMode::PaidOnly
        );
        assert!(serde_json::from_str::<SpendMode>("\"unlimited\"").is_err());
    }

    #[test]
    fn hard_budget_cap_validation_and_serde() {
        assert_eq!(HardBudgetCap::try_new(0), Err(PolicyError::ZeroBudgetCap));
        let min = HardBudgetCap::try_new(1).expect("min positive cap");
        assert_eq!(min.micro_usd(), 1);
        let max = HardBudgetCap::try_new(u64::MAX).expect("max positive cap");
        assert_eq!(max.micro_usd(), u64::MAX);

        let serialized = serde_json::to_string(&min).expect("serialize cap");
        assert_eq!(serialized, "1");
        let parsed: HardBudgetCap = serde_json::from_str("42000").expect("deserialize cap");
        assert_eq!(parsed.micro_usd(), 42_000);
        assert!(serde_json::from_str::<HardBudgetCap>("0").is_err());
    }

    #[test]
    fn quota_limits_validation_default_and_preemption() {
        assert_eq!(
            QuotaLimits::try_new(0, 100, 100, 85),
            Err(PolicyError::ZeroQuotaLimit("rpm"))
        );
        assert_eq!(
            QuotaLimits::try_new(100, 0, 100, 85),
            Err(PolicyError::ZeroQuotaLimit("tpm"))
        );
        assert_eq!(
            QuotaLimits::try_new(100, 100, 0, 85),
            Err(PolicyError::ZeroQuotaLimit("rpd"))
        );
        assert_eq!(
            QuotaLimits::try_new(100, 100, 100, 0),
            Err(PolicyError::InvalidPreemptivePct(0))
        );
        assert_eq!(
            QuotaLimits::try_new(100, 100, 100, 101),
            Err(PolicyError::InvalidPreemptivePct(101))
        );

        let from_json: QuotaLimits =
            serde_json::from_str(r#"{"rpm":60,"tpm":10000,"rpd":1000}"#).expect("default pct");
        assert_eq!(from_json.preemptive_pct, DEFAULT_PREEMPTIVE_PCT);
        assert!(from_json.validate().is_ok());

        let q85 = QuotaLimits::try_new(100, 100, 100, 85).expect("valid 85%");
        assert!(!q85.is_preempted(0, 100));
        assert!(!q85.is_preempted(84, 100));
        assert!(q85.is_preempted(85, 100));
        assert!(q85.is_preempted(100, 100));
        assert!(q85.is_preempted(200, 100));
        // Fail-closed when limit is 0
        assert!(q85.is_preempted(0, 0));

        // Exact fractional boundary: 85% of 10 = 8.5 -> 8 is not preempted, 9 is preempted.
        assert!(!q85.is_preempted(8, 10));
        assert!(q85.is_preempted(9, 10));

        // Overflow safety at u64::MAX.
        let q100 = QuotaLimits::try_new(u64::MAX, u64::MAX, u64::MAX, 100).expect("valid 100%");
        assert!(!q100.is_preempted(u64::MAX - 1, u64::MAX));
        assert!(q100.is_preempted(u64::MAX, u64::MAX));
        assert!(q85.is_preempted(u64::MAX, u64::MAX));
        assert!(!q85.is_preempted(0, u64::MAX));

        let q1 = QuotaLimits::try_new(100, 100, 100, 1).expect("valid 1%");
        assert!(!q1.is_preempted(0, 100));
        assert!(q1.is_preempted(1, 100));
    }

    #[test]
    fn retry_policy_validation_status_exhaustive_and_backoff() {
        assert_eq!(
            RetryPolicy::try_new(0, 100, 1000),
            Err(PolicyError::InvalidRetryMaxAttempts(0))
        );
        assert_eq!(
            RetryPolicy::try_new(11, 100, 1000),
            Err(PolicyError::InvalidRetryMaxAttempts(11))
        );
        assert_eq!(
            RetryPolicy::try_new(3, 0, 1000),
            Err(PolicyError::InvalidRetryDelays {
                base_delay_ms: 0,
                max_delay_ms: 1000,
            })
        );
        assert_eq!(
            RetryPolicy::try_new(3, 100, 0),
            Err(PolicyError::InvalidRetryDelays {
                base_delay_ms: 100,
                max_delay_ms: 0,
            })
        );
        assert_eq!(
            RetryPolicy::try_new(3, 1001, 1000),
            Err(PolicyError::InvalidRetryDelays {
                base_delay_ms: 1001,
                max_delay_ms: 1000,
            })
        );

        let min_retry = RetryPolicy::try_new(1, 1, 1).expect("min bounds");
        assert_eq!(min_retry.max_attempts, 1);
        let max_retry = RetryPolicy::try_new(10, 100, 5_000).expect("max bounds");
        assert_eq!(max_retry.max_attempts, 10);

        // Exhaustive check across all 65,536 u16 HTTP status codes (I-09).
        let mut retryable_count = 0usize;
        for status in 0u16..=u16::MAX {
            let expected = status == 408 || status == 429 || (500..=599).contains(&status);
            assert_eq!(
                RetryPolicy::retryable_status(status),
                expected,
                "status {status}"
            );
            if expected {
                retryable_count += 1;
            }
        }
        assert_eq!(retryable_count, 102);

        // Backoff determinism, capping, and overflow safety.
        for attempt in 0u8..=255 {
            let d1 = max_retry.backoff_ms(attempt, 0xDEAD_BEEF);
            let d2 = max_retry.backoff_ms(attempt, 0xDEAD_BEEF);
            assert_eq!(d1, d2, "backoff must be deterministic");
            assert!(d1 <= max_retry.max_delay_ms);
        }

        // Jitter produces distinct values across different seeds when cap >= 2.
        let mut distinct = std::collections::HashSet::new();
        for seed in 0u64..32 {
            let delay = max_retry.backoff_ms(3, seed);
            assert!((200..=400).contains(&delay));
            distinct.insert(delay);
        }
        assert!(distinct.len() > 1);

        // Overflow safety at u64::MAX delays.
        let huge = RetryPolicy::try_new(5, u64::MAX, u64::MAX).expect("huge delays");
        for attempt in [0u8, 1, 2, 64, 255] {
            let delay = huge.backoff_ms(attempt, 42);
            assert!(delay >= u64::MAX / 2);
        }

        // Zero cap handles gracefully even if struct constructed manually.
        let zero = RetryPolicy {
            max_attempts: 1,
            base_delay_ms: 0,
            max_delay_ms: 0,
        };
        assert_eq!(zero.backoff_ms(1, 123), 0);
    }

    #[test]
    fn circuit_breaker_policy_validation() {
        assert_eq!(
            CircuitBreakerPolicy::try_new(0, 1000, 1),
            Err(PolicyError::ZeroBreakerParam("failure_threshold"))
        );
        assert_eq!(
            CircuitBreakerPolicy::try_new(1, 0, 1),
            Err(PolicyError::ZeroBreakerParam("cooldown_ms"))
        );
        assert_eq!(
            CircuitBreakerPolicy::try_new(1, 1000, 0),
            Err(PolicyError::ZeroBreakerParam("half_open_probes"))
        );
        let ok = CircuitBreakerPolicy::try_new(1, 1, 1).expect("min valid breaker");
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn compile_policy_json_validation_errors() {
        assert!(matches!(
            compile_policy_json("{bad json"),
            Err(PolicyError::InvalidJson(_))
        ));
        assert!(matches!(
            compile_policy_json(r#"{"rules":[],"unexpected":1}"#),
            Err(PolicyError::InvalidJson(_))
        ));

        let empty_name = r#"{
            "rules": [{"name": "   ", "canonical_model": "gpt-4o", "spend_mode": "strict-free"}]
        }"#;
        assert_eq!(
            compile_policy_json(empty_name),
            Err(PolicyError::EmptyRuleName)
        );

        let dup_name = r#"{
            "rules": [
                {"name": "dup", "canonical_model": "gpt-4o", "spend_mode": "strict-free"},
                {"name": "dup", "canonical_model": "claude-3-7", "spend_mode": "paid-only"}
            ]
        }"#;
        assert_eq!(
            compile_policy_json(dup_name),
            Err(PolicyError::DuplicateRuleName("dup".to_owned()))
        );

        let empty_model = r#"{
            "rules": [{"name": "r1", "canonical_model": "", "spend_mode": "strict-free"}]
        }"#;
        assert_eq!(
            compile_policy_json(empty_model),
            Err(PolicyError::EmptyCanonicalModel {
                rule_name: "r1".to_owned()
            })
        );

        let empty_provider = r#"{
            "rules": [{
                "name": "r1",
                "canonical_model": "gpt-4o",
                "spend_mode": "strict-free",
                "preferred_providers": ["openai", " "]
            }]
        }"#;
        assert_eq!(
            compile_policy_json(empty_provider),
            Err(PolicyError::EmptyPreferredProvider {
                rule_name: "r1".to_owned()
            })
        );

        let zero_cap = r#"{
            "rules": [{
                "name": "r1",
                "canonical_model": "gpt-4o",
                "spend_mode": "free-then-paid",
                "hard_budget_cap": 0
            }]
        }"#;
        assert_eq!(
            compile_policy_json(zero_cap),
            Err(PolicyError::ZeroBudgetCap)
        );

        let bad_retry = r#"{
            "rules": [{
                "name": "r1",
                "canonical_model": "gpt-4o",
                "spend_mode": "free-then-paid",
                "retry": {"max_attempts": 12, "base_delay_ms": 100, "max_delay_ms": 500}
            }]
        }"#;
        assert_eq!(
            compile_policy_json(bad_retry),
            Err(PolicyError::InvalidRetryMaxAttempts(12))
        );

        let bad_breaker = r#"{
            "rules": [{
                "name": "r1",
                "canonical_model": "gpt-4o",
                "spend_mode": "free-then-paid",
                "breaker": {"failure_threshold": 5, "cooldown_ms": 0, "half_open_probes": 1}
            }]
        }"#;
        assert_eq!(
            compile_policy_json(bad_breaker),
            Err(PolicyError::ZeroBreakerParam("cooldown_ms"))
        );
    }

    #[test]
    fn compile_policy_json_deterministic_ordering_across_shuffled_inputs() {
        let empty = compile_policy_json(r#"{"rules":[]}"#).expect("empty policy");
        assert!(empty.rules().is_empty());
        assert!(empty.rule_for("gpt-4o").is_none());

        let r_a = r#"{"name":"alpha","canonical_model":"gpt-4o","priority":10,"spend_mode":"strict-free","preferred_providers":["groq"]}"#;
        let r_b = r#"{"name":"beta","canonical_model":"gpt-4o","priority":10,"spend_mode":"free-then-paid","hard_budget_cap":500000}"#;
        let r_c =
            r#"{"name":"zeta","canonical_model":"gpt-4o","priority":1,"spend_mode":"paid-only"}"#;
        let r_d = r#"{"name":"claude-main","canonical_model":"claude-sonnet","priority":5,"spend_mode":"free-then-paid"}"#;

        let permutations = [
            [r_a, r_b, r_c, r_d],
            [r_d, r_c, r_b, r_a],
            [r_b, r_d, r_a, r_c],
            [r_c, r_a, r_d, r_b],
        ];

        let expected_order = ["zeta", "claude-main", "alpha", "beta"];
        let mut baseline: Option<CompiledPolicy> = None;

        for perm in permutations {
            let doc = format!(r#"{{"rules":[{}]}}"#, perm.join(","));
            let compiled = CompiledPolicy::from_json(&doc).expect("valid policy");
            let names: Vec<&str> = compiled.rules().iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, expected_order);

            // Lowest priority wins for gpt-4o: "zeta" (priority 1).
            let gpt_rule = compiled.rule_for("gpt-4o").expect("gpt rule");
            assert_eq!(gpt_rule.name, "zeta");
            assert_eq!(gpt_rule.spend_mode, SpendMode::PaidOnly);

            assert_eq!(
                compiled
                    .rule_for("claude-sonnet")
                    .expect("claude rule")
                    .name,
                "claude-main"
            );
            assert!(compiled.rule_for("").is_none());
            assert!(compiled.rule_for("unknown").is_none());

            if let Some(ref prev) = baseline {
                assert_eq!(prev, &compiled);
            } else {
                baseline = Some(compiled);
            }
        }

        // Tie-breaking by name when priority matches.
        let tied = compile_policy_json(&format!(r#"{{"rules":[{r_b},{r_a}]}}"#)).expect("tied");
        assert_eq!(tied.rule_for("gpt-4o").expect("winner").name, "alpha");
    }

    #[test]
    fn policy_error_display_messages_are_non_empty() {
        let errs = [
            PolicyError::InvalidJson("eof".to_owned()),
            PolicyError::ZeroBudgetCap,
            PolicyError::InvalidPreemptivePct(0),
            PolicyError::ZeroQuotaLimit("rpm"),
            PolicyError::InvalidRetryMaxAttempts(0),
            PolicyError::InvalidRetryDelays {
                base_delay_ms: 20,
                max_delay_ms: 10,
            },
            PolicyError::ZeroBreakerParam("cooldown_ms"),
            PolicyError::EmptyRuleName,
            PolicyError::DuplicateRuleName("r1".to_owned()),
            PolicyError::EmptyCanonicalModel {
                rule_name: "r1".to_owned(),
            },
            PolicyError::EmptyPreferredProvider {
                rule_name: "r1".to_owned(),
            },
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{QuotaLimits, RetryPolicy};

    #[kani::proof]
    fn prove_retryable_status_blocks_other_4xx() {
        let status: u16 = kani::any();
        let retryable = RetryPolicy::retryable_status(status);
        let expected = status == 408 || status == 429 || (500..=599).contains(&status);
        assert_eq!(retryable, expected);
        if (400..=499).contains(&status) && status != 408 && status != 429 {
            assert!(!retryable);
        }
    }

    #[kani::proof]
    fn prove_preemptive_threshold_monotone_and_no_overflow() {
        let used1: u64 = kani::any();
        let used2: u64 = kani::any();
        let limit: u64 = kani::any();
        let pct: u8 = kani::any();

        kani::assume(used1 <= used2);
        kani::assume(limit > 0);
        kani::assume((1..=100).contains(&pct));

        let quota = QuotaLimits::try_new(limit, limit, limit, pct).expect("valid quota limits");

        let p1 = quota.is_preempted(used1, limit);
        let p2 = quota.is_preempted(used2, limit);

        if p1 {
            assert!(p2);
        }
        assert!(!quota.is_preempted(0, limit));
        assert!(quota.is_preempted(limit, limit));
    }
}
