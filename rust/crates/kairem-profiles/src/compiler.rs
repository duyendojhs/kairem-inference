//! Policy JSON parser, validator, and deterministic compiler.

use std::collections::HashSet;

use serde::Deserialize;

use crate::error::PolicyError;
use crate::types::{CircuitBreakerPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode};

/// Compiled, validated, deterministically ordered set of routing rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledPolicy {
    rules: Vec<RoutingRule>,
}

impl CompiledPolicy {
    /// Compiles a policy JSON document into a validated `CompiledPolicy`.
    pub fn from_json(input: &str) -> Result<Self, PolicyError> {
        compile_policy_json(input)
    }

    /// Validates and deterministically compiles a list of `RoutingRule`s.
    pub fn compile_rules(mut rules: Vec<RoutingRule>) -> Result<Self, PolicyError> {
        let mut seen_names = HashSet::with_capacity(rules.len());
        for rule in &rules {
            validate_rule(rule, &mut seen_names)?;
        }
        rules.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(Self { rules })
    }

    /// Returns all compiled rules in deterministic `(priority, name)` order.
    #[must_use]
    pub fn rules(&self) -> &[RoutingRule] {
        &self.rules
    }

    /// Returns the highest-precedence (lowest `priority`, tie-broken by `name`) rule
    /// matching `canonical_model`, or `None` if no rule matches.
    #[must_use]
    pub fn rule_for(&self, canonical_model: &str) -> Option<&RoutingRule> {
        if canonical_model.is_empty() {
            return None;
        }
        self.rules
            .iter()
            .find(|rule| rule.canonical_model == canonical_model)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyDocument {
    rules: Vec<RawRoutingRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoutingRule {
    name: String,
    canonical_model: String,
    #[serde(default)]
    priority: u32,
    spend_mode: SpendMode,
    #[serde(default)]
    hard_budget_cap: Option<u64>,
    #[serde(default)]
    retry: RetryPolicy,
    #[serde(default)]
    breaker: CircuitBreakerPolicy,
    #[serde(default)]
    preferred_providers: Vec<String>,
}

/// Parses, validates, and compiles a JSON policy document into a [`CompiledPolicy`].
pub fn compile_policy_json(input: &str) -> Result<CompiledPolicy, PolicyError> {
    let raw: RawPolicyDocument =
        serde_json::from_str(input).map_err(|err| PolicyError::InvalidJson(err.to_string()))?;

    let mut rules = Vec::with_capacity(raw.rules.len());
    for raw_rule in raw.rules {
        let hard_budget_cap = match raw_rule.hard_budget_cap {
            Some(cap) => Some(HardBudgetCap::try_new(cap)?),
            None => None,
        };
        rules.push(RoutingRule {
            name: raw_rule.name,
            canonical_model: raw_rule.canonical_model,
            priority: raw_rule.priority,
            spend_mode: raw_rule.spend_mode,
            hard_budget_cap,
            retry: raw_rule.retry,
            breaker: raw_rule.breaker,
            preferred_providers: raw_rule.preferred_providers,
        });
    }

    CompiledPolicy::compile_rules(rules)
}

fn validate_rule(rule: &RoutingRule, seen_names: &mut HashSet<String>) -> Result<(), PolicyError> {
    if rule.name.trim().is_empty() {
        return Err(PolicyError::EmptyRuleName);
    }
    if !seen_names.insert(rule.name.clone()) {
        return Err(PolicyError::DuplicateRuleName(rule.name.clone()));
    }
    if rule.canonical_model.trim().is_empty() {
        return Err(PolicyError::EmptyCanonicalModel {
            rule_name: rule.name.clone(),
        });
    }
    for provider in &rule.preferred_providers {
        if provider.trim().is_empty() {
            return Err(PolicyError::EmptyPreferredProvider {
                rule_name: rule.name.clone(),
            });
        }
    }
    rule.retry.validate()?;
    rule.breaker.validate()?;
    Ok(())
}
