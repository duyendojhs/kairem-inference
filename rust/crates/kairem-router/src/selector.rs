//! Pure, deterministic routing selection, tier-gating, retry-guard, and budget-reconciliation
//! primitives (ADR-004, ADR-006, I-09, I-17, I-18).

use kairem_profiles::{HardBudgetCap, RetryPolicy, RoutingRule, SpendMode};
use kairem_registry::{CostTier, ModelEndpoint, ModelRegistry, RequiredCapabilities};

use crate::affinity::affinity_score;
use crate::executor::RouteError;

/// Returns `true` iff an endpoint in `tier` is permitted under `(mode, cap)` (`I-17`).
///
/// - [`SpendMode::StrictFree`]: strictly [`CostTier::Tier1Free`] only.
/// - [`SpendMode::FreeThenPaid`]: [`CostTier::Tier1Free`] always; [`CostTier::Tier2Paid`] only when `cap.is_some()`.
/// - [`SpendMode::PaidOnly`]: strictly [`CostTier::Tier2Paid`] and only when `cap.is_some()`.
#[must_use]
pub const fn is_tier_allowed(mode: SpendMode, tier: CostTier, cap: Option<HardBudgetCap>) -> bool {
    match mode {
        SpendMode::StrictFree => matches!(tier, CostTier::Tier1Free),
        SpendMode::FreeThenPaid => matches!(tier, CostTier::Tier1Free) || cap.is_some(),
        SpendMode::PaidOnly => matches!(tier, CostTier::Tier2Paid) && cap.is_some(),
    }
}

/// Strict `I-09` retry guard.
///
/// Returns `false` if:
/// - the first response byte has already been emitted to the client (`first_byte_emitted`),
/// - `attempt >= max_attempts`, or
/// - `status` is not in the retryable allow-list (`408 | 429 | 500..=599`).
#[must_use]
pub const fn can_retry(
    first_byte_emitted: bool,
    attempt: u8,
    max_attempts: u8,
    status: u16,
) -> bool {
    !first_byte_emitted && attempt < max_attempts && RetryPolicy::retryable_status(status)
}

/// Pure, overflow-free and underflow-free budget reconciliation mirroring Phase 2 Lua accounting.
///
/// Returns `(new_reserved, new_spent, refunded, over_cap)`.
#[must_use]
pub const fn reconcile_budget(
    current_reserved: u64,
    spent: u64,
    lease_reserved: u64,
    actual_cost: u64,
    budget_cap: Option<u64>,
) -> (u64, u64, u64, bool) {
    let release = if current_reserved < lease_reserved {
        current_reserved
    } else {
        lease_reserved
    };
    let new_reserved = current_reserved - release;
    let new_spent = spent.saturating_add(actual_cost);
    let refunded = release.saturating_sub(actual_cost);
    let over_cap = match budget_cap {
        Some(cap) => new_spent > cap,
        None => false,
    };
    (new_reserved, new_spent, refunded, over_cap)
}

const fn tier_rank(tier: CostTier) -> u8 {
    match tier {
        CostTier::Tier1Free => 0,
        CostTier::Tier2Paid => 1,
    }
}

fn preferred_rank(rule: &RoutingRule, provider_id: &str) -> usize {
    rule.preferred_providers
        .iter()
        .position(|p| p == provider_id)
        .unwrap_or(usize::MAX)
}

/// Selects and deterministically orders all eligible endpoints for `(rule, tenant_id, required)`.
///
/// Fails closed immediately with [`RouteError::BudgetCapUnset`] when `rule.spend_mode` is
/// [`SpendMode::PaidOnly`] without a configured `hard_budget_cap`.
///
/// Ordering precedence:
/// 1. Cost tier: [`CostTier::Tier1Free`] before [`CostTier::Tier2Paid`].
/// 2. Preferred provider rank in `rule.preferred_providers`.
/// 3. Descending [`affinity_score`] when `prefix_fingerprint` is present, else descending `weight`.
/// 4. Ascending `(provider_id, key_id)` lexicographical tie-breaker.
pub fn ordered_candidates<'a>(
    rule: &RoutingRule,
    registry: &'a ModelRegistry,
    tenant_id: [u8; 16],
    required: &RequiredCapabilities,
    prefix_fingerprint: Option<&[u8; 32]>,
) -> Result<Vec<&'a ModelEndpoint>, RouteError> {
    if rule.spend_mode == SpendMode::PaidOnly && rule.hard_budget_cap.is_none() {
        return Err(RouteError::BudgetCapUnset);
    }

    let mut candidates: Vec<&'a ModelEndpoint> = registry
        .candidates(&rule.canonical_model, tenant_id, required)
        .into_iter()
        .filter(|ep| is_tier_allowed(rule.spend_mode, ep.cost_tier, rule.hard_budget_cap))
        .collect();

    candidates.sort_by(|a, b| {
        tier_rank(a.cost_tier)
            .cmp(&tier_rank(b.cost_tier))
            .then_with(|| {
                preferred_rank(rule, &a.provider_id).cmp(&preferred_rank(rule, &b.provider_id))
            })
            .then_with(|| match prefix_fingerprint {
                Some(fp) => {
                    let score_a = affinity_score(fp, &a.provider_id, &a.key_id, a.weight);
                    let score_b = affinity_score(fp, &b.provider_id, &b.key_id, b.weight);
                    score_b.cmp(&score_a)
                }
                None => b.weight.cmp(&a.weight),
            })
            .then_with(|| a.provider_id.cmp(&b.provider_id))
            .then_with(|| a.key_id.cmp(&b.key_id))
    });

    Ok(candidates)
}
