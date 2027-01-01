//! Capability descriptors, pricing models, endpoint quotas, and endpoint records.

use kairem_ir::Dialect;
use serde::{Deserialize, Serialize};

use crate::error::RegistryError;

/// Capabilities advertised by an upstream model endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub tools: bool,
    pub vision: bool,
    pub structured_json: bool,
    pub max_context_tokens: u32,
}

/// Minimum capabilities required by an incoming inference request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredCapabilities {
    pub tools: bool,
    pub vision: bool,
    pub structured_json: bool,
    pub min_context_tokens: u32,
}

impl Capabilities {
    /// Returns `true` iff this endpoint supports every feature and context window
    /// required by `req`.
    #[must_use]
    pub const fn satisfies(&self, req: &RequiredCapabilities) -> bool {
        (!req.tools || self.tools)
            && (!req.vision || self.vision)
            && (!req.structured_json || self.structured_json)
            && self.max_context_tokens >= req.min_context_tokens
    }
}

/// Billing tier classification for an upstream model endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CostTier {
    /// Shared free / zero-marginal-cost tier.
    Tier1Free,
    /// Metered paid tier.
    Tier2Paid,
}

/// Per-1k-token pricing in micro-USD (`1 USD = 1_000_000 micro_usd`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPricing {
    pub input_micro_usd_per_1k: u64,
    pub output_micro_usd_per_1k: u64,
}

impl ModelPricing {
    /// Computes the worst-case request cost in micro-USD using overflow-free `u128`
    /// ceiling division per 1,000 tokens. Never underestimates; returns `None` if
    /// the exact cost exceeds `u64::MAX`.
    #[must_use]
    pub fn worst_case_micro_usd(&self, prompt_tokens: u64, max_output_tokens: u64) -> Option<u64> {
        let input_cost = ceil_per_1k(prompt_tokens, self.input_micro_usd_per_1k);
        let output_cost = ceil_per_1k(max_output_tokens, self.output_micro_usd_per_1k);
        let total = input_cost.checked_add(output_cost)?;
        u64::try_from(total).ok()
    }
}

#[allow(clippy::manual_div_ceil)]
fn ceil_per_1k(tokens: u64, rate: u64) -> u128 {
    // `(u64::MAX as u128)^2 + 999 < u128::MAX`, so neither `*` nor `+` can overflow.
    (u128::from(tokens) * u128::from(rate) + 999) / 1000
}

/// Lightweight per-endpoint quota bounds (RPM, TPM, RPD).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointQuota {
    pub rpm: u64,
    pub tpm: u64,
    pub rpd: u64,
}

impl EndpointQuota {
    /// Creates validated endpoint quota bounds where every limit is strictly positive.
    pub fn try_new(rpm: u64, tpm: u64, rpd: u64) -> Result<Self, RegistryError> {
        let quota = Self { rpm, tpm, rpd };
        quota.validate()?;
        Ok(quota)
    }

    /// Validates that `rpm`, `tpm`, and `rpd` are all `> 0`.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.rpm == 0 {
            return Err(RegistryError::ZeroQuotaLimit("rpm"));
        }
        if self.tpm == 0 {
            return Err(RegistryError::ZeroQuotaLimit("tpm"));
        }
        if self.rpd == 0 {
            return Err(RegistryError::ZeroQuotaLimit("rpd"));
        }
        Ok(())
    }
}

/// Registered upstream provider/key endpoint serving a canonical model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEndpoint {
    pub provider_id: String,
    pub key_id: String,
    pub canonical_model: String,
    pub upstream_model: String,
    pub dialect: Dialect,
    pub cost_tier: CostTier,
    /// `None` for shared platform/Tier 1 pool; `Some(tenant_id)` for tenant-private BYOK keys.
    pub tenant_owner: Option<[u8; 16]>,
    pub weight: u32,
    pub capabilities: Capabilities,
    pub pricing: ModelPricing,
    pub quota: EndpointQuota,
}
