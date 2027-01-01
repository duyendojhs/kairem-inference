//! Core routing policy, spend control, quota, retry, and circuit breaker types.

use serde::{Deserialize, Serialize};

use crate::error::PolicyError;

/// Default preemptive quota switchover threshold percentage.
pub const DEFAULT_PREEMPTIVE_PCT: u8 = 85;

/// Minimum allowed retry attempts (inclusive).
pub const MIN_RETRY_ATTEMPTS: u8 = 1;

/// Maximum allowed retry attempts (inclusive).
pub const MAX_RETRY_ATTEMPTS: u8 = 10;

/// Spend-tier routing mode governing Tier 1 (free) vs Tier 2 (paid) pool access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpendMode {
    /// Route exclusively to Tier 1 (free) endpoints; never spill over to paid pools.
    #[serde(alias = "strict_free")]
    StrictFree,
    /// Prefer Tier 1 (free) endpoints and fall back to Tier 2 (paid) when exhausted.
    #[serde(alias = "free_then_paid")]
    FreeThenPaid,
    /// Route exclusively to Tier 2 (paid) endpoints.
    #[serde(alias = "paid_only")]
    PaidOnly,
}

/// Strictly positive hard budget cap denominated in micro-USD (`1 USD = 1_000_000 micro_usd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct HardBudgetCap(u64);

impl HardBudgetCap {
    /// Creates a new `HardBudgetCap`, rejecting zero.
    pub fn try_new(micro_usd: u64) -> Result<Self, PolicyError> {
        if micro_usd == 0 {
            return Err(PolicyError::ZeroBudgetCap);
        }
        Ok(Self(micro_usd))
    }

    /// Returns the budget cap in micro-USD.
    #[must_use]
    pub const fn micro_usd(&self) -> u64 {
        self.0
    }
}

impl<'de> Deserialize<'de> for HardBudgetCap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = u64::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

const fn default_preemptive_pct() -> u8 {
    DEFAULT_PREEMPTIVE_PCT
}

/// Rate and daily quota limits with preemptive threshold switching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaLimits {
    pub rpm: u64,
    pub tpm: u64,
    pub rpd: u64,
    #[serde(default = "default_preemptive_pct")]
    pub preemptive_pct: u8,
}

impl QuotaLimits {
    /// Creates validated quota limits with `rpm/tpm/rpd > 0` and `preemptive_pct` in `1..=100`.
    pub fn try_new(rpm: u64, tpm: u64, rpd: u64, preemptive_pct: u8) -> Result<Self, PolicyError> {
        let limits = Self {
            rpm,
            tpm,
            rpd,
            preemptive_pct,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Validates that all limits are positive and `preemptive_pct` is in `1..=100`.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.rpm == 0 {
            return Err(PolicyError::ZeroQuotaLimit("rpm"));
        }
        if self.tpm == 0 {
            return Err(PolicyError::ZeroQuotaLimit("tpm"));
        }
        if self.rpd == 0 {
            return Err(PolicyError::ZeroQuotaLimit("rpd"));
        }
        if !(1..=100).contains(&self.preemptive_pct) {
            return Err(PolicyError::InvalidPreemptivePct(self.preemptive_pct));
        }
        Ok(())
    }

    /// Returns `true` when `used / limit >= preemptive_pct / 100` using overflow-free
    /// `u128` cross-multiplication.
    #[must_use]
    pub fn is_preempted(&self, used: u64, limit: u64) -> bool {
        u128::from(used) * 100 >= u128::from(limit) * u128::from(self.preemptive_pct)
    }
}

/// Deterministic retry and exponential backoff policy (I-09).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_attempts: u8,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 100,
            max_delay_ms: 5_000,
        }
    }
}

impl RetryPolicy {
    /// Creates a validated retry policy (`max_attempts` in `1..=10`,
    /// `0 < base_delay_ms <= max_delay_ms`).
    pub fn try_new(
        max_attempts: u8,
        base_delay_ms: u64,
        max_delay_ms: u64,
    ) -> Result<Self, PolicyError> {
        let policy = Self {
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates retry attempt count and delay bounds.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !(MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS).contains(&self.max_attempts) {
            return Err(PolicyError::InvalidRetryMaxAttempts(self.max_attempts));
        }
        if self.base_delay_ms == 0
            || self.max_delay_ms == 0
            || self.base_delay_ms > self.max_delay_ms
        {
            return Err(PolicyError::InvalidRetryDelays {
                base_delay_ms: self.base_delay_ms,
                max_delay_ms: self.max_delay_ms,
            });
        }
        Ok(())
    }

    /// Returns `true` strictly for retryable HTTP statuses: `408`, `429`, and `500..=599`.
    /// Never retries any other 4xx client error (I-09).
    #[must_use]
    pub const fn retryable_status(status: u16) -> bool {
        matches!(status, 408 | 429 | 500..=599)
    }

    /// Computes a deterministic, overflow-safe exponential backoff delay with equal jitter
    /// in `[cap / 2, cap]`, guaranteed to satisfy `delay <= self.max_delay_ms`.
    #[must_use]
    pub fn backoff_ms(&self, attempt: u8, jitter_seed: u64) -> u64 {
        let shift = u32::from(attempt.saturating_sub(1)).min(63);
        let exp_delay = u128::from(self.base_delay_ms).saturating_mul(1u128 << shift);
        let cap = u64::try_from(exp_delay.min(u128::from(self.max_delay_ms)))
            .unwrap_or(self.max_delay_ms);
        if cap == 0 {
            return 0;
        }
        let half = cap / 2;
        let span = cap - half;
        let mixed =
            splitmix64(jitter_seed ^ u64::from(attempt).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // `span` is at most `(u64::MAX / 2) + 1`, so `span + 1` cannot overflow `u64`.
        let jitter = mixed % (span + 1);
        half + jitter
    }
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Circuit breaker thresholds governing failure isolation and half-open recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerPolicy {
    pub failure_threshold: u32,
    pub cooldown_ms: u64,
    pub half_open_probes: u32,
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            cooldown_ms: 30_000,
            half_open_probes: 1,
        }
    }
}

impl CircuitBreakerPolicy {
    /// Creates a validated circuit breaker policy where all thresholds are `>= 1`.
    pub fn try_new(
        failure_threshold: u32,
        cooldown_ms: u64,
        half_open_probes: u32,
    ) -> Result<Self, PolicyError> {
        let policy = Self {
            failure_threshold,
            cooldown_ms,
            half_open_probes,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates that all breaker thresholds are `>= 1`.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.failure_threshold == 0 {
            return Err(PolicyError::ZeroBreakerParam("failure_threshold"));
        }
        if self.cooldown_ms == 0 {
            return Err(PolicyError::ZeroBreakerParam("cooldown_ms"));
        }
        if self.half_open_probes == 0 {
            return Err(PolicyError::ZeroBreakerParam("half_open_probes"));
        }
        Ok(())
    }
}

/// Declarative routing rule for a canonical model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRule {
    pub name: String,
    pub canonical_model: String,
    pub priority: u32,
    pub spend_mode: SpendMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_budget_cap: Option<HardBudgetCap>,
    #[serde(default)]
    pub retry: RetryPolicy,
    #[serde(default)]
    pub breaker: CircuitBreakerPolicy,
    #[serde(default)]
    pub preferred_providers: Vec<String>,
}
