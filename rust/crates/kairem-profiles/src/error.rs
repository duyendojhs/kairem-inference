//! Error types for policy validation and compilation.

use std::fmt;

/// Errors returned when validating or compiling routing profiles and policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Failed to parse policy JSON.
    InvalidJson(String),
    /// Hard budget cap must be strictly greater than zero micro-USD.
    ZeroBudgetCap,
    /// Preemptive quota percentage must be within `1..=100`.
    InvalidPreemptivePct(u8),
    /// Quota limit field must be strictly greater than zero.
    ZeroQuotaLimit(&'static str),
    /// Retry max attempts must be within `1..=10`.
    InvalidRetryMaxAttempts(u8),
    /// Retry base/max delay values are invalid (`base_delay_ms == 0`, `max_delay_ms == 0`, or `base_delay_ms > max_delay_ms`).
    InvalidRetryDelays {
        base_delay_ms: u64,
        max_delay_ms: u64,
    },
    /// Circuit breaker parameter must be strictly greater than zero.
    ZeroBreakerParam(&'static str),
    /// Routing rule name cannot be empty or whitespace-only.
    EmptyRuleName,
    /// Duplicate routing rule name within a policy.
    DuplicateRuleName(String),
    /// Routing rule canonical model cannot be empty or whitespace-only.
    EmptyCanonicalModel { rule_name: String },
    /// Preferred provider entry cannot be empty or whitespace-only.
    EmptyPreferredProvider { rule_name: String },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(msg) => write!(f, "invalid policy JSON: {msg}"),
            Self::ZeroBudgetCap => write!(f, "hard budget cap must be greater than zero"),
            Self::InvalidPreemptivePct(pct) => {
                write!(f, "preemptive_pct must be in 1..=100, got {pct}")
            }
            Self::ZeroQuotaLimit(field) => write!(f, "quota limit '{field}' must be > 0"),
            Self::InvalidRetryMaxAttempts(n) => {
                write!(f, "retry max_attempts must be in 1..=10, got {n}")
            }
            Self::InvalidRetryDelays {
                base_delay_ms,
                max_delay_ms,
            } => write!(
                f,
                "invalid retry delays: base_delay_ms={base_delay_ms}, max_delay_ms={max_delay_ms}"
            ),
            Self::ZeroBreakerParam(field) => {
                write!(f, "circuit breaker '{field}' must be >= 1")
            }
            Self::EmptyRuleName => write!(f, "routing rule name must not be empty"),
            Self::DuplicateRuleName(name) => write!(f, "duplicate routing rule name: '{name}'"),
            Self::EmptyCanonicalModel { rule_name } => {
                write!(
                    f,
                    "routing rule '{rule_name}' canonical_model must not be empty"
                )
            }
            Self::EmptyPreferredProvider { rule_name } => {
                write!(
                    f,
                    "routing rule '{rule_name}' contains an empty preferred provider"
                )
            }
        }
    }
}

impl std::error::Error for PolicyError {}
