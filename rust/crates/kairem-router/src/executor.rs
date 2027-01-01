//! Fail-closed, quota-aware, retry-guarded routing executor (ADR-004, ADR-006, I-09, I-17, I-18).

use std::fmt;
use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kairem_profiles::{DEFAULT_PREEMPTIVE_PCT, RetryPolicy, SpendMode};
use kairem_registry::{CostTier, ModelEndpoint, RequiredCapabilities};
use kairem_storage::lua::{
    DEFAULT_LEASE_TTL_MS, LeaseOutcome, LeaseRequest, OutcomeRequest, QuotaStore, QuotaStoreError,
    UpstreamOutcomeKind,
};
use kairem_storage::redis::TenantNamespace;
use ring::rand::{SecureRandom, SystemRandom};

static PROCESS_LEASE_NONCE: OnceLock<u64> = OnceLock::new();
static NEXT_LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

fn process_lease_nonce() -> u64 {
    *PROCESS_LEASE_NONCE.get_or_init(|| {
        let mut bytes = [0_u8; 8];
        if SystemRandom::new().fill(&mut bytes).is_ok() {
            u64::from_be_bytes(bytes)
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0x9e37_79b9_7f4a_7c15, |d| d.as_nanos() as u64)
        }
    })
}

fn next_lease_id(attempt: u8) -> String {
    let nonce = process_lease_nonce();
    let seq = NEXT_LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("rt-{nonce:016x}-{seq}-a{attempt}")
}

use crate::selector::{can_retry, ordered_candidates};
use crate::snapshot::RouterHandle;

/// Input parameters for a single routing dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRequest {
    pub tenant: TenantNamespace,
    pub tenant_id: [u8; 16],
    pub canonical_model: String,
    pub required: RequiredCapabilities,
    pub estimated_prompt_tokens: u64,
    pub max_output_tokens: u64,
    pub prefix_fingerprint: Option<[u8; 32]>,
    pub now_ms: u64,
    pub jitter_seed: u64,
}

/// Redacted operator alert emitted during dispatch (zero secrets or prompt contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorAlert {
    /// Upstream returned `401` or `403`, permanently disabling the credential key.
    KeyDisabled {
        tenant: TenantNamespace,
        provider_id: String,
        key_id: String,
        status: u16,
    },
}

/// Selected upstream endpoint leased for an individual dispatch attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedTarget<'a> {
    pub endpoint: &'a ModelEndpoint,
    pub attempt: u8,
    pub reserved_micro_usd: u64,
}

/// Outcome returned by the caller's upstream transport invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamOutcome<T> {
    Success {
        value: T,
        actual_prompt_tokens: u64,
        actual_output_tokens: u64,
    },
    Failed {
        status: u16,
        first_byte_emitted: bool,
        actual_prompt_tokens: u64,
        actual_output_tokens: u64,
    },
}

/// Successful routing dispatch result with exact micro-USD accounting and collected alerts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchResult<T> {
    pub value: T,
    pub provider_id: String,
    pub key_id: String,
    pub cost_tier: CostTier,
    pub attempts: u8,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: u64,
    pub refunded_micro_usd: u64,
    pub alerts: Vec<OperatorAlert>,
}

/// Redacted routing error (never includes raw secrets, keys, or prompt payloads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteError {
    UnknownModel,
    NoEligibleCandidate,
    BudgetCapUnset,
    BudgetExceeded,
    BudgetStoreUnavailable,
    PricingOverflow,
    UpstreamNonRetryable {
        status: u16,
        alerts: Vec<OperatorAlert>,
    },
    UpstreamFailedAfterFirstByte {
        status: u16,
        alerts: Vec<OperatorAlert>,
    },
    RetriesExhausted {
        last_status: u16,
        attempts: u8,
        alerts: Vec<OperatorAlert>,
    },
    InvalidQuotaKey,
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownModel => f.write_str("no routing policy found for canonical model"),
            Self::NoEligibleCandidate => f.write_str(
                "no eligible upstream endpoint satisfies policy, tier, and capabilities",
            ),
            Self::BudgetCapUnset => {
                f.write_str("paid routing requires an explicit hard budget cap (I-17)")
            }
            Self::BudgetExceeded => {
                f.write_str("tenant hard budget cap exceeded; paid dispatch refused (I-17)")
            }
            Self::BudgetStoreUnavailable => {
                f.write_str("quota/budget store unavailable; failing closed (I-17)")
            }
            Self::PricingOverflow => {
                f.write_str("request worst-case cost overflowed micro-USD accounting bounds")
            }
            Self::UpstreamNonRetryable { status, .. } => {
                write!(
                    f,
                    "upstream returned non-retryable HTTP status {status} (I-09)"
                )
            }
            Self::UpstreamFailedAfterFirstByte { status, .. } => {
                write!(
                    f,
                    "upstream failed with HTTP status {status} after first byte emitted (I-09)"
                )
            }
            Self::RetriesExhausted {
                last_status,
                attempts,
                ..
            } => write!(
                f,
                "upstream retries exhausted after {attempts} attempt(s) (last status {last_status})"
            ),
            Self::InvalidQuotaKey => {
                f.write_str("invalid tenant namespace or quota key parameters (I-03)")
            }
        }
    }
}

impl std::error::Error for RouteError {}

fn map_store_error(err: QuotaStoreError) -> RouteError {
    match err {
        QuotaStoreError::StoreUnavailable | QuotaStoreError::ProtocolError => {
            RouteError::BudgetStoreUnavailable
        }
        QuotaStoreError::InvalidKey(_)
        | QuotaStoreError::InvalidInput(_)
        | QuotaStoreError::CrossTenantKey
        | QuotaStoreError::PermissionDenied
        | QuotaStoreError::DuplicateLease => RouteError::InvalidQuotaKey,
    }
}

fn classify_failure_outcome(status: u16) -> UpstreamOutcomeKind {
    if status == 401 || status == 403 {
        UpstreamOutcomeKind::PermanentAuthError
    } else if RetryPolicy::retryable_status(status) {
        UpstreamOutcomeKind::TransientError
    } else {
        // Client errors such as 400/404/422 are not upstream credential outages; reconcile budget
        // without opening the key's circuit breaker or disabling the key.
        UpstreamOutcomeKind::Success
    }
}

/// Quota-aware, fail-closed, deterministic LLM router backed by a wait-free [`RouterHandle`]
/// and an atomic [`QuotaStore`].
#[derive(Clone)]
pub struct Router<S: QuotaStore> {
    handle: RouterHandle,
    store: S,
    preemptive_pct: u8,
    apply_backoff_sleep: bool,
}

impl<S: QuotaStore> Router<S> {
    /// Creates a new [`Router`] with the default 85% pre-emptive rotation threshold and
    /// deterministic virtual backoff clock advancement (`apply_backoff_sleep = false`).
    #[must_use]
    pub fn new(handle: RouterHandle, store: S) -> Self {
        Self {
            handle,
            store,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            apply_backoff_sleep: false,
        }
    }

    /// Configures whether retry backoff delays actually sleep via `tokio::time::sleep` in
    /// addition to advancing the deterministic attempt timestamp.
    #[must_use]
    pub const fn with_backoff_sleep(mut self, apply_backoff_sleep: bool) -> Self {
        self.apply_backoff_sleep = apply_backoff_sleep;
        self
    }

    /// Configures the pre-emptive Tier-1 rotation threshold percentage (`1..=100`).
    #[must_use]
    pub const fn with_preemptive_pct(mut self, preemptive_pct: u8) -> Self {
        self.preemptive_pct = preemptive_pct;
        self
    }

    /// Returns a reference to the wait-free [`RouterHandle`].
    #[must_use]
    pub fn handle(&self) -> &RouterHandle {
        &self.handle
    }

    /// Returns a reference to the underlying [`QuotaStore`].
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Routes `req` through pre-flight atomic leasing/reservation, upstream invocation,
    /// post-outcome reconciliation, circuit-breaker updates, and `I-09`-compliant retry/failover.
    pub async fn dispatch<T, F, Fut>(
        &self,
        req: &RouteRequest,
        mut call_upstream: F,
    ) -> Result<DispatchResult<T>, RouteError>
    where
        F: FnMut(SelectedTarget<'_>) -> Fut,
        Fut: Future<Output = UpstreamOutcome<T>>,
    {
        // Enforce tenant_id <-> TenantNamespace consistency (I-03).
        match TenantNamespace::try_new(req.tenant_id) {
            Ok(expected) if expected == req.tenant => {}
            _ => return Err(RouteError::InvalidQuotaKey),
        }

        let snapshot = self.handle.load();
        let rule = snapshot
            .policy
            .rule_for(&req.canonical_model)
            .ok_or(RouteError::UnknownModel)?;

        let candidates = ordered_candidates(
            rule,
            &snapshot.registry,
            req.tenant_id,
            &req.required,
            req.prefix_fingerprint.as_ref(),
        )?;

        if candidates.is_empty() {
            if rule.spend_mode == SpendMode::FreeThenPaid && rule.hard_budget_cap.is_none() {
                let any_matching = snapshot.registry.candidates(
                    &rule.canonical_model,
                    req.tenant_id,
                    &req.required,
                );
                if any_matching
                    .iter()
                    .any(|ep| ep.cost_tier == CostTier::Tier2Paid)
                {
                    return Err(RouteError::BudgetCapUnset);
                }
            }
            return Err(RouteError::NoEligibleCandidate);
        }

        let estimated_tokens = req
            .estimated_prompt_tokens
            .saturating_add(req.max_output_tokens);
        let budget_cap_micro_usd = rule.hard_budget_cap.map(|c| c.micro_usd());

        let mut now_ms = req.now_ms;
        let mut attempt: u8 = 0;
        let mut start_idx: usize = 0;
        let mut last_status: Option<u16> = None;
        let mut alerts: Vec<OperatorAlert> = Vec::new();

        loop {
            let mut leased_target: Option<(usize, &ModelEndpoint, u64, String)> = None;
            let mut saw_budget_exceeded = false;

            for offset in 0..candidates.len() {
                let idx = (start_idx + offset) % candidates.len();
                let ep = candidates[idx];
                let is_paid = ep.cost_tier == CostTier::Tier2Paid;

                let reserve_micro_usd = if is_paid {
                    ep.pricing
                        .worst_case_micro_usd(req.estimated_prompt_tokens, req.max_output_tokens)
                        .ok_or(RouteError::PricingOverflow)?
                } else {
                    0
                };

                let lease_id = next_lease_id(attempt.saturating_add(1));
                let lease_req = LeaseRequest {
                    tenant: req.tenant,
                    provider_id: ep.provider_id.clone(),
                    key_id: ep.key_id.clone(),
                    lease_id: lease_id.clone(),
                    lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
                    now_ms,
                    rpm_limit: Some(ep.quota.rpm),
                    tpm_limit: Some(ep.quota.tpm),
                    rpd_limit: Some(ep.quota.rpd),
                    estimated_tokens,
                    preemptive_pct: self.preemptive_pct,
                    half_open_probes: rule.breaker.half_open_probes,
                    is_paid,
                    budget_cap_micro_usd,
                    reserve_micro_usd,
                };

                let lease_outcome = match self.store.lease_and_reserve(&lease_req).await {
                    Ok(outcome) => outcome,
                    Err(err) => return Err(map_store_error(err)),
                };

                match lease_outcome {
                    LeaseOutcome::Leased { reserved_micro_usd } => {
                        leased_target = Some((idx, ep, reserved_micro_usd, lease_id));
                        break;
                    }
                    LeaseOutcome::Preempted85Pct
                    | LeaseOutcome::RateLimited
                    | LeaseOutcome::Cooldown { .. }
                    | LeaseOutcome::KeyDisabled => {
                        continue;
                    }
                    LeaseOutcome::CapUnset => {
                        return Err(RouteError::BudgetCapUnset);
                    }
                    LeaseOutcome::BudgetExceeded { .. } => {
                        saw_budget_exceeded = true;
                        continue;
                    }
                }
            }

            let Some((chosen_idx, ep, reserved_micro_usd, lease_id)) = leased_target else {
                if rule.spend_mode == SpendMode::FreeThenPaid && rule.hard_budget_cap.is_none() {
                    return Err(RouteError::BudgetCapUnset);
                }
                if saw_budget_exceeded {
                    return Err(RouteError::BudgetExceeded);
                }
                if let Some(status) = last_status {
                    return Err(RouteError::RetriesExhausted {
                        last_status: status,
                        attempts: attempt,
                        alerts,
                    });
                }
                return Err(RouteError::NoEligibleCandidate);
            };

            attempt = attempt.saturating_add(1);
            let target = SelectedTarget {
                endpoint: ep,
                attempt,
                reserved_micro_usd,
            };

            let upstream_outcome = call_upstream(target).await;

            match upstream_outcome {
                UpstreamOutcome::Success {
                    value,
                    actual_prompt_tokens,
                    actual_output_tokens,
                } => {
                    let actual_micro_usd = if ep.cost_tier == CostTier::Tier2Paid {
                        ep.pricing
                            .worst_case_micro_usd(actual_prompt_tokens, actual_output_tokens)
                            .ok_or(RouteError::PricingOverflow)?
                    } else {
                        0
                    };
                    let actual_tokens = actual_prompt_tokens.saturating_add(actual_output_tokens);
                    let outcome_req = OutcomeRequest {
                        tenant: req.tenant,
                        provider_id: ep.provider_id.clone(),
                        key_id: ep.key_id.clone(),
                        lease_id,
                        now_ms,
                        reserved_micro_usd,
                        actual_micro_usd,
                        budget_cap_micro_usd,
                        estimated_tokens,
                        actual_tokens,
                        outcome: UpstreamOutcomeKind::Success,
                        failure_threshold: rule.breaker.failure_threshold,
                        cooldown_ms: rule.breaker.cooldown_ms,
                    };
                    let outcome_res = self
                        .store
                        .record_outcome(&outcome_req)
                        .await
                        .map_err(map_store_error)?;

                    return Ok(DispatchResult {
                        value,
                        provider_id: ep.provider_id.clone(),
                        key_id: ep.key_id.clone(),
                        cost_tier: ep.cost_tier,
                        attempts: attempt,
                        reserved_micro_usd,
                        actual_micro_usd,
                        refunded_micro_usd: outcome_res.refunded_micro_usd,
                        alerts,
                    });
                }
                UpstreamOutcome::Failed {
                    status,
                    first_byte_emitted,
                    actual_prompt_tokens,
                    actual_output_tokens,
                } => {
                    let actual_micro_usd = if ep.cost_tier == CostTier::Tier2Paid {
                        ep.pricing
                            .worst_case_micro_usd(actual_prompt_tokens, actual_output_tokens)
                            .ok_or(RouteError::PricingOverflow)?
                    } else {
                        0
                    };
                    let actual_tokens = actual_prompt_tokens.saturating_add(actual_output_tokens);
                    let outcome_kind = classify_failure_outcome(status);
                    let outcome_req = OutcomeRequest {
                        tenant: req.tenant,
                        provider_id: ep.provider_id.clone(),
                        key_id: ep.key_id.clone(),
                        lease_id,
                        now_ms,
                        reserved_micro_usd,
                        actual_micro_usd,
                        budget_cap_micro_usd,
                        estimated_tokens,
                        actual_tokens,
                        outcome: outcome_kind,
                        failure_threshold: rule.breaker.failure_threshold,
                        cooldown_ms: rule.breaker.cooldown_ms,
                    };
                    let outcome_res = self
                        .store
                        .record_outcome(&outcome_req)
                        .await
                        .map_err(map_store_error)?;

                    if outcome_res.key_disabled_alert {
                        alerts.push(OperatorAlert::KeyDisabled {
                            tenant: req.tenant,
                            provider_id: ep.provider_id.clone(),
                            key_id: ep.key_id.clone(),
                            status,
                        });
                    }

                    // Strict I-09 guard: zero retry or failover after first byte is emitted.
                    if first_byte_emitted {
                        return Err(RouteError::UpstreamFailedAfterFirstByte { status, alerts });
                    }

                    // Strict I-09 guard: never retry non-retryable statuses (e.g. 400/401/403/404/422).
                    if !RetryPolicy::retryable_status(status) {
                        return Err(RouteError::UpstreamNonRetryable { status, alerts });
                    }

                    last_status = Some(status);

                    if !can_retry(first_byte_emitted, attempt, rule.retry.max_attempts, status) {
                        return Err(RouteError::RetriesExhausted {
                            last_status: status,
                            attempts: attempt,
                            alerts,
                        });
                    }

                    let delay_ms = rule.retry.backoff_ms(attempt, req.jitter_seed);
                    if self.apply_backoff_sleep && delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    now_ms = now_ms.saturating_add(delay_ms);
                    start_idx = (chosen_idx + 1) % candidates.len();
                }
            }
        }
    }
}

impl<S: QuotaStore> fmt::Debug for Router<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Router")
            .field("handle", &self.handle)
            .field("preemptive_pct", &self.preemptive_pct)
            .field("apply_backoff_sleep", &self.apply_backoff_sleep)
            .finish()
    }
}
