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
    ReleaseRequest, UpstreamOutcomeKind,
};
use kairem_storage::redis::TenantNamespace;
use ring::rand::{SecureRandom, SystemRandom};

static PROCESS_LEASE_NONCE: OnceLock<u64> = OnceLock::new();
static NEXT_LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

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
    /// Actual reconciled spend pushed cumulative tenant spend above its configured hard budget cap (`I-17`).
    BudgetCapExceeded {
        tenant: TenantNamespace,
        spent_micro_usd: u64,
        cap_micro_usd: u64,
    },
}

impl fmt::Display for OperatorAlert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyDisabled {
                tenant,
                provider_id,
                key_id,
                status,
            } => write!(
                f,
                "key disabled for tenant {} (provider={provider_id}, key_id={key_id}, status={status})",
                tenant.prefix()
            ),
            Self::BudgetCapExceeded {
                tenant,
                spent_micro_usd,
                cap_micro_usd,
            } => write!(
                f,
                "tenant {} actual spend ({spent_micro_usd} micro-USD) exceeded hard budget cap ({cap_micro_usd} micro-USD)",
                tenant.prefix()
            ),
        }
    }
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
    InvalidRequest,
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
            Self::InvalidRequest => f.write_str("invalid routing request parameters"),
            Self::InvalidQuotaKey => {
                f.write_str("invalid tenant namespace or quota key parameters (I-03)")
            }
        }
    }
}

impl std::error::Error for RouteError {}

pub(crate) fn map_store_error(err: QuotaStoreError) -> RouteError {
    match err {
        QuotaStoreError::PermissionDenied
        | QuotaStoreError::StoreUnavailable
        | QuotaStoreError::ProtocolError
        | QuotaStoreError::CrossTenantKey
        | QuotaStoreError::DuplicateLease => RouteError::BudgetStoreUnavailable,
        QuotaStoreError::InvalidInput(_) => RouteError::InvalidRequest,
        QuotaStoreError::InvalidKey(_) => RouteError::InvalidQuotaKey,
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

/// Cancel/drop-safe RAII guard ensuring an acquired lease's budget reservation and half-open probe
/// slot are released if dispatch is cancelled, panics, or fails prior to normal settlement.
struct LeaseGuard<S: QuotaStore + Clone + Send + Sync + 'static> {
    store: S,
    release_req: Option<ReleaseRequest>,
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> LeaseGuard<S> {
    fn new(store: S, release_req: ReleaseRequest) -> Self {
        Self {
            store,
            release_req: Some(release_req),
        }
    }

    fn disarm(&mut self) {
        self.release_req = None;
    }

    async fn release_now(&mut self) {
        if let Some(release_req) = self.release_req.take() {
            let _ = self.store.release_lease(&release_req).await;
        }
    }
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> Drop for LeaseGuard<S> {
    fn drop(&mut self) {
        if let Some(release_req) = self.release_req.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let store = self.store.clone();
            handle.spawn(async move {
                let _ = store.release_lease(&release_req).await;
            });
        }
    }
}

/// Quota-aware, fail-closed, deterministic LLM router backed by a wait-free [`RouterHandle`]
/// and an atomic [`QuotaStore`].
#[derive(Clone)]
pub struct Router<S: QuotaStore + Clone + Send + Sync + 'static> {
    handle: RouterHandle,
    store: S,
    preemptive_pct: u8,
    use_system_clock: bool,
    apply_backoff_sleep: bool,
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> Router<S> {
    /// Creates a production [`Router`] using the real wall-clock (`SystemTime::now()`) and
    /// real retry backoff sleeping (`apply_backoff_sleep = true`), with the default 85%
    /// pre-emptive rotation threshold.
    #[must_use]
    pub fn new(handle: RouterHandle, store: S) -> Self {
        Self {
            handle,
            store,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            use_system_clock: true,
            apply_backoff_sleep: true,
        }
    }

    /// Creates a deterministic [`Router`] driven by caller-supplied virtual timestamps
    /// (`req.now_ms`, advancing by `delay_ms` without sleeping) for offline tests.
    #[must_use]
    pub fn with_virtual_clock(handle: RouterHandle, store: S) -> Self {
        Self {
            handle,
            store,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            use_system_clock: false,
            apply_backoff_sleep: false,
        }
    }

    /// Configures whether retry backoff delays actually sleep via `tokio::time::sleep`.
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

        let has_unconfigured_paid_fallback = rule.spend_mode == SpendMode::FreeThenPaid
            && rule.hard_budget_cap.is_none()
            && snapshot
                .registry
                .candidates(&rule.canonical_model, req.tenant_id, &req.required)
                .iter()
                .any(|ep| ep.cost_tier == CostTier::Tier2Paid);

        if candidates.is_empty() {
            if has_unconfigured_paid_fallback {
                return Err(RouteError::BudgetCapUnset);
            }
            return Err(RouteError::NoEligibleCandidate);
        }

        let estimated_tokens = req
            .estimated_prompt_tokens
            .checked_add(req.max_output_tokens)
            .ok_or(RouteError::InvalidRequest)?;
        let budget_cap_micro_usd = rule.hard_budget_cap.map(|c| c.micro_usd());

        let mut now_ms = req.now_ms;
        let mut attempt: u8 = 0;
        let mut start_idx: usize = 0;
        let mut last_status: Option<u16> = None;
        let mut alerts: Vec<OperatorAlert> = Vec::new();

        loop {
            if self.use_system_clock {
                now_ms = current_unix_ms();
            }

            let mut leased_target: Option<(usize, &ModelEndpoint, u64, String, LeaseGuard<S>)> =
                None;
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
                        let guard = LeaseGuard::new(
                            self.store.clone(),
                            ReleaseRequest {
                                tenant: req.tenant,
                                provider_id: ep.provider_id.clone(),
                                key_id: ep.key_id.clone(),
                                lease_id: lease_id.clone(),
                            },
                        );
                        leased_target = Some((idx, ep, reserved_micro_usd, lease_id, guard));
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

            let Some((chosen_idx, ep, reserved_micro_usd, lease_id, mut guard)) = leased_target
            else {
                if !alerts.is_empty()
                    && let Some(status) = last_status
                {
                    return Err(RouteError::RetriesExhausted {
                        last_status: status,
                        attempts: attempt,
                        alerts,
                    });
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
                if has_unconfigured_paid_fallback {
                    return Err(RouteError::BudgetCapUnset);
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
                        match ep
                            .pricing
                            .worst_case_micro_usd(actual_prompt_tokens, actual_output_tokens)
                        {
                            Some(cost) => cost,
                            None => {
                                guard.release_now().await;
                                return Err(RouteError::PricingOverflow);
                            }
                        }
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
                    let outcome_res = match self.store.record_outcome(&outcome_req).await {
                        Ok(res) => {
                            guard.disarm();
                            res
                        }
                        Err(err) => {
                            guard.release_now().await;
                            return Err(map_store_error(err));
                        }
                    };

                    if outcome_res.budget_cap_exceeded
                        && let Some(cap_micro_usd) = budget_cap_micro_usd
                    {
                        alerts.push(OperatorAlert::BudgetCapExceeded {
                            tenant: req.tenant,
                            spent_micro_usd: outcome_res.new_spent_micro_usd,
                            cap_micro_usd,
                        });
                    }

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
                        match ep
                            .pricing
                            .worst_case_micro_usd(actual_prompt_tokens, actual_output_tokens)
                        {
                            Some(cost) => cost,
                            None => {
                                guard.release_now().await;
                                return Err(RouteError::PricingOverflow);
                            }
                        }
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
                    let outcome_res = match self.store.record_outcome(&outcome_req).await {
                        Ok(res) => {
                            guard.disarm();
                            res
                        }
                        Err(err) => {
                            guard.release_now().await;
                            return Err(map_store_error(err));
                        }
                    };

                    if outcome_res.key_disabled_alert {
                        alerts.push(OperatorAlert::KeyDisabled {
                            tenant: req.tenant,
                            provider_id: ep.provider_id.clone(),
                            key_id: ep.key_id.clone(),
                            status,
                        });
                    }
                    if outcome_res.budget_cap_exceeded
                        && let Some(cap_micro_usd) = budget_cap_micro_usd
                    {
                        alerts.push(OperatorAlert::BudgetCapExceeded {
                            tenant: req.tenant,
                            spent_micro_usd: outcome_res.new_spent_micro_usd,
                            cap_micro_usd,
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
                    if !self.use_system_clock {
                        now_ms = now_ms.saturating_add(delay_ms);
                    }
                    start_idx = (chosen_idx + 1) % candidates.len();
                }
            }
        }
    }
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> fmt::Debug for Router<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Router")
            .field("handle", &self.handle)
            .field("preemptive_pct", &self.preemptive_pct)
            .field("use_system_clock", &self.use_system_clock)
            .field("apply_backoff_sleep", &self.apply_backoff_sleep)
            .finish()
    }
}
