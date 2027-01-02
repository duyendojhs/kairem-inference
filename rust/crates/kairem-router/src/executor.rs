//! Fail-closed, quota-aware, retry-guarded routing executor (ADR-004, ADR-006, I-09, I-17, I-18).

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kairem_profiles::{DEFAULT_PREEMPTIVE_PCT, RetryPolicy, SpendMode};
use kairem_registry::{CostTier, ModelEndpoint, RequiredCapabilities};
use kairem_storage::lua::{
    LeaseOutcome, LeaseRequest, MAX_LUA_SAFE_INT, OutcomeRequest, OutcomeResult, QuotaStore,
    QuotaStoreError, ReleaseRequest, UpstreamOutcomeKind,
};
use kairem_storage::outbox::{
    PendingSettlementRecord, ReconcileReport, SettlementOutbox, SettlementOutboxError,
    reconcile_pending_settlements,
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

use crate::selector::{
    DEFAULT_LEASE_TTL_MARGIN_MS, DEFAULT_MAX_REQUEST_TIMEOUT_MS, can_retry,
    lease_ttl_for_timeout_ms, ordered_candidates,
};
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
    /// Post-dispatch paid settlement failed after bounded retry; reservation remains locked fail-closed (`I-17`).
    SettlementPending {
        tenant: TenantNamespace,
        provider_id: String,
        key_id: String,
        lease_id: String,
        actual_micro_usd: u64,
    },
    /// Durable settlement outbox failed to persist a pending paid settlement; paid routing tripped fail-closed (`I-17`).
    OutboxUnavailable {
        tenant: TenantNamespace,
        provider_id: String,
        key_id: String,
        lease_id: String,
        actual_micro_usd: u64,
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
            Self::SettlementPending {
                tenant,
                provider_id,
                key_id,
                lease_id,
                actual_micro_usd,
            } => write!(
                f,
                "paid settlement pending reconciliation for tenant {} (provider={provider_id}, key_id={key_id}, lease_id={lease_id}, actual_micro_usd={actual_micro_usd})",
                tenant.prefix()
            ),
            Self::OutboxUnavailable {
                tenant,
                provider_id,
                key_id,
                lease_id,
                actual_micro_usd,
            } => write!(
                f,
                "durable settlement outbox unavailable for tenant {} (provider={provider_id}, key_id={key_id}, lease_id={lease_id}, actual_micro_usd={actual_micro_usd})",
                tenant.prefix()
            ),
        }
    }
}

/// Selected upstream endpoint leased for an individual dispatch attempt.
#[derive(Clone, Debug)]
pub struct SelectedTarget<'a> {
    pub endpoint: &'a ModelEndpoint,
    pub attempt: u8,
    pub reserved_micro_usd: u64,
    first_byte_emitted: Arc<AtomicBool>,
}

impl SelectedTarget<'_> {
    /// Marks that at least one response byte has been emitted to the downstream client (`I-09`, `I-17`).
    pub fn mark_first_byte_emitted(&self) {
        self.first_byte_emitted.store(true, Ordering::Release);
    }

    /// Returns `true` if [`SelectedTarget::mark_first_byte_emitted`] has been called on this attempt.
    #[must_use]
    pub fn was_first_byte_emitted(&self) -> bool {
        self.first_byte_emitted.load(Ordering::Acquire)
    }

    /// Returns a shared handle to this attempt's first-byte latch flag.
    #[must_use]
    pub fn first_byte_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.first_byte_emitted)
    }
}

impl PartialEq for SelectedTarget<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint
            && self.attempt == other.attempt
            && self.reserved_micro_usd == other.reserved_micro_usd
            && self.was_first_byte_emitted() == other.was_first_byte_emitted()
    }
}

impl Eq for SelectedTarget<'_> {}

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
    SettlementFailed {
        alerts: Vec<OperatorAlert>,
    },
    SettlementOutboxUnavailable {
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
            Self::SettlementFailed { .. } => f.write_str(
                "post-dispatch paid settlement failed; reservation kept fail-closed (I-17)",
            ),
            Self::SettlementOutboxUnavailable { .. } => f.write_str(
                "durable settlement outbox unavailable; paid routing failed closed (I-17)",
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
///
/// For paid streams where at least one response byte was already emitted (`is_paid && first_byte_emitted`),
/// `Drop` intentionally does NOT refund the reservation to 0 (fail-closed per `I-17`).
struct LeaseGuard<S: QuotaStore + Clone + Send + Sync + 'static> {
    store: S,
    release_req: Option<ReleaseRequest>,
    is_paid: bool,
    first_byte_emitted: Arc<AtomicBool>,
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> LeaseGuard<S> {
    fn new(
        store: S,
        release_req: ReleaseRequest,
        is_paid: bool,
        first_byte_emitted: Arc<AtomicBool>,
    ) -> Self {
        Self {
            store,
            release_req: Some(release_req),
            is_paid,
            first_byte_emitted,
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
        if self.is_paid && self.first_byte_emitted.load(Ordering::Acquire) {
            // Post-first-byte paid cancel protection (I-17): keep paid reservation locked
            // conservatively until reconciliation/TTL so clients cannot bypass billing by dropping.
            self.release_req = None;
            return;
        }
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

struct LeasedTarget<'a, S: QuotaStore + Clone + Send + Sync + 'static> {
    idx: usize,
    endpoint: &'a ModelEndpoint,
    reserved_micro_usd: u64,
    lease_id: String,
    first_byte_flag: Arc<AtomicBool>,
    guard: LeaseGuard<S>,
}

const MAX_OUTBOX_SPILL_RECORDS: usize = 1_024;

/// Quota-aware, fail-closed, deterministic LLM router backed by a wait-free [`RouterHandle`]
/// and an atomic [`QuotaStore`].
#[derive(Clone)]
pub struct Router<S: QuotaStore + Clone + Send + Sync + 'static> {
    handle: RouterHandle,
    store: S,
    outbox: Option<Arc<dyn SettlementOutbox>>,
    outbox_failure_epoch: Arc<AtomicU64>,
    outbox_next_epoch: Arc<AtomicU64>,
    outbox_spill: Arc<Mutex<Vec<PendingSettlementRecord>>>,
    preemptive_pct: u8,
    max_request_timeout_ms: u64,
    use_system_clock: bool,
    apply_backoff_sleep: bool,
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> Router<S> {
    /// Creates a production [`Router`] using the real wall-clock (`SystemTime::now()`) and
    /// real retry backoff sleeping (`apply_backoff_sleep = true`), with the default 85%
    /// pre-emptive rotation threshold and [`DEFAULT_MAX_REQUEST_TIMEOUT_MS`].
    #[must_use]
    pub fn new(handle: RouterHandle, store: S) -> Self {
        Self {
            handle,
            store,
            outbox: None,
            outbox_failure_epoch: Arc::new(AtomicU64::new(0)),
            outbox_next_epoch: Arc::new(AtomicU64::new(0)),
            outbox_spill: Arc::new(Mutex::new(Vec::new())),
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            max_request_timeout_ms: DEFAULT_MAX_REQUEST_TIMEOUT_MS,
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
            outbox: None,
            outbox_failure_epoch: Arc::new(AtomicU64::new(0)),
            outbox_next_epoch: Arc::new(AtomicU64::new(0)),
            outbox_spill: Arc::new(Mutex::new(Vec::new())),
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            max_request_timeout_ms: DEFAULT_MAX_REQUEST_TIMEOUT_MS,
            use_system_clock: false,
            apply_backoff_sleep: false,
        }
    }

    /// Attaches a durable [`SettlementOutbox`] so failed post-dispatch paid settlements and
    /// post-dispatch paid pricing overflows are persisted for background reconciliation (`I-17`).
    #[must_use]
    pub fn with_settlement_outbox<O: SettlementOutbox + 'static>(mut self, outbox: O) -> Self {
        self.outbox = Some(Arc::new(outbox));
        self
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

    /// Configures the maximum per-attempt upstream request timeout in milliseconds (clamped `>= 1`).
    #[must_use]
    pub const fn with_max_request_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.max_request_timeout_ms = if timeout_ms == 0 { 1 } else { timeout_ms };
        self
    }

    /// Returns the configured maximum per-attempt upstream request timeout in milliseconds.
    #[must_use]
    pub const fn max_request_timeout_ms(&self) -> u64 {
        self.max_request_timeout_ms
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

    /// Returns a reference to the attached durable [`SettlementOutbox`], if configured.
    #[must_use]
    pub fn outbox(&self) -> Option<&Arc<dyn SettlementOutbox>> {
        self.outbox.as_ref()
    }

    /// Returns the number of pending settlement records currently buffered in the in-memory
    /// fail-closed spill queue awaiting durable persistence into [`SettlementOutbox`].
    #[must_use]
    pub fn outbox_spill_len(&self) -> usize {
        self.outbox_spill
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns `true` if a prior settlement outbox persistence failure tripped paid fail-closed mode.
    #[must_use]
    pub fn is_outbox_degraded(&self) -> bool {
        self.outbox_failure_epoch.load(Ordering::Acquire) != 0
    }

    /// Explicitly clears the outbox-degraded fail-closed latch (e.g. after operator recovery).
    pub fn clear_outbox_degraded(&self) {
        self.outbox_failure_epoch.store(0, Ordering::Release);
    }

    fn record_outbox_failure(&self) {
        let epoch = self.outbox_next_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.outbox_failure_epoch.store(epoch, Ordering::Release);
    }

    fn push_outbox_spill(&self, record: PendingSettlementRecord) {
        let mut spill = self.outbox_spill.lock().unwrap_or_else(|e| e.into_inner());
        let already_present = spill.iter().any(|existing| {
            existing.tenant == record.tenant && existing.lease_id == record.lease_id
        });
        if !already_present && spill.len() < MAX_OUTBOX_SPILL_RECORDS {
            spill.push(record);
        }
    }

    fn requeue_outbox_spill(&self, records: Vec<PendingSettlementRecord>) {
        if records.is_empty() {
            return;
        }
        let mut spill = self.outbox_spill.lock().unwrap_or_else(|e| e.into_inner());
        for record in records {
            let already_present = spill.iter().any(|existing| {
                existing.tenant == record.tenant && existing.lease_id == record.lease_id
            });
            if !already_present && spill.len() < MAX_OUTBOX_SPILL_RECORDS {
                spill.push(record);
            }
        }
    }

    async fn flush_outbox_spill(
        &self,
        outbox: &Arc<dyn SettlementOutbox>,
    ) -> Result<(), SettlementOutboxError> {
        let drained = {
            let mut spill = self.outbox_spill.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *spill)
        };
        let mut iter = drained.into_iter();
        while let Some(record) = iter.next() {
            if let Err(err) = outbox.enqueue_pending(record.clone()).await {
                let mut remaining = Vec::with_capacity(1 + iter.len());
                remaining.push(record);
                remaining.extend(iter);
                self.requeue_outbox_spill(remaining);
                self.record_outbox_failure();
                return Err(err);
            }
        }
        Ok(())
    }

    /// Probes the attached [`SettlementOutbox::health_check`] after draining any spilled records
    /// and clears `outbox_degraded` via epoch CAS only if no newer failure occurred and spill is empty.
    pub async fn check_outbox_health(&self) -> Result<(), SettlementOutboxError> {
        let observed_epoch = self.outbox_failure_epoch.load(Ordering::Acquire);
        if let Some(ref outbox) = self.outbox {
            self.flush_outbox_spill(outbox).await?;
            match outbox.health_check().await {
                Ok(()) => {
                    if observed_epoch != 0 && self.outbox_spill_len() == 0 {
                        let _ = self.outbox_failure_epoch.compare_exchange(
                            observed_epoch,
                            0,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                    Ok(())
                }
                Err(err) => {
                    self.record_outbox_failure();
                    Err(err)
                }
            }
        } else {
            if observed_epoch != 0 && self.outbox_spill_len() == 0 {
                let _ = self.outbox_failure_epoch.compare_exchange(
                    observed_epoch,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            Ok(())
        }
    }

    /// Drains any spilled pending records into the durable [`SettlementOutbox`], reconciles pending
    /// settlements against the [`QuotaStore`], and clears `outbox_degraded` via epoch CAS ONLY when
    /// spill is empty, `report.failed == 0`, `outbox.health_check()` succeeds, and no concurrent
    /// outbox failure bumped the failure epoch.
    pub async fn reconcile_outbox(
        &self,
        now_ms: u64,
    ) -> Result<ReconcileReport, SettlementOutboxError> {
        let observed_epoch = self.outbox_failure_epoch.load(Ordering::Acquire);
        let Some(ref outbox) = self.outbox else {
            if observed_epoch != 0 && self.outbox_spill_len() == 0 {
                let _ = self.outbox_failure_epoch.compare_exchange(
                    observed_epoch,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            return Ok(ReconcileReport::default());
        };
        self.flush_outbox_spill(outbox).await?;
        let report = match reconcile_pending_settlements(outbox.as_ref(), &self.store, now_ms).await
        {
            Ok(report) => report,
            Err(err) => {
                self.record_outbox_failure();
                return Err(err);
            }
        };
        if report.failed == 0
            && self.outbox_spill_len() == 0
            && outbox.health_check().await.is_ok()
            && observed_epoch != 0
        {
            let _ = self.outbox_failure_epoch.compare_exchange(
                observed_epoch,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        Ok(report)
    }

    async fn enqueue_pending_settlement(
        &self,
        record: PendingSettlementRecord,
    ) -> Result<(), SettlementOutboxError> {
        if let Some(ref outbox) = self.outbox
            && let Err(err) = outbox.enqueue_pending(record.clone()).await
        {
            self.push_outbox_spill(record);
            self.record_outbox_failure();
            return Err(err);
        }
        Ok(())
    }

    async fn settle_outcome(
        &self,
        outcome_req: &OutcomeRequest,
        guard: &mut LeaseGuard<S>,
        alerts: &mut Vec<OperatorAlert>,
        is_paid: bool,
        first_byte_emitted: bool,
    ) -> Result<OutcomeResult, RouteError> {
        match self.store.record_outcome(outcome_req).await {
            Ok(res) => {
                guard.disarm();
                Ok(res)
            }
            Err(err) => {
                let fail_closed_paid =
                    outcome_req.actual_micro_usd > 0 || (is_paid && first_byte_emitted);
                if !fail_closed_paid {
                    guard.release_now().await;
                    return Err(map_store_error(err));
                }
                // Paid spend (or post-first-byte paid dispatch) already occurred: perform 1 bounded
                // idempotent retry by lease_id before failing closed.
                if let Ok(res) = self.store.record_outcome(outcome_req).await {
                    guard.disarm();
                    return Ok(res);
                }
                // Fail-closed (I-17): keep reservation locked and record durable pending settlement
                // so budget cannot be double-spent even if the Redis lease TTL expires before recovery.
                guard.disarm();
                if self
                    .enqueue_pending_settlement(PendingSettlementRecord::from_outcome_request(
                        outcome_req,
                    ))
                    .await
                    .is_err()
                {
                    alerts.push(OperatorAlert::OutboxUnavailable {
                        tenant: outcome_req.tenant,
                        provider_id: outcome_req.provider_id.clone(),
                        key_id: outcome_req.key_id.clone(),
                        lease_id: outcome_req.lease_id.clone(),
                        actual_micro_usd: outcome_req.actual_micro_usd,
                    });
                    return Err(RouteError::SettlementOutboxUnavailable {
                        alerts: std::mem::take(alerts),
                    });
                }
                alerts.push(OperatorAlert::SettlementPending {
                    tenant: outcome_req.tenant,
                    provider_id: outcome_req.provider_id.clone(),
                    key_id: outcome_req.key_id.clone(),
                    lease_id: outcome_req.lease_id.clone(),
                    actual_micro_usd: outcome_req.actual_micro_usd,
                });
                Err(RouteError::SettlementFailed {
                    alerts: std::mem::take(alerts),
                })
            }
        }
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
        let lease_ttl_ms =
            lease_ttl_for_timeout_ms(self.max_request_timeout_ms, DEFAULT_LEASE_TTL_MARGIN_MS)
                .ok_or(RouteError::InvalidRequest)?;

        let mut now_ms = req.now_ms;
        let mut attempt: u8 = 0;
        let mut start_idx: usize = 0;
        let mut last_status: Option<u16> = None;
        let mut alerts: Vec<OperatorAlert> = Vec::new();

        loop {
            if self.use_system_clock {
                now_ms = current_unix_ms();
            }

            let mut leased_target: Option<LeasedTarget<'_, S>> = None;
            let mut saw_budget_exceeded = false;
            let mut saw_outbox_unavailable = false;

            for offset in 0..candidates.len() {
                let idx = (start_idx + offset) % candidates.len();
                let ep = candidates[idx];
                let is_paid = ep.cost_tier == CostTier::Tier2Paid;

                // Fail-closed paid guard (I-17): never lease a Tier2Paid endpoint while
                // durable settlement persistence is degraded; Tier1Free remains unaffected.
                if is_paid && self.is_outbox_degraded() {
                    saw_outbox_unavailable = true;
                    continue;
                }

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
                    lease_ttl_ms,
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
                        let first_byte_flag = Arc::new(AtomicBool::new(false));
                        let guard = LeaseGuard::new(
                            self.store.clone(),
                            ReleaseRequest {
                                tenant: req.tenant,
                                provider_id: ep.provider_id.clone(),
                                key_id: ep.key_id.clone(),
                                lease_id: lease_id.clone(),
                            },
                            is_paid,
                            Arc::clone(&first_byte_flag),
                        );
                        leased_target = Some(LeasedTarget {
                            idx,
                            endpoint: ep,
                            reserved_micro_usd,
                            lease_id,
                            first_byte_flag,
                            guard,
                        });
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

            let Some(LeasedTarget {
                idx: chosen_idx,
                endpoint: ep,
                reserved_micro_usd,
                lease_id,
                first_byte_flag,
                mut guard,
            }) = leased_target
            else {
                if saw_outbox_unavailable {
                    return Err(RouteError::SettlementOutboxUnavailable { alerts });
                }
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
                first_byte_emitted: Arc::clone(&first_byte_flag),
            };

            let upstream_outcome = match tokio::time::timeout(
                Duration::from_millis(self.max_request_timeout_ms),
                call_upstream(target),
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(_) => UpstreamOutcome::Failed {
                    status: 504,
                    first_byte_emitted: first_byte_flag.load(Ordering::Acquire),
                    actual_prompt_tokens: 0,
                    actual_output_tokens: 0,
                },
            };

            match upstream_outcome {
                UpstreamOutcome::Success {
                    value,
                    actual_prompt_tokens,
                    actual_output_tokens,
                } => {
                    let is_paid = ep.cost_tier == CostTier::Tier2Paid;
                    let actual_micro_usd = if is_paid {
                        match ep
                            .pricing
                            .worst_case_micro_usd(actual_prompt_tokens, actual_output_tokens)
                        {
                            Some(cost) if cost <= MAX_LUA_SAFE_INT => cost,
                            _ => {
                                // Fail-closed (I-17): paid dispatch already succeeded upstream;
                                // never refund the reservation to $0 on post-dispatch pricing overflow
                                // (including costs exceeding Lua 5.1 exact integer bounds).
                                guard.disarm();
                                if self
                                    .enqueue_pending_settlement(PendingSettlementRecord {
                                        tenant: req.tenant,
                                        provider_id: ep.provider_id.clone(),
                                        key_id: ep.key_id.clone(),
                                        lease_id: lease_id.clone(),
                                        occurred_at_ms: now_ms,
                                        reserved_micro_usd,
                                        actual_micro_usd: reserved_micro_usd,
                                        budget_cap_micro_usd,
                                        estimated_tokens: estimated_tokens.min(MAX_LUA_SAFE_INT),
                                        actual_tokens: actual_prompt_tokens
                                            .saturating_add(actual_output_tokens)
                                            .min(MAX_LUA_SAFE_INT),
                                        outcome: UpstreamOutcomeKind::Success,
                                        failure_threshold: rule.breaker.failure_threshold,
                                        cooldown_ms: rule.breaker.cooldown_ms,
                                    })
                                    .await
                                    .is_err()
                                {
                                    alerts.push(OperatorAlert::OutboxUnavailable {
                                        tenant: req.tenant,
                                        provider_id: ep.provider_id.clone(),
                                        key_id: ep.key_id.clone(),
                                        lease_id,
                                        actual_micro_usd: reserved_micro_usd,
                                    });
                                    return Err(RouteError::SettlementOutboxUnavailable { alerts });
                                }
                                alerts.push(OperatorAlert::SettlementPending {
                                    tenant: req.tenant,
                                    provider_id: ep.provider_id.clone(),
                                    key_id: ep.key_id.clone(),
                                    lease_id,
                                    actual_micro_usd: reserved_micro_usd,
                                });
                                return Err(RouteError::SettlementFailed { alerts });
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
                    let outcome_res = self
                        .settle_outcome(
                            &outcome_req,
                            &mut guard,
                            &mut alerts,
                            is_paid,
                            first_byte_flag.load(Ordering::Acquire),
                        )
                        .await?;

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
                    let first_byte_emitted =
                        first_byte_emitted || first_byte_flag.load(Ordering::Acquire);
                    let is_paid = ep.cost_tier == CostTier::Tier2Paid;
                    let actual_micro_usd = if is_paid {
                        let computed = match ep
                            .pricing
                            .worst_case_micro_usd(actual_prompt_tokens, actual_output_tokens)
                        {
                            Some(cost) if cost <= MAX_LUA_SAFE_INT => cost,
                            _ => {
                                if first_byte_emitted {
                                    // Fail-closed (I-17): paid bytes were already emitted upstream;
                                    // keep reservation locked and persist conservative pending settlement.
                                    guard.disarm();
                                    if self
                                        .enqueue_pending_settlement(PendingSettlementRecord {
                                            tenant: req.tenant,
                                            provider_id: ep.provider_id.clone(),
                                            key_id: ep.key_id.clone(),
                                            lease_id: lease_id.clone(),
                                            occurred_at_ms: now_ms,
                                            reserved_micro_usd,
                                            actual_micro_usd: reserved_micro_usd,
                                            budget_cap_micro_usd,
                                            estimated_tokens: estimated_tokens
                                                .min(MAX_LUA_SAFE_INT),
                                            actual_tokens: actual_prompt_tokens
                                                .saturating_add(actual_output_tokens)
                                                .min(MAX_LUA_SAFE_INT),
                                            outcome: classify_failure_outcome(status),
                                            failure_threshold: rule.breaker.failure_threshold,
                                            cooldown_ms: rule.breaker.cooldown_ms,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        alerts.push(OperatorAlert::OutboxUnavailable {
                                            tenant: req.tenant,
                                            provider_id: ep.provider_id.clone(),
                                            key_id: ep.key_id.clone(),
                                            lease_id,
                                            actual_micro_usd: reserved_micro_usd,
                                        });
                                        return Err(RouteError::SettlementOutboxUnavailable {
                                            alerts,
                                        });
                                    }
                                    alerts.push(OperatorAlert::SettlementPending {
                                        tenant: req.tenant,
                                        provider_id: ep.provider_id.clone(),
                                        key_id: ep.key_id.clone(),
                                        lease_id,
                                        actual_micro_usd: reserved_micro_usd,
                                    });
                                    return Err(RouteError::SettlementFailed { alerts });
                                }
                                guard.release_now().await;
                                return Err(RouteError::PricingOverflow);
                            }
                        };
                        if first_byte_emitted && computed == 0 {
                            // Fail-closed post-first-byte paid billing (I-17): never refund a paid
                            // reservation to $0 after bytes were emitted (e.g. post-byte-1 504
                            // timeout or mid-stream reset without usage metadata).
                            reserved_micro_usd
                        } else {
                            computed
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
                    let outcome_res = self
                        .settle_outcome(
                            &outcome_req,
                            &mut guard,
                            &mut alerts,
                            is_paid,
                            first_byte_emitted,
                        )
                        .await?;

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
            .field("has_settlement_outbox", &self.outbox.is_some())
            .field("outbox_degraded", &self.is_outbox_degraded())
            .field("preemptive_pct", &self.preemptive_pct)
            .field("max_request_timeout_ms", &self.max_request_timeout_ms)
            .field("use_system_clock", &self.use_system_clock)
            .field("apply_backoff_sleep", &self.apply_backoff_sleep)
            .finish()
    }
}
