//! Durable, tenant-isolated settlement outbox and reconciliation worker
//! for fail-closed paid spend recovery (`ADR-006`, `I-03`, `I-17`).

#![forbid(unsafe_code)]

use crate::lua::{MAX_LUA_SAFE_INT, OutcomeRequest, QuotaStore, UpstreamOutcomeKind};
use crate::redis::{KeyError, TenantNamespace, validate_segment};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub use crate::postgres_outbox::PostgresSettlementOutbox;

/// Object-safe boxed future type used by [`SettlementOutbox`] async methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default bounded page size used by [`reconcile_pending_settlements`].
pub const DEFAULT_RECONCILE_BATCH_LIMIT: usize = 256;

/// Errors returned by durable settlement outbox operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementOutboxError {
    InvalidKey(KeyError),
    InvalidRecord(&'static str),
    OutboxUnavailable,
}

impl From<KeyError> for SettlementOutboxError {
    fn from(error: KeyError) -> Self {
        Self::InvalidKey(error)
    }
}

impl fmt::Display for SettlementOutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(err) => write!(f, "invalid settlement outbox key segment: {err}"),
            Self::InvalidRecord(reason) => write!(f, "invalid settlement outbox record: {reason}"),
            Self::OutboxUnavailable => {
                f.write_str("settlement outbox is unavailable (fail-closed per I-17)")
            }
        }
    }
}

impl std::error::Error for SettlementOutboxError {}

/// Durable pending settlement payload queued when post-dispatch paid settlement cannot complete
/// immediately (e.g., Redis outage or post-dispatch paid pricing overflow).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSettlementRecord {
    pub tenant: TenantNamespace,
    pub provider_id: String,
    pub key_id: String,
    pub lease_id: String,
    pub occurred_at_ms: u64,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: u64,
    pub budget_cap_micro_usd: Option<u64>,
    pub estimated_tokens: u64,
    pub actual_tokens: u64,
    pub outcome: UpstreamOutcomeKind,
    pub failure_threshold: u32,
    pub cooldown_ms: u64,
}

impl PendingSettlementRecord {
    /// Builds a pending outbox record from a failed [`OutcomeRequest`], clamping token counts
    /// to Lua 5.1 exact integer bounds so replay always remains valid.
    #[must_use]
    pub fn from_outcome_request(req: &OutcomeRequest) -> Self {
        Self {
            tenant: req.tenant,
            provider_id: req.provider_id.clone(),
            key_id: req.key_id.clone(),
            lease_id: req.lease_id.clone(),
            occurred_at_ms: req.now_ms,
            reserved_micro_usd: req.reserved_micro_usd,
            actual_micro_usd: req.actual_micro_usd,
            budget_cap_micro_usd: req.budget_cap_micro_usd,
            estimated_tokens: req.estimated_tokens.min(MAX_LUA_SAFE_INT),
            actual_tokens: req.actual_tokens.min(MAX_LUA_SAFE_INT),
            outcome: req.outcome,
            failure_threshold: req.failure_threshold.clamp(1, i32::MAX as u32),
            cooldown_ms: req.cooldown_ms,
        }
    }

    /// Converts this outbox record into an idempotent [`OutcomeRequest`] for reconciliation.
    #[must_use]
    pub fn to_outcome_request(&self, now_ms: u64) -> OutcomeRequest {
        OutcomeRequest {
            tenant: self.tenant,
            provider_id: self.provider_id.clone(),
            key_id: self.key_id.clone(),
            lease_id: self.lease_id.clone(),
            now_ms: now_ms.max(self.occurred_at_ms),
            reserved_micro_usd: self.reserved_micro_usd,
            actual_micro_usd: self.actual_micro_usd,
            budget_cap_micro_usd: self.budget_cap_micro_usd,
            estimated_tokens: self.estimated_tokens,
            actual_tokens: self.actual_tokens,
            outcome: self.outcome,
            failure_threshold: self.failure_threshold,
            cooldown_ms: self.cooldown_ms,
        }
    }
}

pub(crate) fn validate_pending_record(
    record: &PendingSettlementRecord,
) -> Result<(), SettlementOutboxError> {
    validate_segment(&record.provider_id)?;
    validate_segment(&record.key_id)?;
    validate_segment(&record.lease_id)?;
    if record.failure_threshold == 0 || i32::try_from(record.failure_threshold).is_err() {
        return Err(SettlementOutboxError::InvalidRecord(
            "failure_threshold must be within 1..=i32::MAX",
        ));
    }
    if record.budget_cap_micro_usd == Some(0) {
        return Err(SettlementOutboxError::InvalidRecord(
            "budget_cap_micro_usd must be >= 1 when set",
        ));
    }
    if record.occurred_at_ms > MAX_LUA_SAFE_INT
        || record.reserved_micro_usd > MAX_LUA_SAFE_INT
        || record.actual_micro_usd > MAX_LUA_SAFE_INT
        || record.budget_cap_micro_usd.unwrap_or(0) > MAX_LUA_SAFE_INT
        || record.estimated_tokens > MAX_LUA_SAFE_INT
        || record.actual_tokens > MAX_LUA_SAFE_INT
        || record.cooldown_ms > MAX_LUA_SAFE_INT
    {
        return Err(SettlementOutboxError::InvalidRecord(
            "numeric settlement parameter exceeds Lua 5.1 exact integer range",
        ));
    }
    match record.occurred_at_ms.checked_add(record.cooldown_ms) {
        Some(sum) if sum <= MAX_LUA_SAFE_INT => Ok(()),
        _ => Err(SettlementOutboxError::InvalidRecord(
            "occurred_at_ms + cooldown_ms exceeds Lua 5.1 exact integer range",
        )),
    }
}

/// Object-safe async durable settlement outbox boundary (models `kairem.settlement_outbox`).
pub trait SettlementOutbox: Send + Sync {
    /// Enqueues a pending settlement record idempotently by `(tenant, lease_id)`.
    ///
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if `(tenant, lease_id)` already exists.
    fn enqueue_pending<'a>(
        &'a self,
        record: PendingSettlementRecord,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>>;

    /// Lists up to `limit` unreconciled pending settlement records strictly scoped to `tenant`.
    fn list_pending<'a>(
        &'a self,
        tenant: TenantNamespace,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<PendingSettlementRecord>, SettlementOutboxError>>;

    /// Marks `(tenant, lease_id)` as reconciled.
    ///
    /// Returns `Ok(true)` if transitioned from `pending` to `reconciled`, `Ok(false)` otherwise.
    fn mark_reconciled<'a>(
        &'a self,
        tenant: TenantNamespace,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>>;

    /// Lists up to `limit` tenants currently holding at least one pending settlement record.
    fn list_tenants_with_pending<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<TenantNamespace>, SettlementOutboxError>>;

    /// Verifies that the underlying durable outbox storage is reachable and writable.
    fn health_check<'a>(&'a self) -> BoxFuture<'a, Result<(), SettlementOutboxError>>;
}

impl<T: SettlementOutbox + ?Sized> SettlementOutbox for Arc<T> {
    fn enqueue_pending<'a>(
        &'a self,
        record: PendingSettlementRecord,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
        (**self).enqueue_pending(record)
    }

    fn list_pending<'a>(
        &'a self,
        tenant: TenantNamespace,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<PendingSettlementRecord>, SettlementOutboxError>> {
        (**self).list_pending(tenant, limit)
    }

    fn mark_reconciled<'a>(
        &'a self,
        tenant: TenantNamespace,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
        (**self).mark_reconciled(tenant, lease_id)
    }

    fn list_tenants_with_pending<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<TenantNamespace>, SettlementOutboxError>> {
        (**self).list_tenants_with_pending(limit)
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, Result<(), SettlementOutboxError>> {
        (**self).health_check()
    }
}

#[derive(Debug, Clone)]
struct OutboxRow {
    record: PendingSettlementRecord,
    reconciled: bool,
}

#[derive(Default)]
struct InMemoryOutboxState {
    unavailable: bool,
    by_tenant: BTreeMap<TenantNamespace, HashMap<String, OutboxRow>>,
    insertion_order: HashMap<TenantNamespace, Vec<String>>,
}

/// Thread-safe, tenant-isolated in-memory reference [`SettlementOutbox`] mirroring
/// `kairem.settlement_outbox` (`UNIQUE (tenant_id, lease_id)` + RLS).
#[derive(Clone, Default)]
pub struct InMemorySettlementOutbox {
    state: Arc<Mutex<InMemoryOutboxState>>,
}

impl InMemorySettlementOutbox {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates an outbox storage outage for fail-closed testing.
    pub fn set_unavailable(&self, unavailable: bool) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.unavailable = unavailable;
    }

    /// Returns the number of unreconciled pending records for `tenant`.
    #[must_use]
    pub fn pending_count(&self, tenant: TenantNamespace) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.by_tenant.get(&tenant).map_or(0, |rows| {
            rows.values().filter(|row| !row.reconciled).count()
        })
    }
}

impl fmt::Debug for InMemorySettlementOutbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("InMemorySettlementOutbox")
            .field("unavailable", &guard.unavailable)
            .field("tenants", &guard.by_tenant.len())
            .finish()
    }
}

impl SettlementOutbox for InMemorySettlementOutbox {
    fn enqueue_pending<'a>(
        &'a self,
        record: PendingSettlementRecord,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
        Box::pin(async move {
            validate_pending_record(&record)?;
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.unavailable {
                return Err(SettlementOutboxError::OutboxUnavailable);
            }
            let tenant = record.tenant;
            let lease_id = record.lease_id.clone();
            let rows = guard.by_tenant.entry(tenant).or_default();
            if rows.contains_key(&lease_id) {
                return Ok(false);
            }
            rows.insert(
                lease_id.clone(),
                OutboxRow {
                    record,
                    reconciled: false,
                },
            );
            guard
                .insertion_order
                .entry(tenant)
                .or_default()
                .push(lease_id);
            Ok(true)
        })
    }

    fn list_pending<'a>(
        &'a self,
        tenant: TenantNamespace,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<PendingSettlementRecord>, SettlementOutboxError>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.unavailable {
                return Err(SettlementOutboxError::OutboxUnavailable);
            }
            let Some(rows) = guard.by_tenant.get(&tenant) else {
                return Ok(Vec::new());
            };
            let Some(order) = guard.insertion_order.get(&tenant) else {
                return Ok(Vec::new());
            };
            Ok(order
                .iter()
                .filter_map(|lease_id| rows.get(lease_id))
                .filter(|row| !row.reconciled)
                .take(limit)
                .map(|row| row.record.clone())
                .collect())
        })
    }

    fn mark_reconciled<'a>(
        &'a self,
        tenant: TenantNamespace,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
        Box::pin(async move {
            validate_segment(lease_id)?;
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.unavailable {
                return Err(SettlementOutboxError::OutboxUnavailable);
            }
            let Some(rows) = guard.by_tenant.get_mut(&tenant) else {
                return Ok(false);
            };
            let Some(row) = rows.get_mut(lease_id) else {
                return Ok(false);
            };
            if row.reconciled {
                return Ok(false);
            }
            row.reconciled = true;
            Ok(true)
        })
    }

    fn list_tenants_with_pending<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<TenantNamespace>, SettlementOutboxError>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.unavailable {
                return Err(SettlementOutboxError::OutboxUnavailable);
            }
            Ok(guard
                .by_tenant
                .iter()
                .filter(|(_, rows)| rows.values().any(|row| !row.reconciled))
                .take(limit)
                .map(|(tenant, _)| *tenant)
                .collect())
        })
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, Result<(), SettlementOutboxError>> {
        Box::pin(async move {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.unavailable {
                return Err(SettlementOutboxError::OutboxUnavailable);
            }
            Ok(())
        })
    }
}

/// Summary counters returned by [`reconcile_pending_settlements`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub attempted: usize,
    pub reconciled: usize,
    pub already_settled: usize,
    pub failed: usize,
}

/// Replays pending settlement records in `outbox` against `store.record_outcome(...)`
/// and marks successfully settled records as reconciled.
///
/// Records whose `record_outcome` call fails remain pending in `outbox` for a future pass.
pub async fn reconcile_pending_settlements<O, S>(
    outbox: &O,
    store: &S,
    now_ms: u64,
) -> Result<ReconcileReport, SettlementOutboxError>
where
    O: SettlementOutbox + ?Sized,
    S: QuotaStore,
{
    let tenants = outbox
        .list_tenants_with_pending(DEFAULT_RECONCILE_BATCH_LIMIT)
        .await?;
    let mut report = ReconcileReport::default();

    for tenant in tenants {
        let pending = outbox
            .list_pending(tenant, DEFAULT_RECONCILE_BATCH_LIMIT)
            .await?;
        for record in pending {
            report.attempted += 1;
            let outcome_req = record.to_outcome_request(now_ms);
            match store.record_outcome(&outcome_req).await {
                Ok(res) => {
                    if res.already_settled {
                        report.already_settled += 1;
                    }
                    if outbox
                        .mark_reconciled(record.tenant, &record.lease_id)
                        .await?
                    {
                        report.reconciled += 1;
                    }
                }
                Err(_) => {
                    report.failed += 1;
                }
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua::{
        BudgetSnapshot, DEFAULT_LEASE_TTL_MS, InMemoryQuotaStore, LeaseOutcome, LeaseRequest,
    };
    use std::collections::HashSet;

    fn tenant(id: u128) -> TenantNamespace {
        TenantNamespace::try_new(id.to_be_bytes()).unwrap()
    }

    fn sample_record(tenant_id: u128, lease_id: &str, actual: u64) -> PendingSettlementRecord {
        PendingSettlementRecord {
            tenant: tenant(tenant_id),
            provider_id: "openai".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: lease_id.to_owned(),
            occurred_at_ms: 1_700_000_000_000,
            reserved_micro_usd: 2_000,
            actual_micro_usd: actual,
            budget_cap_micro_usd: Some(5_000),
            estimated_tokens: 1_500,
            actual_tokens: 1_250,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        }
    }

    #[tokio::test]
    async fn outbox_enforces_idempotency_tenant_isolation_limits_and_validation() {
        let outbox = InMemorySettlementOutbox::new();
        let t_a = tenant(1);
        let t_b = tenant(2);

        assert_eq!(outbox.health_check().await, Ok(()));

        let rec_a = sample_record(1, "lease-1", 1_200);
        let dup_a = sample_record(1, "lease-1", 9_999);
        let rec_b = sample_record(2, "lease-1", 800);

        assert_eq!(outbox.enqueue_pending(rec_a.clone()).await, Ok(true));
        assert_eq!(outbox.enqueue_pending(dup_a).await, Ok(false));
        assert_eq!(outbox.enqueue_pending(rec_b.clone()).await, Ok(true));

        // Same lease_id in distinct tenants stays strictly isolated and honors limits.
        assert_eq!(outbox.list_pending(t_a, 10).await, Ok(vec![rec_a.clone()]));
        assert_eq!(outbox.list_pending(t_a, 0).await, Ok(Vec::new()));
        assert_eq!(outbox.list_pending(t_b, 10).await, Ok(vec![rec_b.clone()]));
        assert_eq!(outbox.list_pending(tenant(3), 10).await, Ok(Vec::new()));
        assert_eq!(
            outbox.list_tenants_with_pending(10).await,
            Ok(vec![t_a, t_b])
        );
        assert_eq!(outbox.list_tenants_with_pending(1).await, Ok(vec![t_a]));
        assert_eq!(outbox.pending_count(t_a), 1);
        assert_eq!(outbox.pending_count(t_b), 1);
        assert_eq!(outbox.pending_count(tenant(3)), 0);

        // Marking reconciled for tenant A does not affect tenant B and is idempotent.
        assert_eq!(outbox.mark_reconciled(t_a, "lease-1").await, Ok(true));
        assert_eq!(outbox.mark_reconciled(t_a, "lease-1").await, Ok(false));
        assert_eq!(outbox.mark_reconciled(t_a, "unknown").await, Ok(false));
        assert_eq!(
            outbox.mark_reconciled(tenant(3), "lease-1").await,
            Ok(false)
        );
        assert_eq!(outbox.pending_count(t_a), 0);
        assert_eq!(outbox.pending_count(t_b), 1);
        assert_eq!(outbox.list_pending(t_a, 10).await, Ok(Vec::new()));
        assert_eq!(outbox.list_pending(t_b, 10).await, Ok(vec![rec_b.clone()]));
        assert_eq!(outbox.list_tenants_with_pending(10).await, Ok(vec![t_b]));

        // Re-enqueuing an already-reconciled (tenant, lease_id) is also idempotent (ignored).
        assert_eq!(outbox.enqueue_pending(rec_a).await, Ok(false));
        assert_eq!(outbox.pending_count(t_a), 0);

        // Arc<T> delegation works identically across all 5 methods.
        let arc_outbox = Arc::new(outbox.clone());
        assert_eq!(arc_outbox.health_check().await, Ok(()));
        assert_eq!(arc_outbox.list_pending(t_b, 10).await, Ok(vec![rec_b]));
        assert_eq!(
            arc_outbox.list_tenants_with_pending(10).await,
            Ok(vec![t_b])
        );
        assert_eq!(
            arc_outbox
                .enqueue_pending(sample_record(2, "lease-2", 500))
                .await,
            Ok(true)
        );
        assert_eq!(arc_outbox.list_pending(t_b, 1).await.unwrap().len(), 1);
        assert_eq!(arc_outbox.mark_reconciled(t_b, "lease-2").await, Ok(true));

        // OutboxUnavailable propagates across all 5 methods.
        outbox.set_unavailable(true);
        assert_eq!(
            outbox.health_check().await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox
                .enqueue_pending(sample_record(1, "lease-unavail", 100))
                .await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox.list_pending(t_a, 10).await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox.list_tenants_with_pending(10).await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox.mark_reconciled(t_b, "lease-1").await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        outbox.set_unavailable(false);

        // Validation guards.
        let mut bad = sample_record(1, "bad:lease", 100);
        assert_eq!(
            outbox.enqueue_pending(bad.clone()).await,
            Err(SettlementOutboxError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );
        bad.lease_id = "ok-lease".to_owned();
        bad.provider_id = "bad:prov".to_owned();
        assert_eq!(
            outbox.enqueue_pending(bad.clone()).await,
            Err(SettlementOutboxError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );
        bad.provider_id = "openai".to_owned();
        bad.key_id = "".to_owned();
        assert_eq!(
            outbox.enqueue_pending(bad.clone()).await,
            Err(SettlementOutboxError::InvalidKey(KeyError::EmptyResource))
        );
        bad.key_id = "paid-1".to_owned();
        bad.failure_threshold = 0;
        assert_eq!(
            outbox.enqueue_pending(bad.clone()).await,
            Err(SettlementOutboxError::InvalidRecord(
                "failure_threshold must be within 1..=i32::MAX"
            ))
        );
        bad.failure_threshold = u32::MAX;
        assert_eq!(
            outbox.enqueue_pending(bad.clone()).await,
            Err(SettlementOutboxError::InvalidRecord(
                "failure_threshold must be within 1..=i32::MAX"
            ))
        );
        bad.failure_threshold = 1;
        bad.budget_cap_micro_usd = Some(0);
        assert_eq!(
            outbox.enqueue_pending(bad.clone()).await,
            Err(SettlementOutboxError::InvalidRecord(
                "budget_cap_micro_usd must be >= 1 when set"
            ))
        );
        bad.budget_cap_micro_usd = Some(5_000);
        for field in 0..7 {
            let mut over = bad.clone();
            match field {
                0 => over.occurred_at_ms = MAX_LUA_SAFE_INT + 1,
                1 => over.reserved_micro_usd = MAX_LUA_SAFE_INT + 1,
                2 => over.actual_micro_usd = MAX_LUA_SAFE_INT + 1,
                3 => over.budget_cap_micro_usd = Some(MAX_LUA_SAFE_INT + 1),
                4 => over.estimated_tokens = MAX_LUA_SAFE_INT + 1,
                5 => over.actual_tokens = MAX_LUA_SAFE_INT + 1,
                _ => over.cooldown_ms = MAX_LUA_SAFE_INT + 1,
            }
            assert_eq!(
                outbox.enqueue_pending(over).await,
                Err(SettlementOutboxError::InvalidRecord(
                    "numeric settlement parameter exceeds Lua 5.1 exact integer range"
                ))
            );
        }

        // Exact MAX_LUA_SAFE_INT boundary succeeds and sum overflow is rejected.
        let mut max_ok = bad.clone();
        max_ok.lease_id = "max-ok".to_owned();
        max_ok.occurred_at_ms = MAX_LUA_SAFE_INT;
        max_ok.reserved_micro_usd = MAX_LUA_SAFE_INT;
        max_ok.actual_micro_usd = MAX_LUA_SAFE_INT;
        max_ok.budget_cap_micro_usd = Some(MAX_LUA_SAFE_INT);
        max_ok.estimated_tokens = MAX_LUA_SAFE_INT;
        max_ok.actual_tokens = MAX_LUA_SAFE_INT;
        max_ok.cooldown_ms = 0;
        assert_eq!(outbox.enqueue_pending(max_ok).await, Ok(true));

        let mut max_cooldown_ok = bad.clone();
        max_cooldown_ok.lease_id = "max-cooldown-ok".to_owned();
        max_cooldown_ok.occurred_at_ms = 0;
        max_cooldown_ok.cooldown_ms = MAX_LUA_SAFE_INT;
        assert_eq!(outbox.enqueue_pending(max_cooldown_ok).await, Ok(true));

        let mut sum_overflow = bad;
        sum_overflow.lease_id = "sum-overflow".to_owned();
        sum_overflow.occurred_at_ms = MAX_LUA_SAFE_INT;
        sum_overflow.cooldown_ms = 1;
        assert_eq!(
            outbox.enqueue_pending(sum_overflow).await,
            Err(SettlementOutboxError::InvalidRecord(
                "occurred_at_ms + cooldown_ms exceeds Lua 5.1 exact integer range"
            ))
        );

        // Debug & Display formatting.
        let dbg = format!("{outbox:?}");
        assert!(dbg.contains("InMemorySettlementOutbox"));
        let errors = [
            SettlementOutboxError::InvalidKey(KeyError::EmptyResource),
            SettlementOutboxError::InvalidRecord("bad"),
            SettlementOutboxError::OutboxUnavailable,
        ];
        let rendered: HashSet<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(rendered.len(), errors.len());
        assert!(rendered.iter().all(|s| !s.is_empty()));
    }

    #[test]
    fn from_and_to_outcome_request_preserve_fields_and_clamp_tokens() {
        let req = OutcomeRequest {
            tenant: tenant(10),
            provider_id: "openai".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: "l-clamp".to_owned(),
            now_ms: 1_700_000_000_500,
            reserved_micro_usd: 2_000,
            actual_micro_usd: 1_500,
            budget_cap_micro_usd: Some(5_000),
            estimated_tokens: u64::MAX,
            actual_tokens: u64::MAX,
            outcome: UpstreamOutcomeKind::TransientError,
            failure_threshold: 0,
            cooldown_ms: 5_000,
        };
        let rec = PendingSettlementRecord::from_outcome_request(&req);
        assert_eq!(rec.estimated_tokens, MAX_LUA_SAFE_INT);
        assert_eq!(rec.actual_tokens, MAX_LUA_SAFE_INT);
        assert_eq!(rec.failure_threshold, 1);

        let replay_earlier = rec.to_outcome_request(1_700_000_000_000);
        assert_eq!(replay_earlier.now_ms, 1_700_000_000_500);
        let replay_later = rec.to_outcome_request(1_700_000_010_000);
        assert_eq!(replay_later.now_ms, 1_700_000_010_000);
        assert_eq!(replay_later.actual_micro_usd, 1_500);
        assert_eq!(replay_later.outcome, UpstreamOutcomeKind::TransientError);
    }

    #[tokio::test]
    async fn reconcile_pending_settlements_handles_outage_recovery_and_already_settled() {
        let outbox = InMemorySettlementOutbox::new();
        let store = InMemoryQuotaStore::new();
        let t_a = tenant(20);
        let t0 = 1_700_000_000_000_u64;

        // Acquire two paid leases under cap 5_000.
        for lid in ["rec-1", "rec-2"] {
            let lease = LeaseRequest {
                tenant: t_a,
                provider_id: "openai".to_owned(),
                key_id: "paid-1".to_owned(),
                lease_id: lid.to_owned(),
                lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
                now_ms: t0,
                rpm_limit: Some(100),
                tpm_limit: None,
                rpd_limit: None,
                estimated_tokens: 100,
                preemptive_pct: 85,
                half_open_probes: 1,
                is_paid: true,
                budget_cap_micro_usd: Some(5_000),
                reserve_micro_usd: 2_000,
            };
            assert_eq!(
                store.lease_and_reserve(&lease).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 2_000
                })
            );
        }

        // Pre-settle rec-2 directly in store (simulating lost reply after Redis commit).
        let r1 = sample_record(20, "rec-1", 1_500);
        let r2 = sample_record(20, "rec-2", 700);
        store
            .record_outcome(&r2.to_outcome_request(t0))
            .await
            .unwrap();

        assert_eq!(outbox.enqueue_pending(r1).await, Ok(true));
        assert_eq!(outbox.enqueue_pending(r2).await, Ok(true));

        // While store is unavailable, reconcile records failures and keeps both pending.
        store.set_unavailable(true);
        let failed_report = reconcile_pending_settlements(&outbox, &store, t0 + 1_000)
            .await
            .unwrap();
        assert_eq!(
            failed_report,
            ReconcileReport {
                attempted: 2,
                reconciled: 0,
                already_settled: 0,
                failed: 2,
            }
        );
        assert_eq!(outbox.pending_count(t_a), 2);

        // Once store recovers, reconcile settles rec-1 and recognizes rec-2 as already_settled.
        store.set_unavailable(false);
        let ok_report = reconcile_pending_settlements(&outbox, &store, t0 + 2_000)
            .await
            .unwrap();
        assert_eq!(
            ok_report,
            ReconcileReport {
                attempted: 2,
                reconciled: 2,
                already_settled: 1,
                failed: 0,
            }
        );
        assert_eq!(outbox.pending_count(t_a), 0);
        assert_eq!(
            store.budget_snapshot(t_a).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 2_200,
                reserved_micro_usd: 0,
            })
        );

        // Second reconciliation pass is a complete no-op.
        let noop_report = reconcile_pending_settlements(&outbox, &store, t0 + 3_000)
            .await
            .unwrap();
        assert_eq!(noop_report, ReconcileReport::default());
        assert_eq!(
            store.budget_snapshot(t_a).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 2_200,
                reserved_micro_usd: 0,
            })
        );
    }
}
