//! Idempotent, append-only, tenant-scoped usage ledger (ADR-006, ADR-009, I-01, I-03, I-10).

use kairem_security::Uuid;
use kairem_security::auth::TenantContext;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const MAX_PG_BIGINT_METRIC: u64 = i64::MAX as u64;

/// Errors returned when validating or persisting usage ledger entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    NilTenant,
    NilRequestId,
    NilPrincipal,
    InvalidModelId,
    InvalidProviderId,
    InvalidStatusCode,
    MetricOutOfRange,
    TenantMismatch,
    TransactionAborted,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NilTenant => "tenant ID must not be nil",
            Self::NilRequestId => "request ID must not be nil",
            Self::NilPrincipal => "principal ID must not be nil",
            Self::InvalidModelId => "model ID must be 1..=128 non-whitespace characters",
            Self::InvalidProviderId => "provider ID must be 1..=128 non-whitespace characters",
            Self::InvalidStatusCode => "HTTP status code must be within 100..=599",
            Self::MetricOutOfRange => {
                "token and micro-USD metrics must fit within PostgreSQL bigint (0..=i64::MAX)"
            }
            Self::TenantMismatch => "usage entry tenant does not match verified tenant context",
            Self::TransactionAborted => "usage ledger transaction aborted and rolled back",
        };
        f.write_str(message)
    }
}

impl std::error::Error for LedgerError {}

/// Metadata-only billable inference event (zero prompt/completion retention per I-01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageEntry {
    tenant_id: Uuid,
    request_id: Uuid,
    principal_id: Uuid,
    model_id: String,
    provider_id: String,
    status_code: u16,
    input_tokens: u64,
    output_tokens: u64,
    cost_micro_usd: u64,
}

impl UsageEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant_id: Uuid,
        request_id: Uuid,
        principal_id: Uuid,
        model_id: impl Into<String>,
        provider_id: impl Into<String>,
        status_code: u16,
        input_tokens: u64,
        output_tokens: u64,
        cost_micro_usd: u64,
    ) -> Result<Self, LedgerError> {
        if tenant_id.is_nil() {
            return Err(LedgerError::NilTenant);
        }
        if request_id.is_nil() {
            return Err(LedgerError::NilRequestId);
        }
        if principal_id.is_nil() {
            return Err(LedgerError::NilPrincipal);
        }
        let model_id = model_id.into();
        if !is_valid_identifier(&model_id) {
            return Err(LedgerError::InvalidModelId);
        }
        let provider_id = provider_id.into();
        if !is_valid_identifier(&provider_id) {
            return Err(LedgerError::InvalidProviderId);
        }
        if !(100..=599).contains(&status_code) {
            return Err(LedgerError::InvalidStatusCode);
        }
        if input_tokens > MAX_PG_BIGINT_METRIC
            || output_tokens > MAX_PG_BIGINT_METRIC
            || cost_micro_usd > MAX_PG_BIGINT_METRIC
        {
            return Err(LedgerError::MetricOutOfRange);
        }
        Ok(Self {
            tenant_id,
            request_id,
            principal_id,
            model_id,
            provider_id,
            status_code,
            input_tokens,
            output_tokens,
            cost_micro_usd,
        })
    }

    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    pub fn request_id(&self) -> Uuid {
        self.request_id
    }

    pub fn principal_id(&self) -> Uuid {
        self.principal_id
    }

    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn status_code(&self) -> u16 {
        self.status_code
    }

    pub fn input_tokens(&self) -> u64 {
        self.input_tokens
    }

    pub fn output_tokens(&self) -> u64 {
        self.output_tokens
    }

    pub fn cost_micro_usd(&self) -> u64 {
        self.cost_micro_usd
    }
}

fn is_valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LEN
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Outcome of an idempotent `ON CONFLICT (request_id) DO NOTHING` ledger write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerWriteOutcome {
    Inserted,
    DuplicateIgnored,
}

/// Tenant-scoped append-only usage ledger storage boundary.
///
/// Batches are strictly isolated to `ctx.tenant()` (matching PostgreSQL RLS on
/// `kairem.usage_ledger`); a tenant-scoped background flush may contain entries
/// attributed to multiple verified `principal_id`s belonging to that same tenant
/// (enforced by composite FK `(tenant_id, principal_id) REFERENCES kairem.memberships`).
pub trait UsageLedgerStore {
    fn record_idempotent(
        &self,
        ctx: &TenantContext,
        entry: UsageEntry,
    ) -> Result<LedgerWriteOutcome, LedgerError>;

    fn record_batch_atomic(
        &self,
        ctx: &TenantContext,
        entries: Vec<UsageEntry>,
    ) -> Result<Vec<LedgerWriteOutcome>, LedgerError>;

    fn list_for_tenant(&self, ctx: &TenantContext) -> Vec<UsageEntry>;

    fn get_by_request_id(&self, ctx: &TenantContext, request_id: Uuid) -> Option<UsageEntry>;
}

#[derive(Default)]
struct LedgerState {
    by_request_id: HashMap<Uuid, UsageEntry>,
    insertion_order: Vec<Uuid>,
    fail_next_commit: bool,
}

/// Thread-safe in-memory reference store modeling PostgreSQL `ON CONFLICT DO NOTHING`
/// and atomic batch rollback semantics for deterministic tests (`I-10`, `I-12`).
#[derive(Clone, Default)]
pub struct InMemoryUsageLedger {
    state: Arc<Mutex<LedgerState>>,
}

impl InMemoryUsageLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Arms a one-shot simulated commit failure so the next write aborts atomically.
    pub fn fail_next_commit(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.fail_next_commit = true;
    }

    /// Returns total persisted rows across all tenants (useful for concurrency/rollback assertions).
    pub fn total_len(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.by_request_id.len()
    }
}

impl UsageLedgerStore for InMemoryUsageLedger {
    fn record_idempotent(
        &self,
        ctx: &TenantContext,
        entry: UsageEntry,
    ) -> Result<LedgerWriteOutcome, LedgerError> {
        let mut outcomes = self.record_batch_atomic(ctx, vec![entry])?;
        Ok(outcomes
            .pop()
            .unwrap_or(LedgerWriteOutcome::DuplicateIgnored))
    }

    fn record_batch_atomic(
        &self,
        ctx: &TenantContext,
        entries: Vec<UsageEntry>,
    ) -> Result<Vec<LedgerWriteOutcome>, LedgerError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        for entry in &entries {
            if entry.tenant_id() != ctx.tenant() {
                return Err(LedgerError::TenantMismatch);
            }
        }

        let mut outcomes = Vec::with_capacity(entries.len());
        let mut staged = Vec::new();
        let mut staged_ids = HashSet::new();

        for entry in entries {
            let req_id = entry.request_id();
            if state.by_request_id.contains_key(&req_id) || !staged_ids.insert(req_id) {
                outcomes.push(LedgerWriteOutcome::DuplicateIgnored);
            } else {
                staged.push(entry);
                outcomes.push(LedgerWriteOutcome::Inserted);
            }
        }

        if state.fail_next_commit {
            state.fail_next_commit = false;
            return Err(LedgerError::TransactionAborted);
        }

        for entry in staged {
            let req_id = entry.request_id();
            state.by_request_id.insert(req_id, entry);
            state.insertion_order.push(req_id);
        }

        Ok(outcomes)
    }

    fn list_for_tenant(&self, ctx: &TenantContext) -> Vec<UsageEntry> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .insertion_order
            .iter()
            .filter_map(|req_id| state.by_request_id.get(req_id))
            .filter(|entry| entry.tenant_id() == ctx.tenant())
            .cloned()
            .collect()
    }

    fn get_by_request_id(&self, ctx: &TenantContext, request_id: Uuid) -> Option<UsageEntry> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .by_request_id
            .get(&request_id)
            .filter(|entry| entry.tenant_id() == ctx.tenant())
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kairem_security::Zeroizing;
    use kairem_security::auth::{ActiveKey, Authenticator};
    use std::sync::Barrier;

    fn verified_context(tenant: u128, principal: u128) -> TenantContext {
        let pepper = Zeroizing::new([0x42u8; 32]);
        let bootstrap = Authenticator::new(pepper.clone(), []).unwrap();
        let token = format!("krm_test_{tenant}_{principal}");
        let digest = bootstrap.digest(token.as_bytes());
        let key =
            ActiveKey::new(digest, Uuid::from_u128(tenant), Uuid::from_u128(principal)).unwrap();
        let auth = Authenticator::new(pepper, [key]).unwrap();
        auth.verify(token.as_bytes()).unwrap()
    }

    fn sample_entry(tenant: u128, req: u128, principal: u128, cost_micro_usd: u64) -> UsageEntry {
        UsageEntry::new(
            Uuid::from_u128(tenant),
            Uuid::from_u128(req),
            Uuid::from_u128(principal),
            "gpt-5",
            "openai",
            200,
            120,
            45,
            cost_micro_usd,
        )
        .unwrap()
    }

    #[test]
    fn duplicate_request_id_is_ignored_and_preserves_original_values() {
        let ledger = InMemoryUsageLedger::new();
        let ctx = verified_context(1, 10);
        let req_id = Uuid::from_u128(100);

        let first = sample_entry(1, 100, 10, 3_500);
        let retry = UsageEntry::new(
            Uuid::from_u128(1),
            req_id,
            Uuid::from_u128(10),
            "gpt-5-mini",
            "openai",
            200,
            999,
            888,
            999_999,
        )
        .unwrap();

        assert_eq!(
            ledger.record_idempotent(&ctx, first.clone()),
            Ok(LedgerWriteOutcome::Inserted)
        );
        assert_eq!(
            ledger.record_idempotent(&ctx, retry),
            Ok(LedgerWriteOutcome::DuplicateIgnored)
        );
        assert_eq!(ledger.total_len(), 1);
        assert_eq!(ledger.get_by_request_id(&ctx, req_id), Some(first));
    }

    #[test]
    fn concurrent_retries_on_same_request_id_insert_exactly_once() {
        const WORKERS: usize = 16;
        let ledger = InMemoryUsageLedger::new();
        let ctx = verified_context(1, 10);
        let barrier = Barrier::new(WORKERS);

        let outcomes: Vec<LedgerWriteOutcome> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..WORKERS)
                .map(|idx| {
                    let ledger = ledger.clone();
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let entry = sample_entry(1, 777, 10, 1_000 + idx as u64);
                        barrier.wait();
                        ledger.record_idempotent(&ctx, entry).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let inserted = outcomes
            .iter()
            .filter(|&&o| o == LedgerWriteOutcome::Inserted)
            .count();
        let ignored = outcomes
            .iter()
            .filter(|&&o| o == LedgerWriteOutcome::DuplicateIgnored)
            .count();

        assert_eq!(inserted, 1);
        assert_eq!(ignored, WORKERS - 1);
        assert_eq!(ledger.total_len(), 1);
        assert_eq!(ledger.list_for_tenant(&ctx).len(), 1);
    }

    #[test]
    fn batch_atomic_rolls_back_completely_on_tenant_mismatch_or_commit_abort() {
        let ledger = InMemoryUsageLedger::new();
        let ctx_a = verified_context(1, 10);

        // Entry #2 belongs to another tenant: entry #1 must NOT be persisted.
        let mixed_batch = vec![
            sample_entry(1, 201, 10, 100),
            sample_entry(2, 202, 20, 200),
            sample_entry(1, 203, 10, 300),
        ];
        assert_eq!(
            ledger.record_batch_atomic(&ctx_a, mixed_batch),
            Err(LedgerError::TenantMismatch)
        );
        assert_eq!(ledger.total_len(), 0);
        assert!(ledger.list_for_tenant(&ctx_a).is_empty());

        // Simulated commit abort: all 3 valid entries roll back completely.
        ledger.fail_next_commit();
        let valid_batch = vec![
            sample_entry(1, 201, 10, 100),
            sample_entry(1, 202, 10, 200),
            sample_entry(1, 203, 10, 300),
        ];
        assert_eq!(
            ledger.record_batch_atomic(&ctx_a, valid_batch.clone()),
            Err(LedgerError::TransactionAborted)
        );
        assert_eq!(ledger.total_len(), 0);

        // Retrying the exact same batch succeeds atomically after recovery.
        assert_eq!(
            ledger.record_batch_atomic(&ctx_a, valid_batch),
            Ok(vec![
                LedgerWriteOutcome::Inserted,
                LedgerWriteOutcome::Inserted,
                LedgerWriteOutcome::Inserted,
            ])
        );
        assert_eq!(ledger.total_len(), 3);

        // Pre-existing committed rows MUST survive a subsequent aborted or mismatched batch.
        let baseline = ledger.list_for_tenant(&ctx_a);
        assert_eq!(
            ledger.record_batch_atomic(
                &ctx_a,
                vec![sample_entry(1, 204, 10, 400), sample_entry(2, 205, 20, 500)]
            ),
            Err(LedgerError::TenantMismatch)
        );
        assert_eq!(ledger.list_for_tenant(&ctx_a), baseline);

        ledger.fail_next_commit();
        assert_eq!(
            ledger.record_batch_atomic(&ctx_a, vec![sample_entry(1, 204, 10, 400)]),
            Err(LedgerError::TransactionAborted)
        );
        assert_eq!(ledger.list_for_tenant(&ctx_a), baseline);

        // Intra-batch duplicate request_id and mixed existing+new entries preserve first values.
        let first_new = sample_entry(1, 204, 10, 400);
        let intra_dup = sample_entry(1, 204, 10, 999_999);
        assert_eq!(
            ledger.record_batch_atomic(
                &ctx_a,
                vec![sample_entry(1, 201, 10, 777), first_new.clone(), intra_dup]
            ),
            Ok(vec![
                LedgerWriteOutcome::DuplicateIgnored,
                LedgerWriteOutcome::Inserted,
                LedgerWriteOutcome::DuplicateIgnored,
            ])
        );
        assert_eq!(ledger.total_len(), 4);
        assert_eq!(
            ledger.get_by_request_id(&ctx_a, Uuid::from_u128(204)),
            Some(first_new)
        );
        assert_eq!(
            ledger
                .get_by_request_id(&ctx_a, Uuid::from_u128(201))
                .unwrap()
                .cost_micro_usd(),
            100
        );
    }

    #[test]
    fn tenant_isolation_prevents_cross_tenant_read_and_request_id_overwrite() {
        let ledger = InMemoryUsageLedger::new();
        let ctx_a = verified_context(1, 10);
        let ctx_b = verified_context(2, 20);
        let shared_req = Uuid::from_u128(500);

        let entry_a = sample_entry(1, 500, 10, 4_200);
        assert_eq!(
            ledger.record_idempotent(&ctx_a, entry_a.clone()),
            Ok(LedgerWriteOutcome::Inserted)
        );

        // Tenant B cannot read Tenant A's usage entries.
        assert!(ledger.list_for_tenant(&ctx_b).is_empty());
        assert_eq!(ledger.get_by_request_id(&ctx_b, shared_req), None);

        // Tenant B cannot overwrite Tenant A's globally unique request_id.
        let entry_b_collision = sample_entry(2, 500, 20, 1);
        assert_eq!(
            ledger.record_idempotent(&ctx_b, entry_b_collision),
            Ok(LedgerWriteOutcome::DuplicateIgnored)
        );
        assert!(ledger.list_for_tenant(&ctx_b).is_empty());
        assert_eq!(ledger.get_by_request_id(&ctx_a, shared_req), Some(entry_a));
    }

    #[test]
    fn validates_usage_entry_fields_and_error_display_messages() {
        let t = Uuid::from_u128(1);
        let r = Uuid::from_u128(2);
        let p = Uuid::from_u128(3);

        assert_eq!(
            UsageEntry::new(Uuid::nil(), r, p, "gpt-5", "openai", 200, 1, 1, 1),
            Err(LedgerError::NilTenant)
        );
        assert_eq!(
            UsageEntry::new(t, Uuid::nil(), p, "gpt-5", "openai", 200, 1, 1, 1),
            Err(LedgerError::NilRequestId)
        );
        assert_eq!(
            UsageEntry::new(t, r, Uuid::nil(), "gpt-5", "openai", 200, 1, 1, 1),
            Err(LedgerError::NilPrincipal)
        );
        for bad in [
            "",
            "   ",
            "gpt 5",
            "gpt\n5",
            "gpt\x005",
            "gpt\x075",
            &"m".repeat(MAX_IDENTIFIER_LEN + 1),
        ] {
            assert_eq!(
                UsageEntry::new(t, r, p, bad, "openai", 200, 1, 1, 1),
                Err(LedgerError::InvalidModelId)
            );
            assert_eq!(
                UsageEntry::new(t, r, p, "gpt-5", bad, 200, 1, 1, 1),
                Err(LedgerError::InvalidProviderId)
            );
        }
        for bad_status in [0, 99, 600, 999] {
            assert_eq!(
                UsageEntry::new(t, r, p, "gpt-5", "openai", bad_status, 1, 1, 1),
                Err(LedgerError::InvalidStatusCode)
            );
        }

        // Exact valid boundary values (128-byte identifiers, status 100 & 599, i64::MAX metrics).
        let max_id = "m".repeat(MAX_IDENTIFIER_LEN);
        assert!(UsageEntry::new(t, r, p, max_id.clone(), max_id, 100, 0, 0, 0).is_ok());
        assert!(
            UsageEntry::new(
                t,
                r,
                p,
                "gpt-5",
                "openai",
                599,
                MAX_PG_BIGINT_METRIC,
                MAX_PG_BIGINT_METRIC,
                MAX_PG_BIGINT_METRIC
            )
            .is_ok()
        );
        assert_eq!(
            UsageEntry::new(
                t,
                r,
                p,
                "gpt-5",
                "openai",
                200,
                MAX_PG_BIGINT_METRIC + 1,
                0,
                0
            ),
            Err(LedgerError::MetricOutOfRange)
        );
        assert_eq!(
            UsageEntry::new(
                t,
                r,
                p,
                "gpt-5",
                "openai",
                200,
                0,
                MAX_PG_BIGINT_METRIC + 1,
                0
            ),
            Err(LedgerError::MetricOutOfRange)
        );
        assert_eq!(
            UsageEntry::new(
                t,
                r,
                p,
                "gpt-5",
                "openai",
                200,
                0,
                0,
                MAX_PG_BIGINT_METRIC + 1
            ),
            Err(LedgerError::MetricOutOfRange)
        );

        let ok = UsageEntry::new(t, r, p, "openai/gpt-5", "openai", 200, 10, 20, 300).unwrap();
        assert_eq!(ok.tenant_id(), t);
        assert_eq!(ok.request_id(), r);
        assert_eq!(ok.principal_id(), p);
        assert_eq!(ok.model_id(), "openai/gpt-5");
        assert_eq!(ok.provider_id(), "openai");
        assert_eq!(ok.status_code(), 200);
        assert_eq!(ok.input_tokens(), 10);
        assert_eq!(ok.output_tokens(), 20);
        assert_eq!(ok.cost_micro_usd(), 300);

        let all_errors = [
            LedgerError::NilTenant,
            LedgerError::NilRequestId,
            LedgerError::NilPrincipal,
            LedgerError::InvalidModelId,
            LedgerError::InvalidProviderId,
            LedgerError::InvalidStatusCode,
            LedgerError::MetricOutOfRange,
            LedgerError::TenantMismatch,
            LedgerError::TransactionAborted,
        ];
        let rendered: HashSet<String> = all_errors.iter().map(ToString::to_string).collect();
        assert_eq!(rendered.len(), all_errors.len());
        assert!(rendered.iter().all(|msg| !msg.is_empty()));
    }
}
