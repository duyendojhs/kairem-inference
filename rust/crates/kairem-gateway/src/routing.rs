//! Authenticated HTTP gateway routing integration (ADR-004, ADR-005, I-01, I-03, I-09, I-17, I-18).
//!
//! Bridges fail-closed gateway authentication (`crate::authenticate`) with the deterministic
//! quota-aware [`kairem_router::Router`], deriving tenant isolation and tenant-keyed prefix
//! fingerprints exclusively from the verified [`kairem_security::auth::TenantContext`].

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use http::Request;
use kairem_registry::RequiredCapabilities;
use kairem_router::{
    DispatchResult, OperatorAlert, PrefixAffinityKey, RouteError, RouteRequest, Router,
    SelectedTarget, UpstreamOutcome, prefix_fingerprint,
};
use kairem_security::auth::Authenticator;
use kairem_storage::lua::QuotaStore;
use kairem_storage::redis::TenantNamespace;

/// Lightweight latch recording whether the first response byte has been emitted to the client (`I-09`).
///
/// Once [`FirstByteLatch::mark_emitted`] is called, any subsequent upstream failure is guaranteed
/// to report `first_byte_emitted = true` to the router so retries and failovers are strictly blocked.
#[derive(Clone, Default)]
pub struct FirstByteLatch {
    emitted: Arc<AtomicBool>,
}

impl FirstByteLatch {
    /// Creates a fresh unemitted latch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            emitted: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Creates a latch sharing an existing atomic flag (e.g. from [`SelectedTarget::first_byte_flag`]).
    #[must_use]
    pub fn from_shared(emitted: Arc<AtomicBool>) -> Self {
        Self { emitted }
    }

    /// Marks that at least one response byte has been emitted to the downstream client.
    pub fn mark_emitted(&self) {
        self.emitted.store(true, Ordering::Release);
    }

    /// Returns `true` if [`FirstByteLatch::mark_emitted`] has been called on this latch.
    #[must_use]
    pub fn was_emitted(&self) -> bool {
        self.emitted.load(Ordering::Acquire)
    }
}

impl fmt::Debug for FirstByteLatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstByteLatch")
            .field("emitted", &self.was_emitted())
            .finish()
    }
}

/// Redacted, HTTP-mappable gateway routing error (zero secrets, zero prompts; `I-01`, `I-02`).
#[derive(Clone, PartialEq, Eq)]
pub enum GatewayRouteError {
    Unauthorized,
    UnknownModel,
    BudgetExceeded,
    BudgetCapUnset,
    BudgetStoreUnavailable,
    NoEligibleCandidate,
    RetriesExhausted {
        last_status: u16,
        attempts: u8,
        alerts: Vec<OperatorAlert>,
    },
    UpstreamFailedAfterFirstByte {
        status: u16,
        alerts: Vec<OperatorAlert>,
    },
    UpstreamNonRetryable {
        status: u16,
        alerts: Vec<OperatorAlert>,
    },
    SettlementFailed {
        alerts: Vec<OperatorAlert>,
    },
    SettlementOutboxUnavailable {
        alerts: Vec<OperatorAlert>,
    },
    PricingOverflow,
    InvalidRequest,
    InvalidTenant,
}

impl GatewayRouteError {
    /// Maps this error to its canonical redacted HTTP status code.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Unauthorized | Self::InvalidTenant => 401,
            Self::InvalidRequest => 400,
            Self::UnknownModel => 404,
            Self::BudgetExceeded => 402,
            Self::BudgetCapUnset
            | Self::BudgetStoreUnavailable
            | Self::NoEligibleCandidate
            | Self::RetriesExhausted { .. }
            | Self::SettlementFailed { .. }
            | Self::SettlementOutboxUnavailable { .. } => 503,
            Self::UpstreamFailedAfterFirstByte { .. } => 502,
            Self::UpstreamNonRetryable { status, .. } => *status,
            Self::PricingOverflow => 500,
        }
    }

    /// Returns any redacted [`OperatorAlert`] items emitted prior to this error.
    #[must_use]
    pub fn alerts(&self) -> &[OperatorAlert] {
        match self {
            Self::RetriesExhausted { alerts, .. }
            | Self::UpstreamFailedAfterFirstByte { alerts, .. }
            | Self::UpstreamNonRetryable { alerts, .. }
            | Self::SettlementFailed { alerts }
            | Self::SettlementOutboxUnavailable { alerts } => alerts.as_slice(),
            Self::Unauthorized
            | Self::UnknownModel
            | Self::BudgetExceeded
            | Self::BudgetCapUnset
            | Self::BudgetStoreUnavailable
            | Self::NoEligibleCandidate
            | Self::PricingOverflow
            | Self::InvalidRequest
            | Self::InvalidTenant => &[],
        }
    }
}

impl From<RouteError> for GatewayRouteError {
    fn from(err: RouteError) -> Self {
        match err {
            RouteError::UnknownModel => Self::UnknownModel,
            RouteError::NoEligibleCandidate => Self::NoEligibleCandidate,
            RouteError::BudgetCapUnset => Self::BudgetCapUnset,
            RouteError::BudgetExceeded => Self::BudgetExceeded,
            RouteError::BudgetStoreUnavailable => Self::BudgetStoreUnavailable,
            RouteError::PricingOverflow => Self::PricingOverflow,
            RouteError::UpstreamNonRetryable { status, alerts } => {
                Self::UpstreamNonRetryable { status, alerts }
            }
            RouteError::UpstreamFailedAfterFirstByte { status, alerts } => {
                Self::UpstreamFailedAfterFirstByte { status, alerts }
            }
            RouteError::RetriesExhausted {
                last_status,
                attempts,
                alerts,
            } => Self::RetriesExhausted {
                last_status,
                attempts,
                alerts,
            },
            RouteError::SettlementFailed { alerts } => Self::SettlementFailed { alerts },
            RouteError::SettlementOutboxUnavailable { alerts } => {
                Self::SettlementOutboxUnavailable { alerts }
            }
            RouteError::InvalidRequest => Self::InvalidRequest,
            RouteError::InvalidQuotaKey => Self::InvalidTenant,
        }
    }
}

impl fmt::Display for GatewayRouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("unauthenticated request rejected"),
            Self::UnknownModel => f.write_str("unknown canonical model"),
            Self::BudgetExceeded => f.write_str("tenant hard budget cap exceeded"),
            Self::BudgetCapUnset => f.write_str("paid routing refused: hard budget cap unset"),
            Self::BudgetStoreUnavailable => {
                f.write_str("routing failed closed: quota store unavailable")
            }
            Self::NoEligibleCandidate => f.write_str("no eligible upstream endpoint available"),
            Self::RetriesExhausted {
                last_status,
                attempts,
                ..
            } => write!(
                f,
                "upstream retries exhausted after {attempts} attempt(s) (last status {last_status})"
            ),
            Self::UpstreamFailedAfterFirstByte { status, .. } => {
                write!(
                    f,
                    "upstream stream failed after first byte (status {status})"
                )
            }
            Self::UpstreamNonRetryable { status, .. } => {
                write!(f, "upstream returned non-retryable status {status}")
            }
            Self::SettlementFailed { .. } => {
                f.write_str("post-dispatch paid settlement failed; reservation kept fail-closed")
            }
            Self::SettlementOutboxUnavailable { .. } => f.write_str(
                "durable settlement outbox unavailable; paid routing failed closed (I-17)",
            ),
            Self::PricingOverflow => f.write_str("pricing calculation overflowed bounds"),
            Self::InvalidRequest => f.write_str("invalid routing request parameters"),
            Self::InvalidTenant => f.write_str("invalid verified tenant context"),
        }
    }
}

impl fmt::Debug for GatewayRouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("GatewayRouteError::Unauthorized"),
            Self::UnknownModel => f.write_str("GatewayRouteError::UnknownModel"),
            Self::BudgetExceeded => f.write_str("GatewayRouteError::BudgetExceeded"),
            Self::BudgetCapUnset => f.write_str("GatewayRouteError::BudgetCapUnset"),
            Self::BudgetStoreUnavailable => {
                f.write_str("GatewayRouteError::BudgetStoreUnavailable")
            }
            Self::NoEligibleCandidate => f.write_str("GatewayRouteError::NoEligibleCandidate"),
            Self::RetriesExhausted {
                last_status,
                attempts,
                alerts,
            } => f
                .debug_struct("RetriesExhausted")
                .field("last_status", last_status)
                .field("attempts", attempts)
                .field("alert_count", &alerts.len())
                .finish(),
            Self::UpstreamFailedAfterFirstByte { status, alerts } => f
                .debug_struct("UpstreamFailedAfterFirstByte")
                .field("status", status)
                .field("alert_count", &alerts.len())
                .finish(),
            Self::UpstreamNonRetryable { status, alerts } => f
                .debug_struct("UpstreamNonRetryable")
                .field("status", status)
                .field("alert_count", &alerts.len())
                .finish(),
            Self::SettlementFailed { alerts } => f
                .debug_struct("SettlementFailed")
                .field("alert_count", &alerts.len())
                .finish(),
            Self::SettlementOutboxUnavailable { alerts } => f
                .debug_struct("SettlementOutboxUnavailable")
                .field("alert_count", &alerts.len())
                .finish(),
            Self::PricingOverflow => f.write_str("GatewayRouteError::PricingOverflow"),
            Self::InvalidRequest => f.write_str("GatewayRouteError::InvalidRequest"),
            Self::InvalidTenant => f.write_str("GatewayRouteError::InvalidTenant"),
        }
    }
}

impl std::error::Error for GatewayRouteError {}

/// Gateway-level routing metadata derived from an incoming request without retaining prompt text.
#[derive(Clone, PartialEq, Eq)]
pub struct GatewayRoutingInput<'a> {
    pub canonical_model: String,
    pub required: RequiredCapabilities,
    pub estimated_prompt_tokens: u64,
    pub max_output_tokens: u64,
    pub normalized_prefix: Option<&'a [u8]>,
    pub now_ms: u64,
    pub jitter_seed: u64,
}

impl fmt::Debug for GatewayRoutingInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redact `normalized_prefix` bytes to enforce I-01 zero-prompt-retention.
        f.debug_struct("GatewayRoutingInput")
            .field("canonical_model", &self.canonical_model)
            .field("required", &self.required)
            .field("estimated_prompt_tokens", &self.estimated_prompt_tokens)
            .field("max_output_tokens", &self.max_output_tokens)
            .field(
                "normalized_prefix",
                &self.normalized_prefix.map(|_| "[redacted]"),
            )
            .field("now_ms", &self.now_ms)
            .field("jitter_seed", &self.jitter_seed)
            .finish()
    }
}

/// Authenticated HTTP gateway wrapper around [`kairem_router::Router`].
#[derive(Clone, Debug)]
pub struct GatewayRouter<S: QuotaStore + Clone + Send + Sync + 'static> {
    router: Router<S>,
    affinity_key: PrefixAffinityKey,
}

impl<S: QuotaStore + Clone + Send + Sync + 'static> GatewayRouter<S> {
    /// Creates a new [`GatewayRouter`] with the given [`Router`] and tenant prefix-affinity key.
    #[must_use]
    pub fn new(router: Router<S>, affinity_key: PrefixAffinityKey) -> Self {
        Self {
            router,
            affinity_key,
        }
    }

    /// Returns a reference to the underlying [`Router`].
    #[must_use]
    pub fn router(&self) -> &Router<S> {
        &self.router
    }

    /// Returns a reference to the durable [`kairem_storage::outbox::SettlementOutbox`] attached
    /// to the underlying [`Router`], if any.
    #[must_use]
    pub fn outbox(&self) -> Option<&Arc<dyn kairem_storage::outbox::SettlementOutbox>> {
        self.router.outbox()
    }

    /// Returns a reference to the redacted [`PrefixAffinityKey`].
    #[must_use]
    pub fn affinity_key(&self) -> &PrefixAffinityKey {
        &self.affinity_key
    }

    /// Authenticates `http_req` strictly via [`crate::authenticate`], derives tenant identity
    /// and optional prefix fingerprint exclusively from the verified `TenantContext`, and
    /// dispatches through [`Router::dispatch`] with a per-attempt [`FirstByteLatch`].
    pub async fn dispatch_http<Body, T, F, Fut>(
        &self,
        auth: &Authenticator,
        http_req: &Request<Body>,
        input: &GatewayRoutingInput<'_>,
        mut call_upstream: F,
    ) -> Result<DispatchResult<T>, GatewayRouteError>
    where
        F: FnMut(SelectedTarget<'_>, FirstByteLatch) -> Fut,
        Fut: Future<Output = UpstreamOutcome<T>>,
    {
        // Step 1: Fail-closed authentication; never trusts `x-tenant-id` or untrusted headers (I-03).
        let ctx = crate::authenticate(auth, http_req).ok_or(GatewayRouteError::Unauthorized)?;

        // Step 2: Derive TenantNamespace strictly from the verified TenantContext.
        let tenant_id = ctx.tenant().into_bytes();
        let tenant =
            TenantNamespace::try_new(tenant_id).map_err(|_| GatewayRouteError::InvalidTenant)?;

        // Step 3: Compute optional tenant-keyed prefix fingerprint without retaining raw prompts (I-01, I-03).
        let prefix_fp = input
            .normalized_prefix
            .map(|prefix| prefix_fingerprint(&self.affinity_key, tenant_id, prefix));

        let route_req = RouteRequest {
            tenant,
            tenant_id,
            canonical_model: input.canonical_model.clone(),
            required: input.required,
            estimated_prompt_tokens: input.estimated_prompt_tokens,
            max_output_tokens: input.max_output_tokens,
            prefix_fingerprint: prefix_fp,
            now_ms: input.now_ms,
            jitter_seed: input.jitter_seed,
        };

        // Step 4: Dispatch via Router, sharing FirstByteLatch with SelectedTarget so post-byte-1
        // failures never retry (I-09) and paid stream drops do not refund reservation to 0 (I-17).
        self.router
            .dispatch(&route_req, |target| {
                let latch = FirstByteLatch::from_shared(target.first_byte_flag());
                let upstream_fut = call_upstream(target, latch.clone());
                async move {
                    match upstream_fut.await {
                        UpstreamOutcome::Failed {
                            status,
                            first_byte_emitted,
                            actual_prompt_tokens,
                            actual_output_tokens,
                        } => UpstreamOutcome::Failed {
                            status,
                            first_byte_emitted: first_byte_emitted || latch.was_emitted(),
                            actual_prompt_tokens,
                            actual_output_tokens,
                        },
                        ok => ok,
                    }
                }
            })
            .await
            .map_err(GatewayRouteError::from)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http::header::AUTHORIZATION;
    use kairem_ir::Dialect;
    use kairem_profiles::{
        CircuitBreakerPolicy, CompiledPolicy, HardBudgetCap, RetryPolicy, RoutingRule, SpendMode,
    };
    use kairem_registry::{
        Capabilities, CostTier, EndpointQuota, ModelEndpoint, ModelPricing, ModelRegistry,
    };
    use kairem_router::{RouterHandle, RoutingSnapshot};
    use kairem_security::auth::ActiveKey;
    use kairem_security::{Uuid, Zeroizing};
    use kairem_storage::lua::InMemoryQuotaStore;

    use super::*;

    const KEY_A: &str = "krm_live_tenant_a_routing_secret";
    const KEY_B: &str = "krm_live_tenant_b_routing_secret";
    const BASE_NOW_MS: u64 = 1_700_000_000_000;

    fn tenant_a() -> Uuid {
        Uuid::from_u128(0xAAAA_0001)
    }

    fn tenant_b() -> Uuid {
        Uuid::from_u128(0xBBBB_0002)
    }

    fn build_authenticator() -> Authenticator {
        let pepper = Zeroizing::new([0x33u8; 32]);
        let seeder = Authenticator::new(pepper.clone(), []).expect("seeder");
        let active_a = ActiveKey::new(
            seeder.digest(KEY_A.as_bytes()),
            tenant_a(),
            Uuid::from_u128(1),
        )
        .expect("active A");
        let active_b = ActiveKey::new(
            seeder.digest(KEY_B.as_bytes()),
            tenant_b(),
            Uuid::from_u128(2),
        )
        .expect("active B");
        Authenticator::new(pepper, [active_a, active_b]).expect("authenticator")
    }

    fn sample_endpoint(
        provider: &str,
        key: &str,
        tier: CostTier,
        owner: Option<[u8; 16]>,
    ) -> ModelEndpoint {
        ModelEndpoint {
            provider_id: provider.to_owned(),
            key_id: key.to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            upstream_model: format!("{provider}/gpt-4o"),
            dialect: Dialect::OpenAi,
            cost_tier: tier,
            tenant_owner: owner,
            weight: 100,
            capabilities: Capabilities {
                tools: true,
                vision: true,
                structured_json: true,
                max_context_tokens: 128_000,
            },
            pricing: if tier == CostTier::Tier2Paid {
                ModelPricing {
                    input_micro_usd_per_1k: 1_000,
                    output_micro_usd_per_1k: 2_000,
                }
            } else {
                ModelPricing::default()
            },
            quota: EndpointQuota {
                rpm: 100,
                tpm: 100_000,
                rpd: 1_000,
            },
        }
    }

    fn sample_input<'a>() -> GatewayRoutingInput<'a> {
        GatewayRoutingInput {
            canonical_model: "gpt-4o".to_owned(),
            required: RequiredCapabilities::default(),
            estimated_prompt_tokens: 1_000,
            max_output_tokens: 500,
            normalized_prefix: Some(b"secret prompt prefix must never appear in logs"),
            now_ms: BASE_NOW_MS,
            jitter_seed: 7,
        }
    }

    #[tokio::test]
    async fn unauthenticated_request_rejected_with_401() {
        let auth = build_authenticator();
        let mut reg = ModelRegistry::new();
        reg.register(sample_endpoint("groq", "free-1", CostTier::Tier1Free, None))
            .expect("register");
        let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
            name: "r1".to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            priority: 1,
            spend_mode: SpendMode::StrictFree,
            hard_budget_cap: None,
            retry: RetryPolicy::try_new(3, 10, 100).expect("retry"),
            breaker: CircuitBreakerPolicy::try_new(2, 5_000, 1).expect("breaker"),
            preferred_providers: Vec::new(),
        }])
        .expect("policy");

        let gw = GatewayRouter::new(
            Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                InMemoryQuotaStore::new(),
            ),
            PrefixAffinityKey::new([0x44; 32]),
        );

        let unauth_req = Request::builder()
            .uri("/v1/chat/completions")
            .header("x-tenant-id", tenant_a().to_string())
            .body(())
            .expect("request");

        let err = gw
            .dispatch_http::<(), (), _, _>(&auth, &unauth_req, &sample_input(), |_, _| async {
                panic!("unauthenticated request must never invoke upstream");
            })
            .await
            .expect_err("must reject unauthenticated request");

        assert_eq!(err, GatewayRouteError::Unauthorized);
        assert_eq!(err.status_code(), 401);
        assert!(err.alerts().is_empty());
    }

    #[tokio::test]
    async fn spoofed_x_tenant_id_header_is_ignored_and_verified_tenant_governs_routing() {
        let auth = build_authenticator();
        let mut reg = ModelRegistry::new();
        reg.register(sample_endpoint(
            "openai",
            "byok-a",
            CostTier::Tier2Paid,
            Some(tenant_a().into_bytes()),
        ))
        .expect("byok-a");
        reg.register(sample_endpoint(
            "anthropic",
            "byok-b",
            CostTier::Tier2Paid,
            Some(tenant_b().into_bytes()),
        ))
        .expect("byok-b");

        let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
            name: "paid".to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            priority: 1,
            spend_mode: SpendMode::PaidOnly,
            hard_budget_cap: Some(HardBudgetCap::try_new(100_000).expect("cap")),
            retry: RetryPolicy::try_new(2, 10, 100).expect("retry"),
            breaker: CircuitBreakerPolicy::try_new(2, 5_000, 1).expect("breaker"),
            preferred_providers: Vec::new(),
        }])
        .expect("policy");

        let gw = GatewayRouter::new(
            Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                InMemoryQuotaStore::new(),
            ),
            PrefixAffinityKey::new([0x55; 32]),
        );

        // Authenticated as Tenant A, but maliciously spoofs `x-tenant-id: <tenant_b>`.
        let spoofed_req = Request::builder()
            .uri(format!("/v1/chat/completions?tenant_id={}", tenant_b()))
            .header(AUTHORIZATION, format!("Bearer {KEY_A}"))
            .header("x-tenant-id", tenant_b().to_string())
            .body(())
            .expect("request");

        let res = gw
            .dispatch_http(&auth, &spoofed_req, &sample_input(), |target, _latch| {
                assert_eq!(target.endpoint.key_id, "byok-a");
                assert_eq!(target.endpoint.tenant_owner, Some(tenant_a().into_bytes()));
                async {
                    UpstreamOutcome::Success {
                        value: "tenant-a-only",
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 50,
                    }
                }
            })
            .await
            .expect("must route exclusively to Tenant A's BYOK endpoint");

        assert_eq!(res.key_id, "byok-a");
        assert_eq!(res.provider_id, "openai");
    }

    #[tokio::test]
    async fn first_byte_latch_blocks_retry_even_if_caller_reports_false() {
        let auth = build_authenticator();
        let mut reg = ModelRegistry::new();
        reg.register(sample_endpoint("alpha", "k1", CostTier::Tier1Free, None))
            .expect("k1");
        reg.register(sample_endpoint("beta", "k2", CostTier::Tier1Free, None))
            .expect("k2");

        let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
            name: "strict".to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            priority: 1,
            spend_mode: SpendMode::StrictFree,
            hard_budget_cap: None,
            retry: RetryPolicy::try_new(3, 10, 100).expect("retry"),
            breaker: CircuitBreakerPolicy::try_new(3, 5_000, 1).expect("breaker"),
            preferred_providers: Vec::new(),
        }])
        .expect("policy");

        let gw = GatewayRouter::new(
            Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                InMemoryQuotaStore::new(),
            ),
            PrefixAffinityKey::new([0x66; 32]),
        );

        let req = Request::builder()
            .uri("/v1/chat/completions")
            .header("x-api-key", KEY_A)
            .body(())
            .expect("request");

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let err = gw
            .dispatch_http(&auth, &req, &sample_input(), |_target, latch| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                assert!(!latch.was_emitted());
                latch.mark_emitted();
                assert!(latch.was_emitted());
                async {
                    // Even though caller mistakenly passes `first_byte_emitted: false`,
                    // FirstByteLatch enforces `first_byte_emitted = true` (I-09).
                    UpstreamOutcome::<&str>::Failed {
                        status: 503,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 100,
                        actual_output_tokens: 20,
                    }
                }
            })
            .await
            .expect_err("must block retry after byte 1");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            err,
            GatewayRouteError::UpstreamFailedAfterFirstByte {
                status: 503,
                alerts: Vec::new(),
            }
        );
        assert_eq!(err.status_code(), 502);
    }

    #[test]
    fn error_status_mapping_and_redaction_cover_all_variants() {
        let alert = OperatorAlert::KeyDisabled {
            tenant: TenantNamespace::try_new(tenant_a().into_bytes()).expect("ns"),
            provider_id: "openai".to_owned(),
            key_id: "k1".to_owned(),
            status: 401,
        };
        let settle_alert = OperatorAlert::SettlementPending {
            tenant: TenantNamespace::try_new(tenant_a().into_bytes()).expect("ns"),
            provider_id: "openai".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: "lease-1".to_owned(),
            actual_micro_usd: 500,
        };
        let outbox_alert = OperatorAlert::OutboxUnavailable {
            tenant: TenantNamespace::try_new(tenant_a().into_bytes()).expect("ns"),
            provider_id: "openai".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: "lease-2".to_owned(),
            actual_micro_usd: 750,
        };

        let cases: [(GatewayRouteError, u16); 14] = [
            (GatewayRouteError::Unauthorized, 401),
            (GatewayRouteError::UnknownModel, 404),
            (GatewayRouteError::BudgetExceeded, 402),
            (GatewayRouteError::BudgetCapUnset, 503),
            (GatewayRouteError::BudgetStoreUnavailable, 503),
            (GatewayRouteError::NoEligibleCandidate, 503),
            (
                GatewayRouteError::RetriesExhausted {
                    last_status: 503,
                    attempts: 3,
                    alerts: Vec::new(),
                },
                503,
            ),
            (
                GatewayRouteError::UpstreamFailedAfterFirstByte {
                    status: 503,
                    alerts: Vec::new(),
                },
                502,
            ),
            (
                GatewayRouteError::UpstreamNonRetryable {
                    status: 422,
                    alerts: vec![alert],
                },
                422,
            ),
            (
                GatewayRouteError::SettlementFailed {
                    alerts: vec![settle_alert.clone()],
                },
                503,
            ),
            (
                GatewayRouteError::SettlementOutboxUnavailable {
                    alerts: vec![outbox_alert.clone()],
                },
                503,
            ),
            (GatewayRouteError::PricingOverflow, 500),
            (GatewayRouteError::InvalidRequest, 400),
            (GatewayRouteError::InvalidTenant, 401),
        ];

        assert_eq!(
            GatewayRouteError::from(RouteError::InvalidRequest),
            GatewayRouteError::InvalidRequest
        );
        let mapped_settlement = GatewayRouteError::from(RouteError::SettlementFailed {
            alerts: vec![settle_alert.clone()],
        });
        assert_eq!(mapped_settlement.status_code(), 503);
        assert_eq!(mapped_settlement.alerts(), &[settle_alert]);
        let mapped_outbox = GatewayRouteError::from(RouteError::SettlementOutboxUnavailable {
            alerts: vec![outbox_alert.clone()],
        });
        assert_eq!(mapped_outbox.status_code(), 503);
        assert_eq!(mapped_outbox.alerts(), &[outbox_alert]);

        for (err, expected_status) in cases {
            assert_eq!(err.status_code(), expected_status);
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(!display.is_empty());
            assert!(!debug.is_empty());
            assert!(!display.contains(KEY_A));
            assert!(!debug.contains(KEY_A));
        }

        // Verify GatewayRoutingInput Debug redacts raw prompt prefixes (I-01).
        let input = sample_input();
        let debug_input = format!("{input:?}");
        assert!(debug_input.contains("[redacted]"));
        assert!(!debug_input.contains("secret prompt prefix"));
    }

    #[tokio::test]
    async fn first_byte_latch_retains_paid_reservation_on_stream_cancel() {
        let auth = Arc::new(build_authenticator());
        let mut reg = ModelRegistry::new();
        reg.register(sample_endpoint(
            "openai",
            "paid-1",
            CostTier::Tier2Paid,
            None,
        ))
        .expect("paid");
        let policy = CompiledPolicy::compile_rules(vec![RoutingRule {
            name: "paid".to_owned(),
            canonical_model: "gpt-4o".to_owned(),
            priority: 1,
            spend_mode: SpendMode::PaidOnly,
            hard_budget_cap: Some(HardBudgetCap::try_new(2_000).expect("cap")),
            retry: RetryPolicy::try_new(1, 10, 100).expect("retry"),
            breaker: CircuitBreakerPolicy::try_new(2, 5_000, 1).expect("breaker"),
            preferred_providers: Vec::new(),
        }])
        .expect("policy");

        let store = InMemoryQuotaStore::new();
        let gw = GatewayRouter::new(
            Router::with_virtual_clock(
                RouterHandle::new(RoutingSnapshot::new(policy, reg)),
                store.clone(),
            ),
            PrefixAffinityKey::new([0x77; 32]),
        );

        let emitted = Arc::new(tokio::sync::Notify::new());
        let emitted_inner = Arc::clone(&emitted);
        let auth_clone = Arc::clone(&auth);
        let task = tokio::spawn(async move {
            let req = Request::builder()
                .uri("/v1/chat/completions")
                .header(AUTHORIZATION, format!("Bearer {KEY_A}"))
                .body(())
                .expect("request");
            let input = GatewayRoutingInput {
                canonical_model: "gpt-4o".to_owned(),
                required: RequiredCapabilities::default(),
                estimated_prompt_tokens: 1_000,
                max_output_tokens: 500,
                normalized_prefix: None,
                now_ms: BASE_NOW_MS,
                jitter_seed: 7,
            };
            gw.dispatch_http(&auth_clone, &req, &input, |target, latch| {
                latch.mark_emitted();
                assert!(target.was_first_byte_emitted());
                let emitted_inner = Arc::clone(&emitted_inner);
                async move {
                    emitted_inner.notify_one();
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    UpstreamOutcome::Success {
                        value: "never",
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    }
                }
            })
            .await
        });

        let abort_handle = task.abort_handle();
        tokio::pin!(task);
        tokio::select! {
            () = emitted.notified() => {}
            early = &mut task => {
                panic!("gateway dispatch exited early: {early:?}");
            }
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                abort_handle.abort();
                panic!("timed out waiting for gateway latch emission");
            }
        }

        abort_handle.abort();
        let _ = task.await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let snap = store
            .budget_snapshot(TenantNamespace::try_new(tenant_a().into_bytes()).expect("ns"))
            .await
            .expect("snapshot");
        assert_eq!(snap.reserved_micro_usd, 2_000);
        assert_eq!(snap.spent_micro_usd, 0);
    }
}
