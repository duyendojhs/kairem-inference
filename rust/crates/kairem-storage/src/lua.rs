//! Two-phase atomic Redis 7 Lua quota, budget reservation, and circuit-breaker store
//! (ADR-004, ADR-006, I-03, I-09, I-17).

use crate::redis::{KeyError, TenantNamespace, validate_segment};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::timeout;

/// Embedded Phase 1 Lua script: atomic pre-dispatch key lease & micro-USD reservation.
pub const LEASE_AND_RESERVE_LUA: &str = include_str!("lua/lease_and_reserve.lua");

/// Embedded Phase 2 Lua script: atomic post-outcome budget reconciliation & health update.
pub const RECORD_OUTCOME_LUA: &str = include_str!("lua/record_outcome.lua");

/// Embedded cancel/drop-safe Lua script: atomic lease release without circuit-breaker penalty.
pub const RELEASE_LEASE_LUA: &str = include_str!("lua/release_lease.lua");

/// Default Tier-1 pre-emptive key rotation threshold (ADR-004: 85%).
pub const DEFAULT_PREEMPTIVE_PCT: u8 = 85;
/// Default concurrent probes permitted while a circuit breaker is half-open.
pub const DEFAULT_HALF_OPEN_PROBES: u32 = 1;
/// Default consecutive transient failures required to open a key's circuit breaker.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;
/// Default circuit-breaker cooldown duration in milliseconds.
pub const DEFAULT_COOLDOWN_MS: u64 = 30_000;
/// Default per-lease TTL in milliseconds for lazy orphan reaping (`5m`).
pub const DEFAULT_LEASE_TTL_MS: u64 = 300_000;
/// TTL in seconds for settled/released lease idempotency markers (matches `EX 3600` in Lua).
pub const SETTLED_MARKER_TTL_SECS: u64 = 3_600;
/// Maximum number of expired leases reaped per `lease_and_reserve` call (matches `LIMIT 0 32` in Lua).
pub const MAX_REAP_PER_CALL: usize = 32;

/// Maximum integer representable without precision loss in Redis Lua 5.1 IEEE-754 doubles (`2^53 - 1`).
pub const MAX_LUA_SAFE_INT: u64 = (1_u64 << 53) - 1;
/// Maximum quota limit with 100x headroom so `limit * 100` stays exact in Lua 5.1 (`9e13`).
pub const MAX_LUA_QUOTA_VALUE: u64 = 90_000_000_000_000;

const NIL_TENANT_PREFIX: &str = "kairem:v1:{00000000000000000000000000000000}:";
const TENANT_PREFIX_LEN: usize = 45;
const MAX_RESOURCE_LEN: usize = 128;
const MS_PER_MINUTE: u64 = 60_000;
const MS_PER_DAY: u64 = 86_400_000;

fn format_u64_buf(mut value: u64, buf: &mut [u8; 20]) -> &str {
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[idx..]).unwrap_or("0")
}

fn build_prefixed_key(prefix: &str, parts: &[&str]) -> Result<String, QuotaStoreError> {
    let mut resource_len = parts.len().saturating_sub(1);
    for part in parts {
        resource_len = resource_len.saturating_add(part.len());
    }
    if resource_len > MAX_RESOURCE_LEN {
        return Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong));
    }
    let mut key = String::with_capacity(prefix.len() + resource_len);
    key.push_str(prefix);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            key.push(':');
        }
        key.push_str(part);
    }
    Ok(key)
}

/// Errors returned by the atomic quota and circuit-breaker store.
///
/// Intentionally omits Redis passwords, raw server replies, and request payloads (`I-02`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuotaStoreError {
    InvalidKey(KeyError),
    InvalidInput(&'static str),
    CrossTenantKey,
    PermissionDenied,
    DuplicateLease,
    StoreUnavailable,
    ProtocolError,
}

impl From<KeyError> for QuotaStoreError {
    fn from(error: KeyError) -> Self {
        Self::InvalidKey(error)
    }
}

impl fmt::Debug for QuotaStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(err) => f.debug_tuple("InvalidKey").field(err).finish(),
            Self::InvalidInput(reason) => f.debug_tuple("InvalidInput").field(reason).finish(),
            Self::CrossTenantKey => f.write_str("CrossTenantKey"),
            Self::PermissionDenied => f.write_str("PermissionDenied"),
            Self::DuplicateLease => f.write_str("DuplicateLease"),
            Self::StoreUnavailable => f.write_str("StoreUnavailable"),
            Self::ProtocolError => f.write_str("ProtocolError"),
        }
    }
}

impl fmt::Display for QuotaStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(err) => write!(f, "invalid tenant quota key: {err}"),
            Self::InvalidInput(reason) => write!(f, "invalid quota store input: {reason}"),
            Self::CrossTenantKey => {
                f.write_str("quota key does not match verified tenant prefix (I-03)")
            }
            Self::PermissionDenied => {
                f.write_str("quota store denied access to key outside ACL tenant prefix (I-03)")
            }
            Self::DuplicateLease => {
                f.write_str("quota store rejected duplicate active lease identifier")
            }
            Self::StoreUnavailable => {
                f.write_str("quota store is unavailable or timed out (fail-closed per I-17)")
            }
            Self::ProtocolError => f.write_str("unexpected response from quota store script"),
        }
    }
}

impl std::error::Error for QuotaStoreError {}

/// Tenant-scoped micro-USD budget snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub spent_micro_usd: u64,
    pub reserved_micro_usd: u64,
}

impl BudgetSnapshot {
    #[must_use]
    pub const fn committed_micro_usd(&self) -> u64 {
        self.spent_micro_usd.saturating_add(self.reserved_micro_usd)
    }
}

/// Phase 1 pre-dispatch lease and budget reservation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRequest {
    pub tenant: TenantNamespace,
    pub provider_id: String,
    pub key_id: String,
    pub lease_id: String,
    pub lease_ttl_ms: u64,
    pub now_ms: u64,
    pub rpm_limit: Option<u64>,
    pub tpm_limit: Option<u64>,
    pub rpd_limit: Option<u64>,
    pub estimated_tokens: u64,
    pub preemptive_pct: u8,
    pub half_open_probes: u32,
    pub is_paid: bool,
    pub budget_cap_micro_usd: Option<u64>,
    pub reserve_micro_usd: u64,
}

/// Phase 1 atomic lease decision returned by `lease_and_reserve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseOutcome {
    Leased { reserved_micro_usd: u64 },
    KeyDisabled,
    Cooldown { until_ms: u64 },
    RateLimited,
    Preempted85Pct,
    CapUnset,
    BudgetExceeded { committed_micro_usd: u64 },
}

/// Upstream call outcome classification for Phase 2 reconciliation (`I-09`, ADR-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UpstreamOutcomeKind {
    Success = 0,
    TransientError = 1,
    PermanentAuthError = 2,
}

impl UpstreamOutcomeKind {
    #[must_use]
    pub const fn as_code(self) -> u8 {
        self as u8
    }
}

/// Phase 2 post-outcome budget reconciliation and key health update request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeRequest {
    pub tenant: TenantNamespace,
    pub provider_id: String,
    pub key_id: String,
    pub lease_id: String,
    pub now_ms: u64,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: u64,
    pub budget_cap_micro_usd: Option<u64>,
    pub estimated_tokens: u64,
    pub actual_tokens: u64,
    pub outcome: UpstreamOutcomeKind,
    pub failure_threshold: u32,
    pub cooldown_ms: u64,
}

/// Phase 2 atomic reconciliation result returned by `record_outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutcomeResult {
    pub refunded_micro_usd: u64,
    pub breaker_opened: bool,
    pub key_disabled_alert: bool,
    pub already_settled: bool,
    pub budget_cap_exceeded: bool,
    pub new_spent_micro_usd: u64,
}

/// Cancel / Drop-safe lease release request (`release_lease.lua`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRequest {
    pub tenant: TenantNamespace,
    pub provider_id: String,
    pub key_id: String,
    pub lease_id: String,
}

/// Cancel / Drop-safe atomic lease release result returned by `release_lease`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseResult {
    pub released_micro_usd: u64,
    pub released_probe: bool,
    pub already_settled: bool,
}

/// Resolved tenant-prefixed Redis keys for Phase 1 (`lease_and_reserve.lua`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseKeys {
    pub budget: String,
    pub state: String,
    pub rpm: String,
    pub tpm: String,
    pub rpd: String,
    pub budget_leases: String,
    pub probe_leases: String,
    pub settled: String,
    pub budget_lease_exp: String,
    pub probe_lease_exp: String,
}

impl LeaseKeys {
    pub fn build(
        tenant: TenantNamespace,
        provider_id: &str,
        key_id: &str,
        now_ms: u64,
        lease_id: &str,
    ) -> Result<Self, QuotaStoreError> {
        validate_segment(provider_id)?;
        validate_segment(key_id)?;
        validate_segment(lease_id)?;
        let prefix = tenant.prefix();
        let mut min_buf = [0_u8; 20];
        let mut day_buf = [0_u8; 20];
        let min_bucket = format_u64_buf(minute_bucket(now_ms), &mut min_buf);
        let day_bucket = format_u64_buf(day_bucket(now_ms), &mut day_buf);
        let keys = Self {
            budget: build_prefixed_key(&prefix, &["budget"])?,
            state: build_prefixed_key(&prefix, &["key", provider_id, key_id, "state"])?,
            rpm: build_prefixed_key(&prefix, &["key", provider_id, key_id, "rpm", min_bucket])?,
            tpm: build_prefixed_key(&prefix, &["key", provider_id, key_id, "tpm", min_bucket])?,
            rpd: build_prefixed_key(&prefix, &["key", provider_id, key_id, "rpd", day_bucket])?,
            budget_leases: build_prefixed_key(&prefix, &["budget_leases"])?,
            probe_leases: build_prefixed_key(
                &prefix,
                &["key", provider_id, key_id, "probe_leases"],
            )?,
            settled: build_prefixed_key(&prefix, &["settled", lease_id])?,
            budget_lease_exp: build_prefixed_key(&prefix, &["budget_lease_exp"])?,
            probe_lease_exp: build_prefixed_key(
                &prefix,
                &["key", provider_id, key_id, "probe_lease_exp"],
            )?,
        };
        verify_keys_belong_to_prefix(
            &prefix,
            &[
                keys.budget.as_str(),
                keys.state.as_str(),
                keys.rpm.as_str(),
                keys.tpm.as_str(),
                keys.rpd.as_str(),
                keys.budget_leases.as_str(),
                keys.probe_leases.as_str(),
                keys.settled.as_str(),
                keys.budget_lease_exp.as_str(),
                keys.probe_lease_exp.as_str(),
            ],
        )?;
        Ok(keys)
    }
}

/// Resolved tenant-prefixed Redis keys for Phase 2 (`record_outcome.lua`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeKeys {
    pub budget: String,
    pub state: String,
    pub tpm: String,
    pub budget_leases: String,
    pub probe_leases: String,
    pub settled: String,
    pub budget_lease_exp: String,
    pub probe_lease_exp: String,
}

impl OutcomeKeys {
    pub fn build(
        tenant: TenantNamespace,
        provider_id: &str,
        key_id: &str,
        now_ms: u64,
        lease_id: &str,
    ) -> Result<Self, QuotaStoreError> {
        validate_segment(provider_id)?;
        validate_segment(key_id)?;
        validate_segment(lease_id)?;
        let prefix = tenant.prefix();
        let mut min_buf = [0_u8; 20];
        let min_bucket = format_u64_buf(minute_bucket(now_ms), &mut min_buf);
        let keys = Self {
            budget: build_prefixed_key(&prefix, &["budget"])?,
            state: build_prefixed_key(&prefix, &["key", provider_id, key_id, "state"])?,
            tpm: build_prefixed_key(&prefix, &["key", provider_id, key_id, "tpm", min_bucket])?,
            budget_leases: build_prefixed_key(&prefix, &["budget_leases"])?,
            probe_leases: build_prefixed_key(
                &prefix,
                &["key", provider_id, key_id, "probe_leases"],
            )?,
            settled: build_prefixed_key(&prefix, &["settled", lease_id])?,
            budget_lease_exp: build_prefixed_key(&prefix, &["budget_lease_exp"])?,
            probe_lease_exp: build_prefixed_key(
                &prefix,
                &["key", provider_id, key_id, "probe_lease_exp"],
            )?,
        };
        verify_keys_belong_to_prefix(
            &prefix,
            &[
                keys.budget.as_str(),
                keys.state.as_str(),
                keys.tpm.as_str(),
                keys.budget_leases.as_str(),
                keys.probe_leases.as_str(),
                keys.settled.as_str(),
                keys.budget_lease_exp.as_str(),
                keys.probe_lease_exp.as_str(),
            ],
        )?;
        Ok(keys)
    }
}

/// Resolved tenant-prefixed Redis keys for cancel/drop-safe lease release (`release_lease.lua`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKeys {
    pub budget: String,
    pub state: String,
    pub budget_leases: String,
    pub probe_leases: String,
    pub settled: String,
    pub budget_lease_exp: String,
    pub probe_lease_exp: String,
}

impl ReleaseKeys {
    pub fn build(
        tenant: TenantNamespace,
        provider_id: &str,
        key_id: &str,
        lease_id: &str,
    ) -> Result<Self, QuotaStoreError> {
        validate_segment(provider_id)?;
        validate_segment(key_id)?;
        validate_segment(lease_id)?;
        let prefix = tenant.prefix();
        let keys = Self {
            budget: build_prefixed_key(&prefix, &["budget"])?,
            state: build_prefixed_key(&prefix, &["key", provider_id, key_id, "state"])?,
            budget_leases: build_prefixed_key(&prefix, &["budget_leases"])?,
            probe_leases: build_prefixed_key(
                &prefix,
                &["key", provider_id, key_id, "probe_leases"],
            )?,
            settled: build_prefixed_key(&prefix, &["settled", lease_id])?,
            budget_lease_exp: build_prefixed_key(&prefix, &["budget_lease_exp"])?,
            probe_lease_exp: build_prefixed_key(
                &prefix,
                &["key", provider_id, key_id, "probe_lease_exp"],
            )?,
        };
        verify_keys_belong_to_prefix(
            &prefix,
            &[
                keys.budget.as_str(),
                keys.state.as_str(),
                keys.budget_leases.as_str(),
                keys.probe_leases.as_str(),
                keys.settled.as_str(),
                keys.budget_lease_exp.as_str(),
                keys.probe_lease_exp.as_str(),
            ],
        )?;
        Ok(keys)
    }
}

/// Computes the 1-minute Unix bucket index for RPM/TPM quota windows.
#[must_use]
pub const fn minute_bucket(now_ms: u64) -> u64 {
    now_ms / MS_PER_MINUTE
}

/// Computes the 1-day UTC bucket index for RPD quota windows.
#[must_use]
pub const fn day_bucket(now_ms: u64) -> u64 {
    now_ms / MS_PER_DAY
}

/// Verifies that `prefix` is a valid non-nil `kairem:v1:{<32-hex>}:` prefix and that
/// every key in `keys` starts with it (`I-03`).
pub fn verify_keys_belong_to_prefix(prefix: &str, keys: &[&str]) -> Result<(), QuotaStoreError> {
    if prefix.len() != TENANT_PREFIX_LEN
        || !prefix.starts_with("kairem:v1:{")
        || !prefix.ends_with("}:")
        || prefix == NIL_TENANT_PREFIX
    {
        return Err(QuotaStoreError::CrossTenantKey);
    }
    let hex_part = &prefix[11..43];
    if !hex_part
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(QuotaStoreError::CrossTenantKey);
    }
    if keys.is_empty() || !keys.iter().all(|k| k.starts_with(prefix)) {
        return Err(QuotaStoreError::CrossTenantKey);
    }
    Ok(())
}

fn validate_lease_request(req: &LeaseRequest) -> Result<(), QuotaStoreError> {
    validate_segment(&req.lease_id)?;
    let _ = req.tenant.key(&format!("settled:{}", req.lease_id))?;
    if req.lease_ttl_ms == 0 || req.lease_ttl_ms > MAX_LUA_SAFE_INT {
        return Err(QuotaStoreError::InvalidInput(
            "lease_ttl_ms must be within 1..=MAX_LUA_SAFE_INT",
        ));
    }
    if req.preemptive_pct == 0 || req.preemptive_pct > 100 {
        return Err(QuotaStoreError::InvalidInput(
            "preemptive_pct must be within 1..=100",
        ));
    }
    if req.now_ms > MAX_LUA_SAFE_INT
        || req.estimated_tokens > MAX_LUA_SAFE_INT
        || req.reserve_micro_usd > MAX_LUA_SAFE_INT
        || req.budget_cap_micro_usd.unwrap_or(0) > MAX_LUA_SAFE_INT
    {
        return Err(QuotaStoreError::InvalidInput(
            "numeric lease parameter exceeds Lua 5.1 exact integer range",
        ));
    }
    match req.now_ms.checked_add(req.lease_ttl_ms) {
        Some(sum) if sum <= MAX_LUA_SAFE_INT => {}
        _ => {
            return Err(QuotaStoreError::InvalidInput(
                "now_ms + lease_ttl_ms exceeds Lua 5.1 exact integer range",
            ));
        }
    }
    for limit in [req.rpm_limit, req.tpm_limit, req.rpd_limit]
        .into_iter()
        .flatten()
    {
        if limit > MAX_LUA_QUOTA_VALUE {
            return Err(QuotaStoreError::InvalidInput(
                "quota limit exceeds Lua 5.1 exact percentage range",
            ));
        }
    }
    Ok(())
}

fn validate_outcome_request(req: &OutcomeRequest) -> Result<(), QuotaStoreError> {
    validate_segment(&req.lease_id)?;
    if req.failure_threshold == 0 {
        return Err(QuotaStoreError::InvalidInput(
            "failure_threshold must be >= 1",
        ));
    }
    if req.now_ms > MAX_LUA_SAFE_INT
        || req.reserved_micro_usd > MAX_LUA_SAFE_INT
        || req.actual_micro_usd > MAX_LUA_SAFE_INT
        || req.budget_cap_micro_usd.unwrap_or(0) > MAX_LUA_SAFE_INT
        || req.estimated_tokens > MAX_LUA_SAFE_INT
        || req.actual_tokens > MAX_LUA_SAFE_INT
        || req.cooldown_ms > MAX_LUA_SAFE_INT
    {
        return Err(QuotaStoreError::InvalidInput(
            "numeric outcome parameter exceeds Lua 5.1 exact integer range",
        ));
    }
    match req.now_ms.checked_add(req.cooldown_ms) {
        Some(sum) if sum <= MAX_LUA_SAFE_INT => Ok(()),
        _ => Err(QuotaStoreError::InvalidInput(
            "now_ms + cooldown_ms exceeds Lua 5.1 exact integer range",
        )),
    }
}

fn limit_to_lua_arg(limit: Option<u64>) -> i64 {
    match limit {
        Some(v) => v as i64,
        None => -1,
    }
}

fn parse_lease_reply(tag: &str, value: i64) -> Result<LeaseOutcome, QuotaStoreError> {
    let value_u64 = u64::try_from(value).map_err(|_| QuotaStoreError::ProtocolError)?;
    match tag {
        "LEASED" => Ok(LeaseOutcome::Leased {
            reserved_micro_usd: value_u64,
        }),
        "KEY_DISABLED" => Ok(LeaseOutcome::KeyDisabled),
        "COOLDOWN" => Ok(LeaseOutcome::Cooldown {
            until_ms: value_u64,
        }),
        "RATE_LIMITED" => Ok(LeaseOutcome::RateLimited),
        "PREEMPTED_85PCT" => Ok(LeaseOutcome::Preempted85Pct),
        "CAP_UNSET" => Ok(LeaseOutcome::CapUnset),
        "BUDGET_EXCEEDED" => Ok(LeaseOutcome::BudgetExceeded {
            committed_micro_usd: value_u64,
        }),
        _ => Err(QuotaStoreError::ProtocolError),
    }
}

fn parse_lua_flag(value: i64) -> Result<bool, QuotaStoreError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(QuotaStoreError::ProtocolError),
    }
}

fn parse_outcome_reply(
    refunded: i64,
    breaker_opened: i64,
    key_disabled_alert: i64,
    already_settled: i64,
    budget_cap_exceeded: i64,
    new_spent: i64,
) -> Result<OutcomeResult, QuotaStoreError> {
    let refunded_micro_usd = u64::try_from(refunded).map_err(|_| QuotaStoreError::ProtocolError)?;
    let new_spent_micro_usd =
        u64::try_from(new_spent).map_err(|_| QuotaStoreError::ProtocolError)?;
    Ok(OutcomeResult {
        refunded_micro_usd,
        breaker_opened: parse_lua_flag(breaker_opened)?,
        key_disabled_alert: parse_lua_flag(key_disabled_alert)?,
        already_settled: parse_lua_flag(already_settled)?,
        budget_cap_exceeded: parse_lua_flag(budget_cap_exceeded)?,
        new_spent_micro_usd,
    })
}

fn parse_release_reply(
    released: i64,
    released_probe: i64,
    already_settled: i64,
) -> Result<ReleaseResult, QuotaStoreError> {
    let released_micro_usd = u64::try_from(released).map_err(|_| QuotaStoreError::ProtocolError)?;
    Ok(ReleaseResult {
        released_micro_usd,
        released_probe: parse_lua_flag(released_probe)?,
        already_settled: parse_lua_flag(already_settled)?,
    })
}

fn map_redis_error(err: &redis::RedisError) -> QuotaStoreError {
    if let Some(code) = err.code() {
        if code == "NOPERM" {
            return QuotaStoreError::PermissionDenied;
        }
        if code == "ERR_CROSS_TENANT_KEY" {
            return QuotaStoreError::CrossTenantKey;
        }
        if code == "ERR_DUPLICATE_LEASE" {
            return QuotaStoreError::DuplicateLease;
        }
        if code == "ERR_CORRUPT_KEY_TYPE" || code == "ERR_SPENT_OVERFLOW" {
            return QuotaStoreError::ProtocolError;
        }
    }
    if let Some(detail) = err.detail() {
        if detail.contains("ERR_CROSS_TENANT_KEY") {
            return QuotaStoreError::CrossTenantKey;
        }
        if detail.contains("ERR_DUPLICATE_LEASE") {
            return QuotaStoreError::DuplicateLease;
        }
        if detail.contains("ERR_CORRUPT_KEY_TYPE") || detail.contains("ERR_SPENT_OVERFLOW") {
            return QuotaStoreError::ProtocolError;
        }
    }
    QuotaStoreError::StoreUnavailable
}

/// Async atomic quota, budget reservation, and circuit-breaker storage boundary.
pub trait QuotaStore: Send + Sync {
    fn lease_and_reserve(
        &self,
        req: &LeaseRequest,
    ) -> impl Future<Output = Result<LeaseOutcome, QuotaStoreError>> + Send;

    fn record_outcome(
        &self,
        req: &OutcomeRequest,
    ) -> impl Future<Output = Result<OutcomeResult, QuotaStoreError>> + Send;

    fn release_lease(
        &self,
        req: &ReleaseRequest,
    ) -> impl Future<Output = Result<ReleaseResult, QuotaStoreError>> + Send;

    fn budget_snapshot(
        &self,
        tenant: TenantNamespace,
    ) -> impl Future<Output = Result<BudgetSnapshot, QuotaStoreError>> + Send;
}

/// Compiled Redis Lua script using `EVALSHA` with automatic `NOSCRIPT` fallback.
///
/// Computes the standard Redis SHA-1 digest in pure Rust with zero additional dependencies.
#[derive(Clone)]
pub struct LuaScript {
    source: &'static str,
    sha1: String,
}

impl LuaScript {
    #[must_use]
    pub fn new(source: &'static str) -> Self {
        Self {
            source,
            sha1: sha1_hex(source.as_bytes()),
        }
    }

    #[must_use]
    pub fn sha1(&self) -> &str {
        &self.sha1
    }

    pub async fn invoke_async<T: redis::FromRedisValue>(
        &self,
        conn: &mut redis::aio::MultiplexedConnection,
        keys: &[&str],
        args: &[&str],
    ) -> redis::RedisResult<T> {
        let mut evalsha = redis::cmd("EVALSHA");
        evalsha.arg(&self.sha1).arg(keys.len());
        for key in keys {
            evalsha.arg(*key);
        }
        for arg in args {
            evalsha.arg(*arg);
        }
        match evalsha.query_async::<T>(conn).await {
            Ok(reply) => Ok(reply),
            Err(err) if err.code() == Some("NOSCRIPT") => {
                let mut eval = redis::cmd("EVAL");
                eval.arg(self.source).arg(keys.len());
                for key in keys {
                    eval.arg(*key);
                }
                for arg in args {
                    eval.arg(*arg);
                }
                eval.query_async::<T>(conn).await
            }
            Err(err) => Err(err),
        }
    }
}

impl fmt::Debug for LuaScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LuaScript")
            .field("sha1", &self.sha1)
            .finish()
    }
}

/// FIPS 180-4 SHA-1 hex digest used exclusively for Redis `EVALSHA` script addressing.
fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let total_len = (data.len() + 9).div_ceil(64) * 64;
    let mut padded = vec![0_u8; total_len];
    padded[..data.len()].copy_from_slice(data);
    padded[data.len()] = 0x80;
    padded[total_len - 8..].copy_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

/// Redis 7 `EVALSHA`-backed atomic [`QuotaStore`] with bounded per-call deadlines.
#[derive(Clone)]
pub struct RedisQuotaStore {
    client: redis::Client,
    deadline: Duration,
    lease_script: LuaScript,
    outcome_script: LuaScript,
    release_script: LuaScript,
}

impl RedisQuotaStore {
    #[must_use]
    pub fn new(client: redis::Client, deadline: Duration) -> Self {
        Self {
            client,
            deadline,
            lease_script: LuaScript::new(LEASE_AND_RESERVE_LUA),
            outcome_script: LuaScript::new(RECORD_OUTCOME_LUA),
            release_script: LuaScript::new(RELEASE_LEASE_LUA),
        }
    }

    #[must_use]
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    #[must_use]
    pub fn lease_script_sha1(&self) -> &str {
        self.lease_script.sha1()
    }

    #[must_use]
    pub fn outcome_script_sha1(&self) -> &str {
        self.outcome_script.sha1()
    }

    #[must_use]
    pub fn release_script_sha1(&self) -> &str {
        self.release_script.sha1()
    }
}

impl fmt::Debug for RedisQuotaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately omits `self.client` so connection credentials can never leak (I-02).
        f.debug_struct("RedisQuotaStore")
            .field("deadline", &self.deadline)
            .finish()
    }
}

impl QuotaStore for RedisQuotaStore {
    async fn lease_and_reserve(&self, req: &LeaseRequest) -> Result<LeaseOutcome, QuotaStoreError> {
        validate_lease_request(req)?;
        let keys = LeaseKeys::build(
            req.tenant,
            &req.provider_id,
            &req.key_id,
            req.now_ms,
            &req.lease_id,
        )?;
        let prefix = req.tenant.prefix();
        let reserve_arg = if req.is_paid {
            req.reserve_micro_usd
        } else {
            0
        };
        let cap_arg = req.budget_cap_micro_usd.unwrap_or(0);

        let now_s = req.now_ms.to_string();
        let rpm_s = limit_to_lua_arg(req.rpm_limit).to_string();
        let tpm_s = limit_to_lua_arg(req.tpm_limit).to_string();
        let rpd_s = limit_to_lua_arg(req.rpd_limit).to_string();
        let est_s = req.estimated_tokens.to_string();
        let pct_s = req.preemptive_pct.to_string();
        let probes_s = req.half_open_probes.to_string();
        let paid_s = u8::from(req.is_paid).to_string();
        let cap_s = cap_arg.to_string();
        let res_s = reserve_arg.to_string();
        let ttl_s = req.lease_ttl_ms.to_string();

        let key_refs = [
            keys.budget.as_str(),
            keys.state.as_str(),
            keys.rpm.as_str(),
            keys.tpm.as_str(),
            keys.rpd.as_str(),
            keys.budget_leases.as_str(),
            keys.probe_leases.as_str(),
            keys.settled.as_str(),
            keys.budget_lease_exp.as_str(),
            keys.probe_lease_exp.as_str(),
        ];
        let arg_refs = [
            prefix.as_str(),
            now_s.as_str(),
            rpm_s.as_str(),
            tpm_s.as_str(),
            rpd_s.as_str(),
            est_s.as_str(),
            pct_s.as_str(),
            probes_s.as_str(),
            paid_s.as_str(),
            cap_s.as_str(),
            res_s.as_str(),
            req.lease_id.as_str(),
            ttl_s.as_str(),
        ];

        let op = async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            self.lease_script
                .invoke_async::<(String, i64)>(&mut conn, &key_refs, &arg_refs)
                .await
        };

        let (tag, value) = match timeout(self.deadline, op).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => return Err(map_redis_error(&err)),
            Err(_) => return Err(QuotaStoreError::StoreUnavailable),
        };
        parse_lease_reply(&tag, value)
    }

    async fn record_outcome(&self, req: &OutcomeRequest) -> Result<OutcomeResult, QuotaStoreError> {
        validate_outcome_request(req)?;
        let keys = OutcomeKeys::build(
            req.tenant,
            &req.provider_id,
            &req.key_id,
            req.now_ms,
            &req.lease_id,
        )?;
        let prefix = req.tenant.prefix();

        let now_s = req.now_ms.to_string();
        let res_s = req.reserved_micro_usd.to_string();
        let act_s = req.actual_micro_usd.to_string();
        let est_tok_s = req.estimated_tokens.to_string();
        let act_tok_s = req.actual_tokens.to_string();
        let code_s = req.outcome.as_code().to_string();
        let thresh_s = req.failure_threshold.to_string();
        let cool_s = req.cooldown_ms.to_string();
        let cap_s = req.budget_cap_micro_usd.unwrap_or(0).to_string();

        let key_refs = [
            keys.budget.as_str(),
            keys.state.as_str(),
            keys.tpm.as_str(),
            keys.budget_leases.as_str(),
            keys.probe_leases.as_str(),
            keys.settled.as_str(),
            keys.budget_lease_exp.as_str(),
            keys.probe_lease_exp.as_str(),
        ];
        let arg_refs = [
            prefix.as_str(),
            now_s.as_str(),
            res_s.as_str(),
            act_s.as_str(),
            est_tok_s.as_str(),
            act_tok_s.as_str(),
            code_s.as_str(),
            thresh_s.as_str(),
            cool_s.as_str(),
            req.lease_id.as_str(),
            cap_s.as_str(),
        ];

        let op = async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            self.outcome_script
                .invoke_async::<(i64, i64, i64, i64, i64, i64)>(&mut conn, &key_refs, &arg_refs)
                .await
        };

        let (
            refunded,
            breaker_opened,
            key_disabled_alert,
            already_settled,
            cap_exceeded,
            new_spent,
        ) = match timeout(self.deadline, op).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => return Err(map_redis_error(&err)),
            Err(_) => return Err(QuotaStoreError::StoreUnavailable),
        };
        parse_outcome_reply(
            refunded,
            breaker_opened,
            key_disabled_alert,
            already_settled,
            cap_exceeded,
            new_spent,
        )
    }

    async fn release_lease(&self, req: &ReleaseRequest) -> Result<ReleaseResult, QuotaStoreError> {
        let keys = ReleaseKeys::build(req.tenant, &req.provider_id, &req.key_id, &req.lease_id)?;
        let prefix = req.tenant.prefix();

        let key_refs = [
            keys.budget.as_str(),
            keys.state.as_str(),
            keys.budget_leases.as_str(),
            keys.probe_leases.as_str(),
            keys.settled.as_str(),
            keys.budget_lease_exp.as_str(),
            keys.probe_lease_exp.as_str(),
        ];
        let arg_refs = [prefix.as_str(), req.lease_id.as_str()];

        let op = async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            self.release_script
                .invoke_async::<(i64, i64, i64)>(&mut conn, &key_refs, &arg_refs)
                .await
        };

        let (released, released_probe, already_settled) = match timeout(self.deadline, op).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => return Err(map_redis_error(&err)),
            Err(_) => return Err(QuotaStoreError::StoreUnavailable),
        };
        parse_release_reply(released, released_probe, already_settled)
    }

    async fn budget_snapshot(
        &self,
        tenant: TenantNamespace,
    ) -> Result<BudgetSnapshot, QuotaStoreError> {
        let budget_key = tenant.key("budget")?;
        let op = async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            redis::cmd("HMGET")
                .arg(&budget_key)
                .arg("spent_micro_usd")
                .arg("reserved_micro_usd")
                .query_async::<(Option<u64>, Option<u64>)>(&mut conn)
                .await
        };

        let (spent, reserved) = match timeout(self.deadline, op).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => return Err(map_redis_error(&err)),
            Err(_) => return Err(QuotaStoreError::StoreUnavailable),
        };
        Ok(BudgetSnapshot {
            spent_micro_usd: spent.unwrap_or(0),
            reserved_micro_usd: reserved.unwrap_or(0),
        })
    }
}

#[derive(Default, Clone, Copy)]
struct KeyHealthState {
    disabled: bool,
    failures: u32,
    cooldown_until_ms: u64,
    half_open_inflight: u32,
}

type KeyScope = (TenantNamespace, String, String);
type WindowKey = (TenantNamespace, String, String, u64);

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OutcomeSummary {
    refunded_micro_usd: u64,
    breaker_opened: bool,
    key_disabled_alert: bool,
    budget_cap_exceeded: bool,
    new_spent_micro_usd: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettledRecord {
    Outcome(OutcomeSummary),
    Released,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SettledEntry {
    expires_at_ms: u64,
    record: SettledRecord,
}

#[derive(Default)]
struct InMemoryState {
    unavailable: bool,
    budgets: HashMap<TenantNamespace, BudgetSnapshot>,
    key_health: HashMap<KeyScope, KeyHealthState>,
    rpm: HashMap<WindowKey, u64>,
    tpm: HashMap<WindowKey, u64>,
    rpd: HashMap<WindowKey, u64>,
    budget_leases: HashMap<TenantNamespace, HashMap<String, (u64, u64)>>,
    budget_lease_exp: HashMap<TenantNamespace, BTreeSet<(u64, String)>>,
    probe_leases: HashMap<KeyScope, HashMap<String, u64>>,
    probe_lease_exp: HashMap<KeyScope, BTreeSet<(u64, String)>>,
    settled_leases: HashMap<TenantNamespace, HashMap<String, SettledEntry>>,
    settled_lease_exp: HashMap<TenantNamespace, BTreeSet<(u64, String)>>,
    last_tenant_now_ms: HashMap<TenantNamespace, u64>,
}

impl InMemoryState {
    fn record_tenant_now(&mut self, tenant: TenantNamespace, now_ms: u64) {
        let entry = self.last_tenant_now_ms.entry(tenant).or_insert(0);
        *entry = (*entry).max(now_ms);
    }

    fn prune_expired_settled(&mut self, tenant: TenantNamespace, now_ms: u64) {
        let expired: Vec<(u64, String)> =
            if let Some(exp_set) = self.settled_lease_exp.get_mut(&tenant) {
                let mut popped = Vec::new();
                while popped.len() < MAX_REAP_PER_CALL {
                    let Some((exp_ms, _)) = exp_set.first() else {
                        break;
                    };
                    if *exp_ms > now_ms {
                        break;
                    }
                    if let Some(item) = exp_set.pop_first() {
                        popped.push(item);
                    }
                }
                popped
            } else {
                Vec::new()
            };

        if !expired.is_empty()
            && let Some(settled) = self.settled_leases.get_mut(&tenant)
        {
            for (exp_ms, settled_key) in expired {
                if settled
                    .get(&settled_key)
                    .is_some_and(|entry| entry.expires_at_ms == exp_ms)
                {
                    settled.remove(&settled_key);
                }
            }
        }
    }

    fn get_settled(
        &mut self,
        tenant: TenantNamespace,
        settled_key: &str,
        now_ms: u64,
    ) -> Option<SettledRecord> {
        self.prune_expired_settled(tenant, now_ms);
        let settled = self.settled_leases.get_mut(&tenant)?;
        let entry = *settled.get(settled_key)?;
        if entry.expires_at_ms <= now_ms {
            settled.remove(settled_key);
            if let Some(exp_set) = self.settled_lease_exp.get_mut(&tenant) {
                exp_set.remove(&(entry.expires_at_ms, settled_key.to_owned()));
            }
            None
        } else {
            Some(entry.record)
        }
    }

    fn is_settled(&mut self, tenant: TenantNamespace, settled_key: &str, now_ms: u64) -> bool {
        self.get_settled(tenant, settled_key, now_ms).is_some()
    }

    fn store_settled(
        &mut self,
        tenant: TenantNamespace,
        settled_key: String,
        now_ms: u64,
        record: SettledRecord,
    ) {
        let expires_at_ms = now_ms.saturating_add(SETTLED_MARKER_TTL_SECS.saturating_mul(1_000));
        self.settled_leases.entry(tenant).or_default().insert(
            settled_key.clone(),
            SettledEntry {
                expires_at_ms,
                record,
            },
        );
        self.settled_lease_exp
            .entry(tenant)
            .or_default()
            .insert((expires_at_ms, settled_key));
    }
}

/// Thread-safe in-memory semantic mirror of the Redis 7 Lua scripts for deterministic
/// offline verification (`I-03`, `I-09`, `I-12`, `I-17`).
#[derive(Clone, Default)]
pub struct InMemoryQuotaStore {
    state: Arc<Mutex<InMemoryState>>,
}

impl InMemoryQuotaStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates a Redis outage so all store operations fail closed with
    /// [`QuotaStoreError::StoreUnavailable`] (`I-17`).
    pub fn set_unavailable(&self, unavailable: bool) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.unavailable = unavailable;
    }

    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.unavailable
    }
}

impl fmt::Debug for InMemoryQuotaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("InMemoryQuotaStore")
            .field("unavailable", &guard.unavailable)
            .field("tenants", &guard.budgets.len())
            .field("tracked_keys", &guard.key_health.len())
            .finish()
    }
}

fn validate_in_memory_segments(
    provider_id: &str,
    key_id: &str,
    lease_id: &str,
    now_ms: Option<u64>,
) -> Result<(), QuotaStoreError> {
    validate_segment(provider_id)?;
    validate_segment(key_id)?;
    validate_segment(lease_id)?;
    let key_base_len = 5_usize
        .saturating_add(provider_id.len())
        .saturating_add(key_id.len());
    let max_suffix_len = match now_ms {
        Some(ts) => {
            let bucket_digits = minute_bucket(ts)
                .checked_ilog10()
                .map_or(1, |d| d as usize + 1);
            16_usize.max(5_usize.saturating_add(bucket_digits))
        }
        None => 16_usize,
    };
    if key_base_len.saturating_add(max_suffix_len) > 128
        || 8_usize.saturating_add(lease_id.len()) > 128
    {
        return Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong));
    }
    Ok(())
}

impl QuotaStore for InMemoryQuotaStore {
    async fn lease_and_reserve(&self, req: &LeaseRequest) -> Result<LeaseOutcome, QuotaStoreError> {
        validate_lease_request(req)?;
        validate_in_memory_segments(
            &req.provider_id,
            &req.key_id,
            &req.lease_id,
            Some(req.now_ms),
        )?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.unavailable {
            return Err(QuotaStoreError::StoreUnavailable);
        }
        guard.record_tenant_now(req.tenant, req.now_ms);

        let scope: KeyScope = (req.tenant, req.provider_id.clone(), req.key_id.clone());

        // 0. Lazy O(log N) bounded orphan reaping before duplicate/cooldown/budget checks.
        let mut current_reserved = guard
            .budgets
            .get(&req.tenant)
            .map_or(0, |b| b.reserved_micro_usd);
        let mut reaped_reserved = 0_u64;
        let expired_budget_ids: Vec<String> =
            if let Some(exp_set) = guard.budget_lease_exp.get_mut(&req.tenant) {
                let mut ids = Vec::new();
                while ids.len() < MAX_REAP_PER_CALL {
                    let Some((exp_ms, _)) = exp_set.first() else {
                        break;
                    };
                    if *exp_ms > req.now_ms {
                        break;
                    }
                    if let Some((_, lid)) = exp_set.pop_first() {
                        ids.push(lid);
                    }
                }
                ids
            } else {
                Vec::new()
            };
        if !expired_budget_ids.is_empty()
            && let Some(leases) = guard.budget_leases.get_mut(&req.tenant)
        {
            for lid in expired_budget_ids {
                if let Some((entry_res, _)) = leases.remove(&lid) {
                    let release = current_reserved.min(entry_res);
                    current_reserved -= release;
                    reaped_reserved = reaped_reserved.saturating_add(release);
                }
            }
        }
        if reaped_reserved > 0 {
            let budget = guard.budgets.entry(req.tenant).or_default();
            budget.reserved_micro_usd = current_reserved;
        }

        let expired_probe_ids: Vec<String> =
            if let Some(exp_set) = guard.probe_lease_exp.get_mut(&scope) {
                let mut ids = Vec::new();
                while ids.len() < MAX_REAP_PER_CALL {
                    let Some((exp_ms, _)) = exp_set.first() else {
                        break;
                    };
                    if *exp_ms > req.now_ms {
                        break;
                    }
                    if let Some((_, lid)) = exp_set.pop_first() {
                        ids.push(lid);
                    }
                }
                ids
            } else {
                Vec::new()
            };
        let mut reaped_probes = false;
        let active_probes = if let Some(probes) = guard.probe_leases.get_mut(&scope) {
            for lid in expired_probe_ids {
                if probes.remove(&lid).is_some() {
                    reaped_probes = true;
                }
            }
            u32::try_from(probes.len()).unwrap_or(u32::MAX)
        } else {
            0
        };
        if reaped_probes {
            let entry = guard.key_health.entry(scope.clone()).or_default();
            entry.half_open_inflight = active_probes;
        }

        // Duplicate active or already-settled lease guard.
        let dup_budget = guard
            .budget_leases
            .get(&req.tenant)
            .is_some_and(|leases| leases.contains_key(&req.lease_id));
        let dup_probe = guard
            .probe_leases
            .get(&scope)
            .is_some_and(|probes| probes.contains_key(&req.lease_id));
        let already_settled = guard.is_settled(req.tenant, &req.lease_id, req.now_ms);
        if dup_budget || dup_probe || already_settled {
            return Err(QuotaStoreError::DuplicateLease);
        }

        let health = guard.key_health.get(&scope).copied().unwrap_or_default();

        // 1. Key disabled check.
        if health.disabled {
            return Ok(LeaseOutcome::KeyDisabled);
        }

        // 2. Cooldown / half-open probe gate.
        let is_half_open_probe = if health.cooldown_until_ms > req.now_ms {
            return Ok(LeaseOutcome::Cooldown {
                until_ms: health.cooldown_until_ms,
            });
        } else if health.cooldown_until_ms > 0 {
            if req.half_open_probes == 0 || active_probes >= req.half_open_probes {
                return Ok(LeaseOutcome::Cooldown {
                    until_ms: health.cooldown_until_ms,
                });
            }
            true
        } else {
            false
        };

        // 3. RPM / TPM / RPD checks: hard limits first, then pre-emptive threshold.
        let min_bucket = minute_bucket(req.now_ms);
        let day_bucket = day_bucket(req.now_ms);
        let rpm_key: WindowKey = (
            req.tenant,
            req.provider_id.clone(),
            req.key_id.clone(),
            min_bucket,
        );
        let tpm_key = rpm_key.clone();
        let rpd_key: WindowKey = (
            req.tenant,
            req.provider_id.clone(),
            req.key_id.clone(),
            day_bucket,
        );

        let rpm_used = guard.rpm.get(&rpm_key).copied().unwrap_or(0);
        let tpm_used = guard.tpm.get(&tpm_key).copied().unwrap_or(0);
        let rpd_used = guard.rpd.get(&rpd_key).copied().unwrap_or(0);

        if let Some(lim) = req.rpm_limit
            && rpm_used >= lim
        {
            return Ok(LeaseOutcome::RateLimited);
        }
        if let Some(lim) = req.tpm_limit
            && (tpm_used >= lim || tpm_used.saturating_add(req.estimated_tokens) > lim)
        {
            return Ok(LeaseOutcome::RateLimited);
        }
        if let Some(lim) = req.rpd_limit
            && rpd_used >= lim
        {
            return Ok(LeaseOutcome::RateLimited);
        }

        let pct = u128::from(req.preemptive_pct);
        if let Some(lim) = req.rpm_limit
            && u128::from(rpm_used) * 100 >= u128::from(lim) * pct
        {
            return Ok(LeaseOutcome::Preempted85Pct);
        }
        if let Some(lim) = req.tpm_limit
            && u128::from(tpm_used) * 100 >= u128::from(lim) * pct
        {
            return Ok(LeaseOutcome::Preempted85Pct);
        }
        if let Some(lim) = req.rpd_limit
            && u128::from(rpd_used) * 100 >= u128::from(lim) * pct
        {
            return Ok(LeaseOutcome::Preempted85Pct);
        }

        // 4. Paid budget reservation check (fail-closed per I-17).
        let actual_reserved = if req.is_paid {
            let cap = req.budget_cap_micro_usd.unwrap_or(0);
            if cap == 0 {
                return Ok(LeaseOutcome::CapUnset);
            }
            let budget = guard.budgets.get(&req.tenant).copied().unwrap_or_default();
            let committed = budget.committed_micro_usd();
            if committed.saturating_add(req.reserve_micro_usd) > cap {
                return Ok(LeaseOutcome::BudgetExceeded {
                    committed_micro_usd: committed,
                });
            }
            req.reserve_micro_usd
        } else {
            0
        };

        // 5. Commit all mutations atomically.
        let expires_at_ms = req.now_ms.saturating_add(req.lease_ttl_ms);
        if req.is_paid && actual_reserved > 0 {
            let budget = guard.budgets.entry(req.tenant).or_default();
            budget.reserved_micro_usd = budget.reserved_micro_usd.saturating_add(actual_reserved);
            guard
                .budget_leases
                .entry(req.tenant)
                .or_default()
                .insert(req.lease_id.clone(), (actual_reserved, expires_at_ms));
            guard
                .budget_lease_exp
                .entry(req.tenant)
                .or_default()
                .insert((expires_at_ms, req.lease_id.clone()));
        }
        let rpm_entry = guard.rpm.entry(rpm_key).or_insert(0);
        *rpm_entry = rpm_entry.saturating_add(1);
        if req.estimated_tokens > 0 {
            let tpm_entry = guard.tpm.entry(tpm_key).or_insert(0);
            *tpm_entry = tpm_entry.saturating_add(req.estimated_tokens);
        }
        let rpd_entry = guard.rpd.entry(rpd_key).or_insert(0);
        *rpd_entry = rpd_entry.saturating_add(1);
        if is_half_open_probe {
            let probes = guard.probe_leases.entry(scope.clone()).or_default();
            probes.insert(req.lease_id.clone(), expires_at_ms);
            let probe_count = u32::try_from(probes.len()).unwrap_or(u32::MAX);
            guard
                .probe_lease_exp
                .entry(scope.clone())
                .or_default()
                .insert((expires_at_ms, req.lease_id.clone()));
            let entry = guard.key_health.entry(scope).or_default();
            entry.half_open_inflight = probe_count;
        }

        Ok(LeaseOutcome::Leased {
            reserved_micro_usd: actual_reserved,
        })
    }

    async fn record_outcome(&self, req: &OutcomeRequest) -> Result<OutcomeResult, QuotaStoreError> {
        validate_outcome_request(req)?;
        validate_in_memory_segments(
            &req.provider_id,
            &req.key_id,
            &req.lease_id,
            Some(req.now_ms),
        )?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.unavailable {
            return Err(QuotaStoreError::StoreUnavailable);
        }
        guard.record_tenant_now(req.tenant, req.now_ms);

        // 0. Idempotency check (with SETTLED_MARKER_TTL_SECS and summary preservation parity).
        if let Some(existing) = guard.get_settled(req.tenant, &req.lease_id, req.now_ms) {
            return Ok(match existing {
                SettledRecord::Outcome(summary) => OutcomeResult {
                    refunded_micro_usd: summary.refunded_micro_usd,
                    breaker_opened: summary.breaker_opened,
                    key_disabled_alert: summary.key_disabled_alert,
                    already_settled: true,
                    budget_cap_exceeded: summary.budget_cap_exceeded,
                    new_spent_micro_usd: summary.new_spent_micro_usd,
                },
                SettledRecord::Released => {
                    let current_spent = guard
                        .budgets
                        .get(&req.tenant)
                        .map_or(0, |b| b.spent_micro_usd);
                    OutcomeResult {
                        refunded_micro_usd: 0,
                        breaker_opened: false,
                        key_disabled_alert: false,
                        already_settled: true,
                        budget_cap_exceeded: false,
                        new_spent_micro_usd: current_spent,
                    }
                }
            });
        }

        // Pre-validate cumulative spent bound before ANY mutation (parity with record_outcome.lua ERR_SPENT_OVERFLOW).
        let current_spent = guard
            .budgets
            .get(&req.tenant)
            .map_or(0, |b| b.spent_micro_usd);
        if MAX_LUA_SAFE_INT.saturating_sub(current_spent) < req.actual_micro_usd {
            return Err(QuotaStoreError::ProtocolError);
        }

        // 1. Reconcile exact per-lease micro-USD reservation atomically.
        let removed_budget = guard
            .budget_leases
            .get_mut(&req.tenant)
            .and_then(|leases| leases.remove(&req.lease_id));
        let lease_reserved = if let Some((res, exp_ms)) = removed_budget {
            if let Some(exp_set) = guard.budget_lease_exp.get_mut(&req.tenant) {
                exp_set.remove(&(exp_ms, req.lease_id.clone()));
            }
            res
        } else {
            0
        };

        let mut release = 0_u64;
        if lease_reserved > 0 {
            let budget = guard.budgets.entry(req.tenant).or_default();
            release = budget.reserved_micro_usd.min(lease_reserved);
            budget.reserved_micro_usd -= release;
        }

        let new_spent_micro_usd = if req.actual_micro_usd > 0 {
            let budget = guard.budgets.entry(req.tenant).or_default();
            budget.spent_micro_usd = budget.spent_micro_usd.saturating_add(req.actual_micro_usd);
            budget.spent_micro_usd
        } else {
            guard
                .budgets
                .get(&req.tenant)
                .map_or(0, |b| b.spent_micro_usd)
        };

        let refunded_micro_usd = release.saturating_sub(req.actual_micro_usd);
        let budget_cap_exceeded = matches!(
            req.budget_cap_micro_usd,
            Some(cap) if cap > 0 && req.actual_micro_usd > 0 && new_spent_micro_usd > cap
        );

        // 2. Reconcile TPM delta if actual token usage exceeded estimate.
        if req.actual_tokens > req.estimated_tokens {
            let delta = req.actual_tokens - req.estimated_tokens;
            let tpm_key: WindowKey = (
                req.tenant,
                req.provider_id.clone(),
                req.key_id.clone(),
                minute_bucket(req.now_ms),
            );
            let tpm_entry = guard.tpm.entry(tpm_key).or_insert(0);
            *tpm_entry = tpm_entry.saturating_add(delta);
        }

        // 3. Remove probe lease (if any) and update key health / circuit-breaker state.
        let scope: KeyScope = (req.tenant, req.provider_id.clone(), req.key_id.clone());
        let (removed_probe_exp, remaining_probes) =
            if let Some(probes) = guard.probe_leases.get_mut(&scope) {
                let removed = probes.remove(&req.lease_id);
                (removed, u32::try_from(probes.len()).unwrap_or(u32::MAX))
            } else {
                (None, 0)
            };
        let removed_probe = if let Some(exp_ms) = removed_probe_exp {
            if let Some(exp_set) = guard.probe_lease_exp.get_mut(&scope) {
                exp_set.remove(&(exp_ms, req.lease_id.clone()));
            }
            true
        } else {
            false
        };

        let mut breaker_opened = false;
        let mut key_disabled_alert = false;

        match req.outcome {
            UpstreamOutcomeKind::Success => {
                guard.probe_leases.remove(&scope);
                guard.probe_lease_exp.remove(&scope);
                let health = guard.key_health.entry(scope).or_default();
                health.failures = 0;
                health.cooldown_until_ms = 0;
                health.half_open_inflight = 0;
            }
            UpstreamOutcomeKind::TransientError => {
                let prev_cooldown = guard
                    .key_health
                    .get(&scope)
                    .map_or(0, |h| h.cooldown_until_ms);
                let was_half_open =
                    removed_probe || (prev_cooldown > 0 && prev_cooldown <= req.now_ms);
                let failures = {
                    let health = guard.key_health.entry(scope.clone()).or_default();
                    health.failures = health.failures.saturating_add(1);
                    health.failures
                };
                if failures >= req.failure_threshold || was_half_open {
                    guard.probe_leases.remove(&scope);
                    guard.probe_lease_exp.remove(&scope);
                    let health = guard.key_health.entry(scope).or_default();
                    health.cooldown_until_ms = req.now_ms.saturating_add(req.cooldown_ms);
                    health.half_open_inflight = 0;
                    breaker_opened = true;
                } else if removed_probe {
                    let health = guard.key_health.entry(scope).or_default();
                    health.half_open_inflight = remaining_probes;
                }
            }
            UpstreamOutcomeKind::PermanentAuthError => {
                guard.probe_leases.remove(&scope);
                guard.probe_lease_exp.remove(&scope);
                let health = guard.key_health.entry(scope).or_default();
                health.disabled = true;
                health.half_open_inflight = 0;
                key_disabled_alert = true;
            }
        }

        guard.store_settled(
            req.tenant,
            req.lease_id.clone(),
            req.now_ms,
            SettledRecord::Outcome(OutcomeSummary {
                refunded_micro_usd,
                breaker_opened,
                key_disabled_alert,
                budget_cap_exceeded,
                new_spent_micro_usd,
            }),
        );

        Ok(OutcomeResult {
            refunded_micro_usd,
            breaker_opened,
            key_disabled_alert,
            already_settled: false,
            budget_cap_exceeded,
            new_spent_micro_usd,
        })
    }

    async fn release_lease(&self, req: &ReleaseRequest) -> Result<ReleaseResult, QuotaStoreError> {
        validate_in_memory_segments(&req.provider_id, &req.key_id, &req.lease_id, None)?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.unavailable {
            return Err(QuotaStoreError::StoreUnavailable);
        }

        let now_ms = guard
            .last_tenant_now_ms
            .get(&req.tenant)
            .copied()
            .unwrap_or_else(current_unix_ms);
        if guard
            .get_settled(req.tenant, &req.lease_id, now_ms)
            .is_some()
        {
            return Ok(ReleaseResult {
                released_micro_usd: 0,
                released_probe: false,
                already_settled: true,
            });
        }
        guard.store_settled(
            req.tenant,
            req.lease_id.clone(),
            now_ms,
            SettledRecord::Released,
        );

        let removed_budget = guard
            .budget_leases
            .get_mut(&req.tenant)
            .and_then(|leases| leases.remove(&req.lease_id));
        let lease_reserved = if let Some((res, exp_ms)) = removed_budget {
            if let Some(exp_set) = guard.budget_lease_exp.get_mut(&req.tenant) {
                exp_set.remove(&(exp_ms, req.lease_id.clone()));
            }
            res
        } else {
            0
        };

        let mut released_micro_usd = 0_u64;
        if lease_reserved > 0 {
            let budget = guard.budgets.entry(req.tenant).or_default();
            released_micro_usd = budget.reserved_micro_usd.min(lease_reserved);
            budget.reserved_micro_usd -= released_micro_usd;
        }

        let scope: KeyScope = (req.tenant, req.provider_id.clone(), req.key_id.clone());
        let (removed_probe_exp, remaining_probes) =
            if let Some(probes) = guard.probe_leases.get_mut(&scope) {
                let removed = probes.remove(&req.lease_id);
                (removed, u32::try_from(probes.len()).unwrap_or(u32::MAX))
            } else {
                (None, 0)
            };
        let released_probe = if let Some(exp_ms) = removed_probe_exp {
            if let Some(exp_set) = guard.probe_lease_exp.get_mut(&scope) {
                exp_set.remove(&(exp_ms, req.lease_id.clone()));
            }
            let health = guard.key_health.entry(scope).or_default();
            health.half_open_inflight = remaining_probes;
            true
        } else {
            false
        };

        Ok(ReleaseResult {
            released_micro_usd,
            released_probe,
            already_settled: false,
        })
    }

    async fn budget_snapshot(
        &self,
        tenant: TenantNamespace,
    ) -> Result<BudgetSnapshot, QuotaStoreError> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.unavailable {
            return Err(QuotaStoreError::StoreUnavailable);
        }
        Ok(guard.budgets.get(&tenant).copied().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redis::{RedisPassword, client_for_tcp};
    use kairem_security::privacy::LeakDetector;
    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;
    use std::time::Instant;
    use tokio::net::TcpListener;

    static TEST_LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

    fn next_lease_id(tag: &str) -> String {
        let seq = TEST_LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{tag}-{seq}")
    }

    fn tenant(id: u128) -> TenantNamespace {
        TenantNamespace::try_new(id.to_be_bytes()).unwrap()
    }

    fn base_lease(tenant_id: u128) -> LeaseRequest {
        LeaseRequest {
            tenant: tenant(tenant_id),
            provider_id: "openai".to_owned(),
            key_id: "key-1".to_owned(),
            lease_id: next_lease_id("lease"),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: 1_700_000_000_000,
            rpm_limit: Some(100),
            tpm_limit: Some(100_000),
            rpd_limit: Some(10_000),
            estimated_tokens: 100,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: DEFAULT_HALF_OPEN_PROBES,
            is_paid: false,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 0,
        }
    }

    fn base_outcome(tenant_id: u128, outcome: UpstreamOutcomeKind) -> OutcomeRequest {
        OutcomeRequest {
            tenant: tenant(tenant_id),
            provider_id: "openai".to_owned(),
            key_id: "key-1".to_owned(),
            lease_id: next_lease_id("outcome"),
            now_ms: 1_700_000_000_000,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: None,
            estimated_tokens: 100,
            actual_tokens: 100,
            outcome,
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            cooldown_ms: DEFAULT_COOLDOWN_MS,
        }
    }

    fn read_resp_command(reader: &mut BufReader<StdTcpStream>) -> Option<Vec<String>> {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 {
            return None;
        }
        let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_line = String::new();
            if reader.read_line(&mut len_line).ok()? == 0 {
                return None;
            }
            let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0_u8; len + 2];
            reader.read_exact(&mut buf).ok()?;
            args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        Some(args)
    }

    struct MockRedisServer {
        port: u16,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<usize>>,
    }

    impl MockRedisServer {
        fn spawn(
            accept_count: usize,
            handler: impl Fn(&[String]) -> &'static [u8] + Send + 'static,
        ) -> Self {
            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut handled = 0;
                for _ in 0..accept_count {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                                if thread_stop.load(Ordering::SeqCst) || Instant::now() >= deadline
                                {
                                    return handled;
                                }
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => return handled,
                        }
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
                    let Ok(reader_stream) = stream.try_clone() else {
                        return handled;
                    };
                    let mut reader = BufReader::new(reader_stream);
                    while let Some(args) = read_resp_command(&mut reader) {
                        let reply = handler(&args);
                        if stream.write_all(reply).is_err() || stream.flush().is_err() {
                            break;
                        }
                    }
                    handled += 1;
                }
                handled
            });
            Self {
                port,
                stop,
                handle: Some(handle),
            }
        }

        fn port(&self) -> u16 {
            self.port
        }

        fn finish(mut self) -> usize {
            self.stop.store(true, Ordering::SeqCst);
            self.handle.take().map_or(0, |h| h.join().unwrap())
        }
    }

    impl Drop for MockRedisServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[tokio::test]
    async fn preemptive_85pct_rotation_and_hard_rate_limits_across_rpm_tpm_rpd() {
        let store = InMemoryQuotaStore::new();

        // RPM limit = 10, preemptive 85%: requests 0..=8 pass (used=8 -> 800 < 850), 10th (used=9 -> 900 >= 850) preempts.
        let mut rpm_req = base_lease(1);
        rpm_req.rpm_limit = Some(10);
        rpm_req.tpm_limit = None;
        rpm_req.rpd_limit = None;
        for _ in 0..9 {
            assert_eq!(
                store.lease_and_reserve(&rpm_req).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                })
            );
        }
        assert_eq!(
            store.lease_and_reserve(&rpm_req).await,
            Ok(LeaseOutcome::Preempted85Pct)
        );
        // With preemptive disabled (100%), the 10th request succeeds and the 11th hits hard RateLimited.
        rpm_req.preemptive_pct = 100;
        assert_eq!(
            store.lease_and_reserve(&rpm_req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store.lease_and_reserve(&rpm_req).await,
            Ok(LeaseOutcome::RateLimited)
        );

        // TPM limit = 1000: 100 tokens leased -> second 100-token request is still below 85% (10_000 < 85_000).
        let mut tpm_req = base_lease(1);
        tpm_req.key_id = "key-tpm".to_owned();
        tpm_req.rpm_limit = None;
        tpm_req.tpm_limit = Some(1000);
        tpm_req.rpd_limit = None;
        tpm_req.estimated_tokens = 100;
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        tpm_req.estimated_tokens = 650;
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        // Request asking for 200 tokens exceeds hard limit (850 + 200 > 1000) -> RateLimited takes precedence over Preempted85Pct!
        tpm_req.estimated_tokens = 200;
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::RateLimited)
        );
        // Request asking for 10 tokens fits hard limit but triggers 85% pre-emption (850 * 100 >= 1000 * 85).
        tpm_req.estimated_tokens = 10;
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::Preempted85Pct)
        );
        // With preemptive disabled (100%), exact remaining boundary (850 + 150 == 1000) succeeds and next hits hard RateLimited.
        tpm_req.preemptive_pct = 100;
        tpm_req.estimated_tokens = 150;
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        tpm_req.estimated_tokens = 1;
        assert_eq!(
            store.lease_and_reserve(&tpm_req).await,
            Ok(LeaseOutcome::RateLimited)
        );

        // RPD limit = 20: 17 requests succeed (used=16 -> 1600 < 1700), 18th (used=17 -> 1700 >= 1700) preempts.
        let mut rpd_req = base_lease(1);
        rpd_req.key_id = "key-rpd".to_owned();
        rpd_req.rpm_limit = None;
        rpd_req.tpm_limit = None;
        rpd_req.rpd_limit = Some(20);
        for _ in 0..17 {
            assert_eq!(
                store.lease_and_reserve(&rpd_req).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                })
            );
        }
        assert_eq!(
            store.lease_and_reserve(&rpd_req).await,
            Ok(LeaseOutcome::Preempted85Pct)
        );
        // With preemptive disabled (100%), requests 18..=20 succeed and the 21st hits hard RateLimited.
        rpd_req.preemptive_pct = 100;
        for _ in 0..3 {
            assert_eq!(
                store.lease_and_reserve(&rpd_req).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                })
            );
        }
        assert_eq!(
            store.lease_and_reserve(&rpd_req).await,
            Ok(LeaseOutcome::RateLimited)
        );

        // Explicit Some(0) quota limit rejects immediately with RateLimited.
        let mut zero_req = base_lease(1);
        zero_req.key_id = "key-zero".to_owned();
        zero_req.rpm_limit = Some(0);
        assert_eq!(
            store.lease_and_reserve(&zero_req).await,
            Ok(LeaseOutcome::RateLimited)
        );
    }

    #[tokio::test]
    async fn paid_budget_fail_closed_reservation_refund_and_underflow_protection() {
        let store = InMemoryQuotaStore::new();

        // Unset cap (None or Some(0)) MUST fail closed with CapUnset (I-17).
        let mut paid = base_lease(2);
        paid.is_paid = true;
        paid.budget_cap_micro_usd = None;
        paid.reserve_micro_usd = 500;
        assert_eq!(
            store.lease_and_reserve(&paid).await,
            Ok(LeaseOutcome::CapUnset)
        );
        paid.budget_cap_micro_usd = Some(0);
        assert_eq!(
            store.lease_and_reserve(&paid).await,
            Ok(LeaseOutcome::CapUnset)
        );
        assert_eq!(
            store.budget_snapshot(tenant(2)).await,
            Ok(BudgetSnapshot::default())
        );

        // Reserve 600 of 1000 cap under lease-a.
        paid.budget_cap_micro_usd = Some(1_000);
        paid.reserve_micro_usd = 600;
        paid.lease_id = "paid-lease-a".to_owned();
        assert_eq!(
            store.lease_and_reserve(&paid).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 600
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(2)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 600,
            })
        );

        // Second request needing 401 exceeds cap -> BudgetExceeded with committed = 600, zero mutation.
        paid.lease_id = "paid-lease-over".to_owned();
        paid.reserve_micro_usd = 401;
        assert_eq!(
            store.lease_and_reserve(&paid).await,
            Ok(LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 600
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(2)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 600,
            })
        );

        // Exact boundary (600 + 400 == 1000) succeeds under lease-b!
        paid.lease_id = "paid-lease-b".to_owned();
        paid.reserve_micro_usd = 400;
        assert_eq!(
            store.lease_and_reserve(&paid).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 400
            })
        );

        // Partial refund reconciliation for lease-a: reserved 600, actual 250 -> refund 350.
        let mut outcome = base_outcome(2, UpstreamOutcomeKind::Success);
        outcome.lease_id = "paid-lease-a".to_owned();
        outcome.reserved_micro_usd = 600;
        outcome.actual_micro_usd = 250;
        outcome.budget_cap_micro_usd = Some(1_000);
        assert_eq!(
            store.record_outcome(&outcome).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 350,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(2)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 250,
                reserved_micro_usd: 400,
            })
        );

        // Unknown lease cannot steal lease-b's reservation even if reserved_micro_usd is inflated.
        let mut unknown = base_outcome(2, UpstreamOutcomeKind::Success);
        unknown.lease_id = "paid-lease-unknown".to_owned();
        unknown.reserved_micro_usd = 9_999;
        unknown.actual_micro_usd = 0;
        assert_eq!(
            store.record_outcome(&unknown).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(2)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 250,
                reserved_micro_usd: 400,
            })
        );

        // Reconciling lease-b uses exact recorded reservation (400), ignoring inflated caller arg (9_999).
        let mut over_release = base_outcome(2, UpstreamOutcomeKind::Success);
        over_release.lease_id = "paid-lease-b".to_owned();
        over_release.reserved_micro_usd = 9_999;
        over_release.actual_micro_usd = 100;
        over_release.budget_cap_micro_usd = Some(1_000);
        assert_eq!(
            store.record_outcome(&over_release).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 300,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 350,
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(2)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 350,
                reserved_micro_usd: 0,
            })
        );
    }

    #[tokio::test]
    async fn tpm_reconciliation_adds_only_positive_token_delta() {
        let store = InMemoryQuotaStore::new();
        let mut req = base_lease(3);
        req.rpm_limit = None;
        req.rpd_limit = None;
        req.tpm_limit = Some(1_000);
        req.estimated_tokens = 200;
        req.preemptive_pct = 100;

        assert_eq!(
            store.lease_and_reserve(&req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );

        // Actual (850) > estimated (200) adds +650, bringing TPM to 850.
        let mut outcome = base_outcome(3, UpstreamOutcomeKind::Success);
        outcome.estimated_tokens = 200;
        outcome.actual_tokens = 850;
        store.record_outcome(&outcome).await.unwrap();

        // Now 85% pre-emption triggers at 850 / 1000!
        req.preemptive_pct = 85;
        req.estimated_tokens = 10;
        assert_eq!(
            store.lease_and_reserve(&req).await,
            Ok(LeaseOutcome::Preempted85Pct)
        );

        // Large unlimited counter updates saturate without debug overflow panic.
        let mut huge = base_lease(33);
        huge.rpm_limit = None;
        huge.tpm_limit = None;
        huge.rpd_limit = None;
        huge.estimated_tokens = MAX_LUA_SAFE_INT;
        for _ in 0..4 {
            assert_eq!(
                store.lease_and_reserve(&huge).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                })
            );
        }
        let mut huge_out = base_outcome(33, UpstreamOutcomeKind::Success);
        huge_out.estimated_tokens = 0;
        huge_out.actual_tokens = MAX_LUA_SAFE_INT;
        assert_eq!(
            store.record_outcome(&huge_out).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            })
        );
    }

    #[tokio::test]
    async fn circuit_breaker_cooldown_half_open_and_permanent_disablement() {
        let store = InMemoryQuotaStore::new();
        let t0 = 1_700_000_000_000_u64;

        let mut fail = base_outcome(4, UpstreamOutcomeKind::TransientError);
        fail.now_ms = t0;
        fail.failure_threshold = 2;
        fail.cooldown_ms = 10_000;

        // 1st transient failure does not open breaker yet.
        fail.lease_id = "cb-fail-1".to_owned();
        assert_eq!(
            store.record_outcome(&fail).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            })
        );

        // 2nd transient failure opens breaker until t0 + 10_100.
        fail.lease_id = "cb-fail-2".to_owned();
        fail.now_ms = t0 + 100;
        assert_eq!(
            store.record_outcome(&fail).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: true,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            })
        );
        let expected_until = t0 + 10_100;

        // During cooldown, lease is rejected.
        let mut lease = base_lease(4);
        lease.now_ms = t0 + 5_000;
        lease.half_open_probes = 1;
        lease.lease_id = "cb-during-cooldown".to_owned();
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::Cooldown {
                until_ms: expected_until
            })
        );

        // At cooldown expiry, exactly 1 half-open probe is admitted; concurrent 2nd probe gets Cooldown.
        lease.now_ms = expected_until;
        lease.lease_id = "cb-probe-1".to_owned();
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        lease.lease_id = "cb-probe-2".to_owned();
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::Cooldown {
                until_ms: expected_until
            })
        );

        // Half-open probe fails transiently -> immediately re-opens breaker even if threshold were huge!
        fail.lease_id = "cb-probe-1".to_owned();
        fail.now_ms = expected_until + 50;
        fail.failure_threshold = 100;
        assert_eq!(
            store.record_outcome(&fail).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: true,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            })
        );
        let reopened_until = expected_until + 50 + 10_000;
        lease.now_ms = expected_until + 100;
        lease.lease_id = "cb-during-reopen".to_owned();
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::Cooldown {
                until_ms: reopened_until
            })
        );

        // After second cooldown, probe succeeds -> breaker closes and multiple requests succeed.
        lease.now_ms = reopened_until;
        lease.lease_id = "cb-probe-3".to_owned();
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        let mut ok = base_outcome(4, UpstreamOutcomeKind::Success);
        ok.lease_id = "cb-probe-3".to_owned();
        ok.now_ms = reopened_until + 10;
        assert_eq!(
            store.record_outcome(&ok).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            })
        );
        lease.now_ms = reopened_until + 20;
        for idx in 0..3 {
            lease.lease_id = format!("cb-after-close-{idx}");
            assert_eq!(
                store.lease_and_reserve(&lease).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                })
            );
        }

        // Permanent 401/403 disables key immediately and emits alert.
        let mut perm = base_outcome(4, UpstreamOutcomeKind::PermanentAuthError);
        perm.lease_id = "cb-perm-err".to_owned();
        perm.now_ms = reopened_until + 30;
        assert_eq!(
            store.record_outcome(&perm).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            })
        );
        lease.now_ms = reopened_until + 1_000_000;
        lease.lease_id = "cb-after-disable".to_owned();
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::KeyDisabled)
        );
    }

    #[tokio::test]
    async fn tenant_isolation_and_outage_fail_closed() {
        let store = InMemoryQuotaStore::new();

        // Exhaust and disable tenant 10; tenant 11 remains completely unaffected.
        let mut perm_a = base_outcome(10, UpstreamOutcomeKind::PermanentAuthError);
        perm_a.actual_micro_usd = 5_000;
        store.record_outcome(&perm_a).await.unwrap();

        assert_eq!(
            store.lease_and_reserve(&base_lease(10)).await,
            Ok(LeaseOutcome::KeyDisabled)
        );
        assert_eq!(
            store.lease_and_reserve(&base_lease(11)).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(11)).await,
            Ok(BudgetSnapshot::default())
        );

        // Outage injection fails closed on all operations (I-17).
        assert!(!store.is_unavailable());
        store.set_unavailable(true);
        assert!(store.is_unavailable());
        assert_eq!(
            store.lease_and_reserve(&base_lease(11)).await,
            Err(QuotaStoreError::StoreUnavailable)
        );
        assert_eq!(
            store
                .record_outcome(&base_outcome(11, UpstreamOutcomeKind::Success))
                .await,
            Err(QuotaStoreError::StoreUnavailable)
        );
        assert_eq!(
            store.budget_snapshot(tenant(11)).await,
            Err(QuotaStoreError::StoreUnavailable)
        );
        store.set_unavailable(false);
        assert_eq!(
            store.lease_and_reserve(&base_lease(11)).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
    }

    #[test]
    fn sha1_matches_fips_180_4_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn validates_keys_inputs_and_cross_tenant_prefixes() {
        assert_eq!(MAX_LUA_SAFE_INT, 9_007_199_254_740_991);
        assert_eq!(UpstreamOutcomeKind::Success.as_code(), 0);
        assert_eq!(UpstreamOutcomeKind::TransientError.as_code(), 1);
        assert_eq!(UpstreamOutcomeKind::PermanentAuthError.as_code(), 2);

        assert_eq!(minute_bucket(0), 0);
        assert_eq!(minute_bucket(59_999), 0);
        assert_eq!(minute_bucket(60_000), 1);
        assert_eq!(minute_bucket(125_000), 2);
        assert_eq!(day_bucket(0), 0);
        assert_eq!(day_bucket(86_399_999), 0);
        assert_eq!(day_bucket(86_400_000), 1);
        assert_eq!(day_bucket(172_800_001), 2);

        assert_eq!(limit_to_lua_arg(None), -1);
        assert_eq!(limit_to_lua_arg(Some(0)), 0);
        assert_eq!(limit_to_lua_arg(Some(42)), 42);

        assert_eq!(
            parse_lease_reply("LEASED", 75),
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 75
            })
        );
        assert_eq!(
            parse_lease_reply("KEY_DISABLED", 0),
            Ok(LeaseOutcome::KeyDisabled)
        );
        assert_eq!(
            parse_lease_reply("COOLDOWN", 12_345),
            Ok(LeaseOutcome::Cooldown { until_ms: 12_345 })
        );
        assert_eq!(
            parse_lease_reply("RATE_LIMITED", 0),
            Ok(LeaseOutcome::RateLimited)
        );
        assert_eq!(
            parse_lease_reply("PREEMPTED_85PCT", 0),
            Ok(LeaseOutcome::Preempted85Pct)
        );
        assert_eq!(
            parse_lease_reply("CAP_UNSET", 0),
            Ok(LeaseOutcome::CapUnset)
        );
        assert_eq!(
            parse_lease_reply("BUDGET_EXCEEDED", 900),
            Ok(LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 900
            })
        );
        assert_eq!(
            parse_lease_reply("UNKNOWN", 0),
            Err(QuotaStoreError::ProtocolError)
        );
        assert_eq!(
            parse_lease_reply("LEASED", -1),
            Err(QuotaStoreError::ProtocolError)
        );
        assert_eq!(parse_lua_flag(0), Ok(false));
        assert_eq!(parse_lua_flag(1), Ok(true));
        assert_eq!(parse_lua_flag(2), Err(QuotaStoreError::ProtocolError));
        assert_eq!(parse_lua_flag(-1), Err(QuotaStoreError::ProtocolError));

        let a = tenant(0xAA);
        let b = tenant(0xBB);
        let prefix_a = a.prefix();
        let key_a = a.key("budget").unwrap();
        let key_b = b.key("budget").unwrap();

        assert_eq!(verify_keys_belong_to_prefix(&prefix_a, &[&key_a]), Ok(()));
        assert_eq!(
            verify_keys_belong_to_prefix(&prefix_a, &[&key_a, &key_b]),
            Err(QuotaStoreError::CrossTenantKey)
        );
        assert_eq!(
            verify_keys_belong_to_prefix("", &[&key_a]),
            Err(QuotaStoreError::CrossTenantKey)
        );
        let bad_start = "xairem:v1:{00000000000000000000000000000001}:";
        assert_eq!(bad_start.len(), TENANT_PREFIX_LEN);
        assert_eq!(
            verify_keys_belong_to_prefix(bad_start, &[&format!("{bad_start}budget")]),
            Err(QuotaStoreError::CrossTenantKey)
        );
        let bad_end = "kairem:v1:{00000000000000000000000000000001xx";
        assert_eq!(bad_end.len(), TENANT_PREFIX_LEN);
        assert_eq!(
            verify_keys_belong_to_prefix(bad_end, &[&format!("{bad_end}budget")]),
            Err(QuotaStoreError::CrossTenantKey)
        );
        let bad_hex = "kairem:v1:{0000000000000000000000000000000A}:";
        assert_eq!(bad_hex.len(), TENANT_PREFIX_LEN);
        assert_eq!(
            verify_keys_belong_to_prefix(bad_hex, &[&format!("{bad_hex}budget")]),
            Err(QuotaStoreError::CrossTenantKey)
        );
        assert_eq!(
            verify_keys_belong_to_prefix(NIL_TENANT_PREFIX, &[&format!("{NIL_TENANT_PREFIX}x")]),
            Err(QuotaStoreError::CrossTenantKey)
        );
        assert_eq!(
            verify_keys_belong_to_prefix(&prefix_a, &[]),
            Err(QuotaStoreError::CrossTenantKey)
        );

        // Segment injection rejected before any store call.
        assert_eq!(
            LeaseKeys::build(a, "openai:evil", "key-1", 0, "lease-1"),
            Err(QuotaStoreError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );
        assert_eq!(
            LeaseKeys::build(a, "openai", "key*", 0, "lease-1"),
            Err(QuotaStoreError::InvalidKey(
                KeyError::InvalidResourceCharacter
            ))
        );
        assert_eq!(
            LeaseKeys::build(a, "openai", "key-1", 0, "lease:bad"),
            Err(QuotaStoreError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );
        assert_eq!(
            OutcomeKeys::build(a, "openai", "key with space", 0, "lease-1"),
            Err(QuotaStoreError::InvalidKey(
                KeyError::InvalidResourceCharacter
            ))
        );
        assert_eq!(
            OutcomeKeys::build(a, "openai", "key-1", 0, "bad:lease"),
            Err(QuotaStoreError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );
        assert_eq!(
            ReleaseKeys::build(a, "openai", "key-1", ""),
            Err(QuotaStoreError::InvalidKey(KeyError::EmptyResource))
        );

        // Input validation boundaries for validate_lease_request.
        let mut exact_ttl = base_lease(1);
        exact_ttl.now_ms = 0;
        exact_ttl.lease_ttl_ms = MAX_LUA_SAFE_INT;
        assert_eq!(validate_lease_request(&exact_ttl), Ok(()));
        exact_ttl.lease_ttl_ms = MAX_LUA_SAFE_INT + 1;
        assert_eq!(
            validate_lease_request(&exact_ttl),
            Err(QuotaStoreError::InvalidInput(
                "lease_ttl_ms must be within 1..=MAX_LUA_SAFE_INT"
            ))
        );
        let mut bad_ttl = base_lease(1);
        bad_ttl.lease_ttl_ms = 0;
        assert_eq!(
            validate_lease_request(&bad_ttl),
            Err(QuotaStoreError::InvalidInput(
                "lease_ttl_ms must be within 1..=MAX_LUA_SAFE_INT"
            ))
        );

        let mut bad_pct = base_lease(1);
        bad_pct.preemptive_pct = 0;
        assert_eq!(
            validate_lease_request(&bad_pct),
            Err(QuotaStoreError::InvalidInput(
                "preemptive_pct must be within 1..=100"
            ))
        );
        bad_pct.preemptive_pct = 101;
        assert_eq!(
            validate_lease_request(&bad_pct),
            Err(QuotaStoreError::InvalidInput(
                "preemptive_pct must be within 1..=100"
            ))
        );

        let mut lease_bounds = base_lease(1);
        lease_bounds.now_ms = MAX_LUA_SAFE_INT - 1;
        lease_bounds.lease_ttl_ms = 1;
        assert_eq!(validate_lease_request(&lease_bounds), Ok(()));
        lease_bounds.now_ms = MAX_LUA_SAFE_INT;
        assert_eq!(
            validate_lease_request(&lease_bounds),
            Err(QuotaStoreError::InvalidInput(
                "now_ms + lease_ttl_ms exceeds Lua 5.1 exact integer range"
            ))
        );
        lease_bounds.now_ms = MAX_LUA_SAFE_INT + 1;
        assert_eq!(
            validate_lease_request(&lease_bounds),
            Err(QuotaStoreError::InvalidInput(
                "numeric lease parameter exceeds Lua 5.1 exact integer range"
            ))
        );

        let mut exact_est = base_lease(1);
        exact_est.estimated_tokens = MAX_LUA_SAFE_INT;
        assert_eq!(validate_lease_request(&exact_est), Ok(()));
        exact_est.estimated_tokens = MAX_LUA_SAFE_INT + 1;
        assert_eq!(
            validate_lease_request(&exact_est),
            Err(QuotaStoreError::InvalidInput(
                "numeric lease parameter exceeds Lua 5.1 exact integer range"
            ))
        );

        let mut exact_res = base_lease(1);
        exact_res.reserve_micro_usd = MAX_LUA_SAFE_INT;
        assert_eq!(validate_lease_request(&exact_res), Ok(()));
        exact_res.reserve_micro_usd = MAX_LUA_SAFE_INT + 1;
        assert_eq!(
            validate_lease_request(&exact_res),
            Err(QuotaStoreError::InvalidInput(
                "numeric lease parameter exceeds Lua 5.1 exact integer range"
            ))
        );

        let mut exact_cap = base_lease(1);
        exact_cap.budget_cap_micro_usd = Some(MAX_LUA_SAFE_INT);
        assert_eq!(validate_lease_request(&exact_cap), Ok(()));
        exact_cap.budget_cap_micro_usd = Some(MAX_LUA_SAFE_INT + 1);
        assert_eq!(
            validate_lease_request(&exact_cap),
            Err(QuotaStoreError::InvalidInput(
                "numeric lease parameter exceeds Lua 5.1 exact integer range"
            ))
        );

        let mut lim_req = base_lease(1);
        lim_req.rpm_limit = Some(MAX_LUA_QUOTA_VALUE);
        assert_eq!(validate_lease_request(&lim_req), Ok(()));
        lim_req.rpm_limit = Some(MAX_LUA_QUOTA_VALUE + 1);
        assert_eq!(
            validate_lease_request(&lim_req),
            Err(QuotaStoreError::InvalidInput(
                "quota limit exceeds Lua 5.1 exact percentage range"
            ))
        );

        // Input validation boundaries for validate_outcome_request.
        let mut bad_outcome = base_outcome(1, UpstreamOutcomeKind::Success);
        bad_outcome.failure_threshold = 0;
        assert_eq!(
            validate_outcome_request(&bad_outcome),
            Err(QuotaStoreError::InvalidInput(
                "failure_threshold must be >= 1"
            ))
        );

        let mut out_now = base_outcome(1, UpstreamOutcomeKind::Success);
        out_now.now_ms = MAX_LUA_SAFE_INT;
        out_now.cooldown_ms = 0;
        assert_eq!(validate_outcome_request(&out_now), Ok(()));
        out_now.cooldown_ms = 1;
        assert_eq!(
            validate_outcome_request(&out_now),
            Err(QuotaStoreError::InvalidInput(
                "now_ms + cooldown_ms exceeds Lua 5.1 exact integer range"
            ))
        );
        out_now.now_ms = MAX_LUA_SAFE_INT + 1;
        out_now.cooldown_ms = 0;
        assert_eq!(
            validate_outcome_request(&out_now),
            Err(QuotaStoreError::InvalidInput(
                "numeric outcome parameter exceeds Lua 5.1 exact integer range"
            ))
        );

        let mut out_cool = base_outcome(1, UpstreamOutcomeKind::Success);
        out_cool.now_ms = 0;
        out_cool.cooldown_ms = MAX_LUA_SAFE_INT;
        assert_eq!(validate_outcome_request(&out_cool), Ok(()));
        out_cool.cooldown_ms = MAX_LUA_SAFE_INT + 1;
        assert_eq!(
            validate_outcome_request(&out_cool),
            Err(QuotaStoreError::InvalidInput(
                "numeric outcome parameter exceeds Lua 5.1 exact integer range"
            ))
        );

        for field in 0..5 {
            let mut req = base_outcome(1, UpstreamOutcomeKind::Success);
            match field {
                0 => req.reserved_micro_usd = MAX_LUA_SAFE_INT,
                1 => req.actual_micro_usd = MAX_LUA_SAFE_INT,
                2 => req.budget_cap_micro_usd = Some(MAX_LUA_SAFE_INT),
                3 => req.estimated_tokens = MAX_LUA_SAFE_INT,
                _ => req.actual_tokens = MAX_LUA_SAFE_INT,
            }
            assert_eq!(validate_outcome_request(&req), Ok(()));
            match field {
                0 => req.reserved_micro_usd = MAX_LUA_SAFE_INT + 1,
                1 => req.actual_micro_usd = MAX_LUA_SAFE_INT + 1,
                2 => req.budget_cap_micro_usd = Some(MAX_LUA_SAFE_INT + 1),
                3 => req.estimated_tokens = MAX_LUA_SAFE_INT + 1,
                _ => req.actual_tokens = MAX_LUA_SAFE_INT + 1,
            }
            assert_eq!(
                validate_outcome_request(&req),
                Err(QuotaStoreError::InvalidInput(
                    "numeric outcome parameter exceeds Lua 5.1 exact integer range"
                ))
            );
        }
    }

    #[test]
    fn errors_and_redis_store_debug_redact_secrets() {
        let secret = "super-secret-redis-pass-CANARY-9911";
        let pw = RedisPassword::new(secret);
        let client = client_for_tcp("127.0.0.1", 6379, Some(&pw)).unwrap();
        let store = RedisQuotaStore::new(client, Duration::from_millis(250));
        let detector = LeakDetector::new([secret]).unwrap();

        let dbg = format!("{store:?}");
        assert!(dbg.contains("RedisQuotaStore"));
        assert_eq!(store.deadline(), Duration::from_millis(250));
        assert_eq!(
            store.lease_script_sha1(),
            sha1_hex(LEASE_AND_RESERVE_LUA.as_bytes())
        );
        assert_eq!(
            store.outcome_script_sha1(),
            sha1_hex(RECORD_OUTCOME_LUA.as_bytes())
        );
        assert_eq!(
            store.release_script_sha1(),
            sha1_hex(RELEASE_LEASE_LUA.as_bytes())
        );
        let script = LuaScript::new("return 1");
        assert_eq!(script.sha1(), sha1_hex(b"return 1"));
        let script_dbg = format!("{script:?}");
        assert!(script_dbg.contains("LuaScript"));
        assert!(script_dbg.contains(script.sha1()));
        assert_eq!(detector.scan_text("redis_quota_store_debug", &dbg), Ok(()));

        let mem_store = InMemoryQuotaStore::new();
        let mem_dbg = format!("{mem_store:?}");
        assert!(mem_dbg.contains("InMemoryQuotaStore"));
        assert!(mem_dbg.contains("unavailable: false"));
        assert!(mem_dbg.contains("tenants: 0"));
        assert!(mem_dbg.contains("tracked_keys: 0"));

        let errors = [
            QuotaStoreError::InvalidKey(KeyError::EmptyResource),
            QuotaStoreError::InvalidInput("bad"),
            QuotaStoreError::CrossTenantKey,
            QuotaStoreError::PermissionDenied,
            QuotaStoreError::DuplicateLease,
            QuotaStoreError::StoreUnavailable,
            QuotaStoreError::ProtocolError,
        ];
        let rendered: HashSet<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(rendered.len(), errors.len());
        let debug_rendered: HashSet<String> = errors.iter().map(|e| format!("{e:?}")).collect();
        assert_eq!(debug_rendered.len(), errors.len());
        for err in errors {
            let err_dbg = format!("{err:?}");
            assert!(!err_dbg.is_empty());
            assert_eq!(detector.scan_text("err_dbg", &err_dbg), Ok(()));
            assert_eq!(detector.scan_text("err_disp", &format!("{err}")), Ok(()));
        }
    }

    #[tokio::test]
    async fn redis_quota_store_fails_closed_on_closed_stalled_and_error_sockets() {
        // 1. Stalled TCP listener times out -> StoreUnavailable.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = client_for_tcp("127.0.0.1", port, None).unwrap();
        let store = RedisQuotaStore::new(client, Duration::from_millis(30));
        assert_eq!(
            store.lease_and_reserve(&base_lease(20)).await,
            Err(QuotaStoreError::StoreUnavailable)
        );
        assert_eq!(
            store
                .record_outcome(&base_outcome(20, UpstreamOutcomeKind::Success))
                .await,
            Err(QuotaStoreError::StoreUnavailable)
        );
        assert_eq!(
            store.budget_snapshot(tenant(20)).await,
            Err(QuotaStoreError::StoreUnavailable)
        );

        // 2. Closed port -> StoreUnavailable.
        drop(listener);
        assert_eq!(
            store.lease_and_reserve(&base_lease(20)).await,
            Err(QuotaStoreError::StoreUnavailable)
        );

        // 3. NOAUTH reply -> StoreUnavailable.
        let noauth_server = MockRedisServer::spawn(1, |_| b"-NOAUTH Authentication required.\r\n");
        let noauth_store = RedisQuotaStore::new(
            client_for_tcp("127.0.0.1", noauth_server.port(), None).unwrap(),
            Duration::from_secs(1),
        );
        assert_eq!(
            noauth_store.lease_and_reserve(&base_lease(20)).await,
            Err(QuotaStoreError::StoreUnavailable)
        );
        drop(noauth_store);
        assert_eq!(noauth_server.finish(), 1);

        // 4. NOPERM reply -> PermissionDenied without retrying EVAL (I-03 ACL enforcement).
        let noperm_server = MockRedisServer::spawn(1, |args| {
            let cmd = args.first().map_or("", String::as_str);
            if cmd.eq_ignore_ascii_case("EVAL") {
                b"*2\r\n$6\r\nLEASED\r\n:0\r\n"
            } else {
                b"-NOPERM this user has no permissions to access keys\r\n"
            }
        });
        let noperm_store = RedisQuotaStore::new(
            client_for_tcp("127.0.0.1", noperm_server.port(), None).unwrap(),
            Duration::from_secs(1),
        );
        assert_eq!(
            noperm_store.lease_and_reserve(&base_lease(20)).await,
            Err(QuotaStoreError::PermissionDenied)
        );
        drop(noperm_store);
        assert_eq!(noperm_server.finish(), 1);

        // 5. ERR_CROSS_TENANT_KEY reply (both bare code and Redis 7 `-ERR ERR_CROSS_TENANT_KEY`) -> CrossTenantKey.
        let cross_server = MockRedisServer::spawn(2, |args| {
            let cmd = args.first().map_or("", String::as_str);
            if cmd.eq_ignore_ascii_case("EVALSHA") {
                b"-ERR ERR_CROSS_TENANT_KEY\r\n"
            } else {
                b"-ERR_CROSS_TENANT_KEY\r\n"
            }
        });
        let cross_store = RedisQuotaStore::new(
            client_for_tcp("127.0.0.1", cross_server.port(), None).unwrap(),
            Duration::from_secs(1),
        );
        assert_eq!(
            cross_store.lease_and_reserve(&base_lease(20)).await,
            Err(QuotaStoreError::CrossTenantKey)
        );
        assert_eq!(
            cross_store
                .record_outcome(&base_outcome(20, UpstreamOutcomeKind::Success))
                .await,
            Err(QuotaStoreError::CrossTenantKey)
        );
        drop(cross_store);
        assert_eq!(cross_server.finish(), 2);

        // 6. ERR_DUPLICATE_LEASE reply -> DuplicateLease.
        let dup_server = MockRedisServer::spawn(1, |_| b"-ERR ERR_DUPLICATE_LEASE\r\n");
        let dup_store = RedisQuotaStore::new(
            client_for_tcp("127.0.0.1", dup_server.port(), None).unwrap(),
            Duration::from_secs(1),
        );
        assert_eq!(
            dup_store.lease_and_reserve(&base_lease(20)).await,
            Err(QuotaStoreError::DuplicateLease)
        );
        drop(dup_store);
        assert_eq!(dup_server.finish(), 1);

        // 6b. ERR_CORRUPT_KEY_TYPE & ERR_SPENT_OVERFLOW replies (both code and detail) -> ProtocolError.
        for reply in [
            &b"-ERR_CORRUPT_KEY_TYPE\r\n"[..],
            &b"-ERR ERR_CORRUPT_KEY_TYPE\r\n"[..],
            &b"-ERR_SPENT_OVERFLOW\r\n"[..],
            &b"-ERR ERR_SPENT_OVERFLOW\r\n"[..],
        ] {
            let corrupt_server = MockRedisServer::spawn(1, move |_| reply);
            let corrupt_store = RedisQuotaStore::new(
                client_for_tcp("127.0.0.1", corrupt_server.port(), None).unwrap(),
                Duration::from_secs(1),
            );
            assert_eq!(
                corrupt_store
                    .record_outcome(&base_outcome(20, UpstreamOutcomeKind::Success))
                    .await,
                Err(QuotaStoreError::ProtocolError)
            );
            drop(corrupt_store);
            assert_eq!(corrupt_server.finish(), 1);
        }

        // 7. Valid EVALSHA (including NOSCRIPT -> EVAL reload), release_lease & HMGET replies parse cleanly.
        let ok_server = MockRedisServer::spawn(4, |args| {
            let cmd = args.first().map_or("", String::as_str);
            if cmd.eq_ignore_ascii_case("HMGET") {
                b"*2\r\n$3\r\n125\r\n$3\r\n375\r\n"
            } else if cmd.eq_ignore_ascii_case("EVALSHA") && args.len() > 2 && args[2] == "10" {
                b"-NOSCRIPT No matching script. Please use EVAL.\r\n"
            } else if cmd.eq_ignore_ascii_case("EVAL") && args.len() > 2 && args[2] == "10" {
                b"*2\r\n$6\r\nLEASED\r\n:500\r\n"
            } else if args.len() > 2 && args[2] == "7" {
                b"*3\r\n:500\r\n:1\r\n:0\r\n"
            } else {
                b"*6\r\n:200\r\n:0\r\n:1\r\n:0\r\n:1\r\n:1250\r\n"
            }
        });
        let ok_store = RedisQuotaStore::new(
            client_for_tcp("127.0.0.1", ok_server.port(), None).unwrap(),
            Duration::from_secs(1),
        );
        assert_eq!(
            ok_store.lease_and_reserve(&base_lease(20)).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 500
            })
        );
        assert_eq!(
            ok_store
                .record_outcome(&base_outcome(20, UpstreamOutcomeKind::PermanentAuthError))
                .await,
            Ok(OutcomeResult {
                refunded_micro_usd: 200,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: false,
                budget_cap_exceeded: true,
                new_spent_micro_usd: 1_250,
            })
        );
        assert_eq!(
            ok_store
                .release_lease(&ReleaseRequest {
                    tenant: tenant(20),
                    provider_id: "openai".to_owned(),
                    key_id: "key-1".to_owned(),
                    lease_id: "rel-1".to_owned(),
                })
                .await,
            Ok(ReleaseResult {
                released_micro_usd: 500,
                released_probe: true,
                already_settled: false,
            })
        );
        assert_eq!(
            ok_store.budget_snapshot(tenant(20)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 125,
                reserved_micro_usd: 375,
            })
        );
        drop(ok_store);
        assert_eq!(ok_server.finish(), 4);
    }

    #[tokio::test]
    async fn record_outcome_replay_is_idempotent_and_preserves_concurrent_reservations() {
        let store = InMemoryQuotaStore::new();

        // Two concurrent paid leases: l1 reserves 600, l2 reserves 400 under 1_000 cap.
        let mut l1 = base_lease(50);
        l1.lease_id = "idem-l1".to_owned();
        l1.is_paid = true;
        l1.budget_cap_micro_usd = Some(1_000);
        l1.reserve_micro_usd = 600;
        assert_eq!(
            store.lease_and_reserve(&l1).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 600
            })
        );

        let mut l2 = l1.clone();
        l2.lease_id = "idem-l2".to_owned();
        l2.reserve_micro_usd = 400;
        assert_eq!(
            store.lease_and_reserve(&l2).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 400
            })
        );

        // First settlement of l1: actual 250, refunds 350, leaves l2's 400 reserved intact.
        let mut out1 = base_outcome(50, UpstreamOutcomeKind::TransientError);
        out1.lease_id = "idem-l1".to_owned();
        out1.reserved_micro_usd = 600;
        out1.actual_micro_usd = 250;
        out1.budget_cap_micro_usd = Some(1_000);
        out1.failure_threshold = 2;
        assert_eq!(
            store.record_outcome(&out1).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 350,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(50)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 250,
                reserved_micro_usd: 400,
            })
        );

        // Replay of l1 MUST be a complete no-op on state while preserving original outcome summary!
        assert_eq!(
            store.record_outcome(&out1).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 350,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: true,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(50)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 250,
                reserved_micro_usd: 400,
            })
        );

        // Reusing an already-settled lease_id after record_outcome MUST be rejected (prevents billing bypass).
        assert_eq!(
            store.lease_and_reserve(&l1).await,
            Err(QuotaStoreError::DuplicateLease)
        );

        // Key is NOT in cooldown because the replayed transient error did not increment failures to 2.
        let mut check_lease = base_lease(50);
        check_lease.lease_id = "idem-after-replay".to_owned();
        assert_eq!(
            store.lease_and_reserve(&check_lease).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
    }

    #[tokio::test]
    async fn release_lease_frees_budget_and_half_open_probe_without_tripping_breaker() {
        let store = InMemoryQuotaStore::new();
        let t0 = 1_700_000_000_000_u64;

        // Open breaker on key-1 until t0 + 5_000.
        let mut trip = base_outcome(51, UpstreamOutcomeKind::TransientError);
        trip.lease_id = "rel-trip".to_owned();
        trip.now_ms = t0;
        trip.failure_threshold = 1;
        trip.cooldown_ms = 5_000;
        assert!(store.record_outcome(&trip).await.unwrap().breaker_opened);
        let probe_t = t0 + 5_000;

        // Acquire paid half-open probe lease reserving 600 under cap 1_000.
        let mut probe_req = base_lease(51);
        probe_req.lease_id = "rel-probe-1".to_owned();
        probe_req.now_ms = probe_t;
        probe_req.half_open_probes = 1;
        probe_req.is_paid = true;
        probe_req.budget_cap_micro_usd = Some(1_000);
        probe_req.reserve_micro_usd = 600;
        assert_eq!(
            store.lease_and_reserve(&probe_req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 600
            })
        );

        // Concurrent 2nd probe is rejected while rel-probe-1 is active.
        let mut second_probe = probe_req.clone();
        second_probe.lease_id = "rel-probe-2".to_owned();
        second_probe.reserve_micro_usd = 100;
        assert_eq!(
            store.lease_and_reserve(&second_probe).await,
            Ok(LeaseOutcome::Cooldown { until_ms: probe_t })
        );

        // Cancel/drop-safe release frees BOTH reserved budget and half-open probe slot cleanly.
        let rel_req = ReleaseRequest {
            tenant: tenant(51),
            provider_id: "openai".to_owned(),
            key_id: "key-1".to_owned(),
            lease_id: "rel-probe-1".to_owned(),
        };
        assert_eq!(
            store.release_lease(&rel_req).await,
            Ok(ReleaseResult {
                released_micro_usd: 600,
                released_probe: true,
                already_settled: false,
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(51)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 0,
            })
        );

        // Replaying release_lease or a late record_outcome is idempotent.
        assert_eq!(
            store.release_lease(&rel_req).await,
            Ok(ReleaseResult {
                released_micro_usd: 0,
                released_probe: false,
                already_settled: true,
            })
        );
        let mut late_out = base_outcome(51, UpstreamOutcomeKind::Success);
        late_out.lease_id = "rel-probe-1".to_owned();
        late_out.now_ms = probe_t + 1;
        late_out.actual_micro_usd = 300;
        assert!(
            store
                .record_outcome(&late_out)
                .await
                .unwrap()
                .already_settled
        );

        // Reusing an already-released lease_id after release_lease MUST be rejected (prevents billing bypass).
        assert_eq!(
            store.lease_and_reserve(&probe_req).await,
            Err(QuotaStoreError::DuplicateLease)
        );

        // Next half-open probe leases immediately (breaker was NOT re-opened by release_lease!).
        second_probe.reserve_micro_usd = 600;
        assert_eq!(
            store.lease_and_reserve(&second_probe).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 600
            })
        );
    }

    #[tokio::test]
    async fn expired_lease_ttl_lazy_reaping_recovers_budget_and_half_open_probe() {
        let store = InMemoryQuotaStore::new();
        let t0 = 1_700_000_000_000_u64;

        // 1. Orphaned paid reservation on key-a with 1_000ms TTL.
        let mut orphan_paid = base_lease(52);
        orphan_paid.key_id = "key-a".to_owned();
        orphan_paid.lease_id = "orphan-paid".to_owned();
        orphan_paid.now_ms = t0;
        orphan_paid.lease_ttl_ms = 1_000;
        orphan_paid.is_paid = true;
        orphan_paid.budget_cap_micro_usd = Some(1_000);
        orphan_paid.reserve_micro_usd = 800;
        assert_eq!(
            store.lease_and_reserve(&orphan_paid).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 800
            })
        );

        // Duplicate active lease_id is rejected while still live.
        let mut dup = orphan_paid.clone();
        dup.now_ms = t0 + 500;
        dup.reserve_micro_usd = 100;
        assert_eq!(
            store.lease_and_reserve(&dup).await,
            Err(QuotaStoreError::DuplicateLease)
        );

        // Before TTL expiry, key-b requesting 300 fails closed with BudgetExceeded.
        let mut key_b = base_lease(52);
        key_b.key_id = "key-b".to_owned();
        key_b.lease_id = "key-b-early".to_owned();
        key_b.now_ms = t0 + 500;
        key_b.is_paid = true;
        key_b.budget_cap_micro_usd = Some(1_000);
        key_b.reserve_micro_usd = 300;
        assert_eq!(
            store.lease_and_reserve(&key_b).await,
            Ok(LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 800
            })
        );

        // At TTL expiry (t0 + 1_000, simulating SIGKILL without release_lease), key-b lazily reaps orphan-paid!
        key_b.lease_id = "key-b-after-reap".to_owned();
        key_b.now_ms = t0 + 1_000;
        key_b.reserve_micro_usd = 900;
        assert_eq!(
            store.lease_and_reserve(&key_b).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 900
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(52)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 900,
            })
        );

        // 2. Orphaned half-open probe on key-c with 2_000ms TTL.
        let mut trip = base_outcome(52, UpstreamOutcomeKind::TransientError);
        trip.key_id = "key-c".to_owned();
        trip.lease_id = "trip-c".to_owned();
        trip.now_ms = t0;
        trip.failure_threshold = 1;
        trip.cooldown_ms = 5_000;
        assert!(store.record_outcome(&trip).await.unwrap().breaker_opened);

        let mut probe_c = base_lease(52);
        probe_c.key_id = "key-c".to_owned();
        probe_c.lease_id = "orphan-probe-c".to_owned();
        probe_c.now_ms = t0 + 5_000;
        probe_c.lease_ttl_ms = 2_000;
        probe_c.half_open_probes = 1;
        assert_eq!(
            store.lease_and_reserve(&probe_c).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );

        // Before expiry, 2nd probe gets Cooldown.
        let mut probe_c2 = probe_c.clone();
        probe_c2.lease_id = "probe-c-early".to_owned();
        probe_c2.now_ms = t0 + 6_000;
        assert_eq!(
            store.lease_and_reserve(&probe_c2).await,
            Ok(LeaseOutcome::Cooldown {
                until_ms: t0 + 5_000
            })
        );

        // At expiry (t0 + 7_000), 2nd probe lazily reaps orphan-probe-c and succeeds!
        probe_c2.lease_id = "probe-c-reaped".to_owned();
        probe_c2.now_ms = t0 + 7_000;
        assert_eq!(
            store.lease_and_reserve(&probe_c2).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
    }

    #[tokio::test]
    async fn actual_spend_exceeding_budget_cap_flags_over_cap_and_blocks_next_paid_lease() {
        let store = InMemoryQuotaStore::new();

        let mut lease1 = base_lease(53);
        lease1.lease_id = "overcap-1".to_owned();
        lease1.is_paid = true;
        lease1.budget_cap_micro_usd = Some(1_000);
        lease1.reserve_micro_usd = 600;
        assert_eq!(
            store.lease_and_reserve(&lease1).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 600
            })
        );

        // Actual spend (1_250) overshoots both reserved (600) and cap (1_000).
        let mut out1 = base_outcome(53, UpstreamOutcomeKind::Success);
        out1.lease_id = "overcap-1".to_owned();
        out1.reserved_micro_usd = 600;
        out1.actual_micro_usd = 1_250;
        out1.budget_cap_micro_usd = Some(1_000);
        assert_eq!(
            store.record_outcome(&out1).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: true,
                new_spent_micro_usd: 1_250,
            })
        );

        // Subsequent paid lease fails closed with BudgetExceeded.
        let mut lease2 = lease1.clone();
        lease2.lease_id = "overcap-2".to_owned();
        lease2.reserve_micro_usd = 1;
        assert_eq!(
            store.lease_and_reserve(&lease2).await,
            Ok(LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 1_250
            })
        );

        // Subsequent Tier 1 Free / zero-actual outcome MUST NOT spam budget_cap_exceeded!
        let mut free_out = base_outcome(53, UpstreamOutcomeKind::Success);
        free_out.lease_id = "overcap-free-after".to_owned();
        free_out.reserved_micro_usd = 0;
        free_out.actual_micro_usd = 0;
        free_out.budget_cap_micro_usd = Some(1_000);
        assert_eq!(
            store.record_outcome(&free_out).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 1_250,
            })
        );
    }

    #[tokio::test]
    async fn thousand_active_leases_bounded_zset_reaping_and_settled_ttl_parity() {
        let store = InMemoryQuotaStore::new();
        let t0 = 1_700_000_000_000_u64;

        // 1. Seed 1,000 long-lived active paid leases (10 micro-USD each -> 10_000 reserved).
        let mut active_req = base_lease(54);
        active_req.now_ms = t0;
        active_req.lease_ttl_ms = DEFAULT_LEASE_TTL_MS;
        active_req.rpm_limit = None;
        active_req.tpm_limit = None;
        active_req.rpd_limit = None;
        active_req.is_paid = true;
        active_req.budget_cap_micro_usd = Some(100_000);
        active_req.reserve_micro_usd = 10;

        for idx in 0..1_000 {
            active_req.lease_id = format!("active-lease-{idx}");
            assert_eq!(
                store.lease_and_reserve(&active_req).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 10
                })
            );
        }

        // 2. Seed 40 short-lived paid leases (100 micro-USD each -> +4_000 reserved = 14_000 total).
        let mut short_req = active_req.clone();
        short_req.lease_ttl_ms = 1_000;
        short_req.reserve_micro_usd = 100;
        for idx in 0..40 {
            short_req.lease_id = format!("short-lease-{idx}");
            assert_eq!(
                store.lease_and_reserve(&short_req).await,
                Ok(LeaseOutcome::Leased {
                    reserved_micro_usd: 100
                })
            );
        }
        assert_eq!(
            store.budget_snapshot(tenant(54)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 14_000,
            })
        );

        // 3. At t0 + 1_000: 1st call reaps at most MAX_REAP_PER_CALL (32) expired leases (3_200 released).
        let mut trigger = base_lease(54);
        trigger.now_ms = t0 + 1_000;
        trigger.rpm_limit = None;
        trigger.tpm_limit = None;
        trigger.rpd_limit = None;
        trigger.lease_id = "reap-trigger-1".to_owned();
        assert_eq!(
            store.lease_and_reserve(&trigger).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(54)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 14_000 - (MAX_REAP_PER_CALL as u64) * 100,
            })
        );

        // 2nd call reaps the remaining 8 expired leases while leaving all 1,000 active leases intact!
        trigger.lease_id = "reap-trigger-2".to_owned();
        assert_eq!(
            store.lease_and_reserve(&trigger).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store.budget_snapshot(tenant(54)).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 10_000,
            })
        );

        // 4. Settled lease marker TTL parity (SETTLED_MARKER_TTL_SECS = 3_600s).
        let mut settled_out = base_outcome(54, UpstreamOutcomeKind::Success);
        settled_out.lease_id = "ttl-settled-lease".to_owned();
        settled_out.now_ms = t0;
        assert!(
            !store
                .record_outcome(&settled_out)
                .await
                .unwrap()
                .already_settled
        );

        let mut reuse = trigger.clone();
        reuse.lease_id = "ttl-settled-lease".to_owned();
        reuse.now_ms = t0 + SETTLED_MARKER_TTL_SECS * 1_000 - 1;
        assert_eq!(
            store.lease_and_reserve(&reuse).await,
            Err(QuotaStoreError::DuplicateLease)
        );

        // At exact TTL expiry, the marker is lazily pruned (matching Redis EX 3600).
        reuse.now_ms = t0 + SETTLED_MARKER_TTL_SECS * 1_000;
        assert_eq!(
            store.lease_and_reserve(&reuse).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
    }

    #[tokio::test]
    async fn settled_marker_pruning_is_strictly_tenant_partitioned_under_skewed_clocks() {
        let store = InMemoryQuotaStore::new();

        // Tenant A settles a lease at virtual clock now_ms = 1_000.
        let mut out_a = base_outcome(55, UpstreamOutcomeKind::Success);
        out_a.lease_id = "tenant-a-lease".to_owned();
        out_a.now_ms = 1_000;
        assert!(!store.record_outcome(&out_a).await.unwrap().already_settled);

        // Tenant B operates at a far-future timestamp (1_700_000_000_000); its pruning MUST NOT
        // touch or prematurely evict Tenant A's settled idempotency marker!
        let mut lease_b = base_lease(56);
        lease_b.lease_id = "tenant-b-lease".to_owned();
        lease_b.now_ms = 1_700_000_000_000;
        assert_eq!(
            store.lease_and_reserve(&lease_b).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        let mut out_b = base_outcome(56, UpstreamOutcomeKind::Success);
        out_b.lease_id = "tenant-b-lease".to_owned();
        out_b.now_ms = 1_700_000_000_000;
        assert!(!store.record_outcome(&out_b).await.unwrap().already_settled);

        // Tenant A at now_ms = 2_000 STILL sees its settled marker and rejects duplicate reuse!
        let mut reuse_a = base_lease(55);
        reuse_a.lease_id = "tenant-a-lease".to_owned();
        reuse_a.now_ms = 2_000;
        assert_eq!(
            store.lease_and_reserve(&reuse_a).await,
            Err(QuotaStoreError::DuplicateLease)
        );
    }

    #[test]
    fn concurrent_paid_leases_never_exceed_budget_cap() {
        const WORKERS: usize = 16;
        let store = InMemoryQuotaStore::new();
        let barrier = std::sync::Barrier::new(WORKERS);

        let outcomes: Vec<LeaseOutcome> = thread::scope(|scope| {
            let handles: Vec<_> = (0..WORKERS)
                .map(|_| {
                    let store = store.clone();
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_time()
                            .build()
                            .unwrap();
                        let mut req = base_lease(99);
                        req.is_paid = true;
                        req.budget_cap_micro_usd = Some(500);
                        req.reserve_micro_usd = 100;
                        barrier.wait();
                        rt.block_on(store.lease_and_reserve(&req)).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let leased = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    LeaseOutcome::Leased {
                        reserved_micro_usd: 100
                    }
                )
            })
            .count();
        let exceeded = outcomes
            .iter()
            .filter(|o| matches!(o, LeaseOutcome::BudgetExceeded { .. }))
            .count();
        assert_eq!(leased, 5);
        assert_eq!(exceeded, WORKERS - 5);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        assert_eq!(
            rt.block_on(store.budget_snapshot(tenant(99))).unwrap(),
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 500,
            }
        );
    }

    #[tokio::test]
    async fn release_lease_uses_recorded_virtual_clock_and_real_clock_is_nonzero() {
        assert!(current_unix_ms() > 1_000_000_000_000);

        let store = InMemoryQuotaStore::new();
        let mut req = base_lease(70);
        req.lease_id = "vclock-rel".to_owned();
        req.now_ms = 1_000;
        assert_eq!(
            store.lease_and_reserve(&req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store
                .release_lease(&ReleaseRequest {
                    tenant: tenant(70),
                    provider_id: "openai".to_owned(),
                    key_id: "key-1".to_owned(),
                    lease_id: "vclock-rel".to_owned(),
                })
                .await,
            Ok(ReleaseResult {
                released_micro_usd: 0,
                released_probe: false,
                already_settled: false,
            })
        );

        // Reuse succeeds at exact virtual-clock TTL expiry (proving record_tenant_now was used).
        req.now_ms = 1_000 + SETTLED_MARKER_TTL_SECS * 1_000;
        assert_eq!(
            store.lease_and_reserve(&req).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
    }

    #[tokio::test]
    async fn bounded_settled_pruning_probe_reaping_and_zero_entry_hygiene() {
        // 1. Bounded settled-marker pruning (MAX_REAP_PER_CALL per trigger) + exact claim_settled boundary.
        let store = InMemoryQuotaStore::new();
        let t0 = 1_700_000_000_000_u64;
        let t_exp = t0 + SETTLED_MARKER_TTL_SECS * 1_000;
        let tenant_p = tenant(71);

        for idx in 0..(MAX_REAP_PER_CALL + 8) {
            let mut out = base_outcome(71, UpstreamOutcomeKind::Success);
            out.lease_id = format!("settled-batch-{idx:02}");
            out.now_ms = t0;
            assert!(!store.record_outcome(&out).await.unwrap().already_settled);
        }
        // Seed one target settled at t0 + 1 (behind the 40 entries in settled_lease_exp) and one newer at t0 + 100.
        let mut boundary_out = base_outcome(71, UpstreamOutcomeKind::Success);
        boundary_out.lease_id = "settled-boundary".to_owned();
        boundary_out.now_ms = t0 + 1;
        assert!(
            !store
                .record_outcome(&boundary_out)
                .await
                .unwrap()
                .already_settled
        );
        let mut newer_out = base_outcome(71, UpstreamOutcomeKind::Success);
        newer_out.lease_id = "settled-newer".to_owned();
        newer_out.now_ms = t0 + 100;
        assert!(
            !store
                .record_outcome(&newer_out)
                .await
                .unwrap()
                .already_settled
        );

        let mut probe_trigger = base_lease(71);
        probe_trigger.rpm_limit = None;
        probe_trigger.tpm_limit = None;
        probe_trigger.rpd_limit = None;
        probe_trigger.now_ms = t_exp - 1;
        probe_trigger.lease_id = "before-exp".to_owned();
        assert!(store.lease_and_reserve(&probe_trigger).await.is_ok());
        {
            let guard = store.state.lock().unwrap();
            assert_eq!(
                guard.settled_leases[&tenant_p].len(),
                MAX_REAP_PER_CALL + 10
            );
            assert_eq!(
                guard.settled_lease_exp[&tenant_p].len(),
                MAX_REAP_PER_CALL + 10
            );
        }

        // At exact t_exp, first call prunes exactly MAX_REAP_PER_CALL (32) markers, leaving 10.
        probe_trigger.now_ms = t_exp;
        probe_trigger.lease_id = "prune-1".to_owned();
        assert!(store.lease_and_reserve(&probe_trigger).await.is_ok());
        {
            let guard = store.state.lock().unwrap();
            assert_eq!(guard.settled_leases[&tenant_p].len(), 10);
            assert_eq!(guard.settled_lease_exp[&tenant_p].len(), 10);
        }

        // Re-claiming `settled-boundary` at its exact expiry while 8 older expired entries sit ahead
        // exercises `claim_settled`'s `exp_ms > now_ms` boundary directly.
        let mut reclaim = base_outcome(71, UpstreamOutcomeKind::Success);
        reclaim.lease_id = "settled-boundary".to_owned();
        reclaim.now_ms = t_exp + 1;
        // First seed 32 more expired markers at t0 - 1 so `settled-boundary` isn't pruned before lookup.
        for idx in 0..MAX_REAP_PER_CALL {
            let mut pad = base_outcome(71, UpstreamOutcomeKind::Success);
            pad.lease_id = format!("pad-{idx:02}");
            pad.now_ms = t0 - 1;
            assert!(!store.record_outcome(&pad).await.unwrap().already_settled);
        }
        assert!(
            !store
                .record_outcome(&reclaim)
                .await
                .unwrap()
                .already_settled
        );

        // Drain remaining expired entries; `settled-newer` (exp = t_exp + 100) survives.
        probe_trigger.now_ms = t_exp + 1;
        probe_trigger.lease_id = "prune-2".to_owned();
        assert!(store.lease_and_reserve(&probe_trigger).await.is_ok());
        {
            let guard = store.state.lock().unwrap();
            assert_eq!(guard.settled_leases[&tenant_p].len(), 2);
            assert_eq!(guard.settled_lease_exp[&tenant_p].len(), 2);
        }

        // 2. Bounded half-open probe reaping: 36 expired probes -> 1st call reaps exactly MAX_REAP_PER_CALL (32).
        let probe_store = InMemoryQuotaStore::new();
        let mut trip = base_outcome(72, UpstreamOutcomeKind::TransientError);
        trip.lease_id = "probe-trip".to_owned();
        trip.now_ms = t0;
        trip.failure_threshold = 1;
        trip.cooldown_ms = 1_000;
        assert!(
            probe_store
                .record_outcome(&trip)
                .await
                .unwrap()
                .breaker_opened
        );

        let mut p_req = base_lease(72);
        p_req.now_ms = t0 + 1_000;
        p_req.lease_ttl_ms = 500;
        p_req.rpm_limit = None;
        p_req.tpm_limit = None;
        p_req.rpd_limit = None;
        p_req.half_open_probes = 40;
        for idx in 0..(MAX_REAP_PER_CALL + 4) {
            p_req.lease_id = format!("ho-probe-{idx:02}");
            assert!(probe_store.lease_and_reserve(&p_req).await.is_ok());
        }
        p_req.now_ms = t0 + 1_500;
        p_req.lease_id = "ho-reap-trigger".to_owned();
        assert!(probe_store.lease_and_reserve(&p_req).await.is_ok());
        {
            let scope: KeyScope = (tenant(72), "openai".to_owned(), "key-1".to_owned());
            let guard = probe_store.state.lock().unwrap();
            // 36 - 32 reaped + 1 new = 5 active probes (would be 4 if `<` mutated to `<=`).
            assert_eq!(guard.probe_leases[&scope].len(), 5);
        }

        // 3. Zero-entry hygiene: free / zero-amount operations do not insert spurious map entries.
        let clean = InMemoryQuotaStore::new();
        let mut free_zero = base_lease(73);
        free_zero.estimated_tokens = 0;
        assert_eq!(
            clean.lease_and_reserve(&free_zero).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        let mut paid_zero = base_lease(73);
        paid_zero.is_paid = true;
        paid_zero.budget_cap_micro_usd = Some(1_000);
        paid_zero.reserve_micro_usd = 0;
        paid_zero.estimated_tokens = 0;
        assert_eq!(
            clean.lease_and_reserve(&paid_zero).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        let mut out_zero = base_outcome(73, UpstreamOutcomeKind::Success);
        out_zero.actual_micro_usd = 0;
        out_zero.estimated_tokens = 50;
        out_zero.actual_tokens = 50;
        assert!(clean.record_outcome(&out_zero).await.is_ok());
        assert!(
            clean
                .release_lease(&ReleaseRequest {
                    tenant: tenant(73),
                    provider_id: "openai".to_owned(),
                    key_id: "key-1".to_owned(),
                    lease_id: "zero-rel".to_owned(),
                })
                .await
                .is_ok()
        );
        {
            let guard = clean.state.lock().unwrap();
            assert!(guard.budgets.is_empty());
            assert!(guard.budget_leases.is_empty());
            assert!(guard.tpm.is_empty());
        }
    }

    #[tokio::test]
    async fn transient_error_half_open_cooldown_boundary_reopens_only_after_expiry() {
        let store = InMemoryQuotaStore::new();
        let t0 = 1_700_000_000_000_u64;

        let mut trip = base_outcome(74, UpstreamOutcomeKind::TransientError);
        trip.lease_id = "cb-b-trip".to_owned();
        trip.now_ms = t0;
        trip.failure_threshold = 1;
        trip.cooldown_ms = 10_000;
        assert!(store.record_outcome(&trip).await.unwrap().breaker_opened);

        // Before cooldown expires (prev_cooldown > now_ms), a late non-probe transient error with high
        // failure_threshold does NOT treat the key as half-open or re-open the breaker.
        let mut mid = base_outcome(74, UpstreamOutcomeKind::TransientError);
        mid.lease_id = "cb-b-mid".to_owned();
        mid.now_ms = t0 + 5_000;
        mid.failure_threshold = 100;
        mid.cooldown_ms = 10_000;
        assert!(!store.record_outcome(&mid).await.unwrap().breaker_opened);

        // At exact cooldown expiry (prev_cooldown <= now_ms), even without a probe lease (`removed_probe == false`),
        // a transient error treats the key as half-open and immediately re-opens the breaker.
        let mut after = base_outcome(74, UpstreamOutcomeKind::TransientError);
        after.lease_id = "cb-b-after".to_owned();
        after.now_ms = t0 + 10_000;
        after.failure_threshold = 100;
        after.cooldown_ms = 10_000;
        assert!(store.record_outcome(&after).await.unwrap().breaker_opened);
    }

    #[test]
    fn validate_in_memory_segments_matches_redis_resource_length_bounds() {
        // Exact 128-byte boundary for `key:<p>:<k>:probe_lease_exp` (5 + 53 + 54 + 16 = 128)
        let p53 = "p".repeat(53);
        let k54 = "k".repeat(54);
        let k55 = "k".repeat(55);
        assert!(validate_in_memory_segments(&p53, &k54, "l1", None).is_ok());
        assert_eq!(
            validate_in_memory_segments(&p53, &k55, "l1", None),
            Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong))
        );

        // Exact 128-byte boundary for `settled:<lease_id>` (8 + 120 = 128 vs 8 + 121 = 129)
        let l120 = "a".repeat(120);
        let l121 = "a".repeat(121);
        assert!(validate_in_memory_segments("p", "k", &l120, None).is_ok());
        assert_eq!(
            validate_in_memory_segments("p", "k", &l121, None),
            Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong))
        );

        // 12-digit minute bucket (`5 + 12 = 17 > 16`): 5 + 53 + 53 + 17 = 128 OK, 5 + 53 + 54 + 17 = 129 ERR.
        let far_future_ms = 100_000_000_000_u64 * 60_000;
        let k53 = "k".repeat(53);
        assert!(validate_in_memory_segments(&p53, &k53, "l1", Some(far_future_ms)).is_ok());
        assert_eq!(
            validate_in_memory_segments(&p53, &k54, "l1", Some(far_future_ms)),
            Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong))
        );
    }

    #[test]
    fn key_builders_format_exact_prefixed_keys_and_enforce_resource_len() {
        let t = tenant(0x1a);
        let p = t.prefix();
        let now_ms = 1_700_000_000_000_u64;
        let min_b = minute_bucket(now_ms);
        let day_b = day_bucket(now_ms);

        let lk = LeaseKeys::build(t, "openai", "k-1", now_ms, "l-9").unwrap();
        assert_eq!(lk.budget, format!("{p}budget"));
        assert_eq!(lk.state, format!("{p}key:openai:k-1:state"));
        assert_eq!(lk.rpm, format!("{p}key:openai:k-1:rpm:{min_b}"));
        assert_eq!(lk.tpm, format!("{p}key:openai:k-1:tpm:{min_b}"));
        assert_eq!(lk.rpd, format!("{p}key:openai:k-1:rpd:{day_b}"));
        assert_eq!(lk.budget_leases, format!("{p}budget_leases"));
        assert_eq!(lk.probe_leases, format!("{p}key:openai:k-1:probe_leases"));
        assert_eq!(lk.settled, format!("{p}settled:l-9"));
        assert_eq!(lk.budget_lease_exp, format!("{p}budget_lease_exp"));
        assert_eq!(
            lk.probe_lease_exp,
            format!("{p}key:openai:k-1:probe_lease_exp")
        );

        let lk_zero = LeaseKeys::build(t, "openai", "k-1", 0, "l-0").unwrap();
        assert_eq!(lk_zero.rpm, format!("{p}key:openai:k-1:rpm:0"));
        assert_eq!(lk_zero.rpd, format!("{p}key:openai:k-1:rpd:0"));

        let ok = OutcomeKeys::build(t, "openai", "k-1", now_ms, "l-9").unwrap();
        assert_eq!(ok.budget, lk.budget);
        assert_eq!(ok.state, lk.state);
        assert_eq!(ok.tpm, lk.tpm);
        assert_eq!(ok.budget_leases, lk.budget_leases);
        assert_eq!(ok.probe_leases, lk.probe_leases);
        assert_eq!(ok.settled, lk.settled);
        assert_eq!(ok.budget_lease_exp, lk.budget_lease_exp);
        assert_eq!(ok.probe_lease_exp, lk.probe_lease_exp);

        let rk = ReleaseKeys::build(t, "openai", "k-1", "l-9").unwrap();
        assert_eq!(rk.budget, lk.budget);
        assert_eq!(rk.state, lk.state);
        assert_eq!(rk.budget_leases, lk.budget_leases);
        assert_eq!(rk.probe_leases, lk.probe_leases);
        assert_eq!(rk.settled, lk.settled);
        assert_eq!(rk.budget_lease_exp, lk.budget_lease_exp);
        assert_eq!(rk.probe_lease_exp, lk.probe_lease_exp);

        // Exact 128-byte boundary vs 129-byte rejection across all three builders.
        let p53 = "p".repeat(53);
        let k54 = "k".repeat(54);
        let k55 = "k".repeat(55);
        assert!(LeaseKeys::build(t, &p53, &k54, 0, "l1").is_ok());
        assert_eq!(
            LeaseKeys::build(t, &p53, &k55, 0, "l1"),
            Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong))
        );
        assert!(OutcomeKeys::build(t, &p53, &k54, 0, "l1").is_ok());
        assert_eq!(
            OutcomeKeys::build(t, &p53, &k55, 0, "l1"),
            Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong))
        );
        assert!(ReleaseKeys::build(t, &p53, &k54, "l1").is_ok());
        assert_eq!(
            ReleaseKeys::build(t, &p53, &k55, "l1"),
            Err(QuotaStoreError::InvalidKey(KeyError::ResourceTooLong))
        );
    }

    #[tokio::test]
    async fn record_outcome_replay_preserves_alert_flags_and_release_marker_returns_zeros() {
        let store = InMemoryQuotaStore::new();
        let t = tenant(80);
        let t0 = 1_700_000_000_000_u64;

        // 1. Over-cap + PermanentAuthError outcome preserves flags and new_spent on replay.
        let mut lease = base_lease(80);
        lease.lease_id = "sum-auth-overcap".to_owned();
        lease.now_ms = t0;
        lease.is_paid = true;
        lease.budget_cap_micro_usd = Some(1_000);
        lease.reserve_micro_usd = 500;
        assert_eq!(
            store.lease_and_reserve(&lease).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 500
            })
        );

        let mut out = base_outcome(80, UpstreamOutcomeKind::PermanentAuthError);
        out.lease_id = "sum-auth-overcap".to_owned();
        out.now_ms = t0;
        out.reserved_micro_usd = 500;
        out.actual_micro_usd = 1_200;
        out.budget_cap_micro_usd = Some(1_000);
        let first = store.record_outcome(&out).await.unwrap();
        assert_eq!(
            first,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: false,
                budget_cap_exceeded: true,
                new_spent_micro_usd: 1_200,
            }
        );

        let replayed = store.record_outcome(&out).await.unwrap();
        assert_eq!(
            replayed,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: true,
                budget_cap_exceeded: true,
                new_spent_micro_usd: 1_200,
            }
        );

        // 2. TransientError that opens circuit breaker preserves breaker_opened on replay.
        let mut trip = base_outcome(80, UpstreamOutcomeKind::TransientError);
        trip.key_id = "key-2".to_owned();
        trip.lease_id = "sum-trip".to_owned();
        trip.now_ms = t0;
        trip.failure_threshold = 1;
        trip.cooldown_ms = 5_000;
        let first_trip = store.record_outcome(&trip).await.unwrap();
        assert!(first_trip.breaker_opened);
        assert!(!first_trip.already_settled);
        let replay_trip = store.record_outcome(&trip).await.unwrap();
        assert!(replay_trip.breaker_opened);
        assert!(replay_trip.already_settled);
        assert_eq!(replay_trip.new_spent_micro_usd, 1_200);

        // 3. Lease released via release_lease returns zeros + already_settled + current_spent on late record_outcome.
        assert_eq!(
            store
                .release_lease(&ReleaseRequest {
                    tenant: t,
                    provider_id: "openai".to_owned(),
                    key_id: "key-2".to_owned(),
                    lease_id: "sum-released".to_owned(),
                })
                .await,
            Ok(ReleaseResult {
                released_micro_usd: 0,
                released_probe: false,
                already_settled: false,
            })
        );
        let mut after_rel = base_outcome(80, UpstreamOutcomeKind::PermanentAuthError);
        after_rel.key_id = "key-2".to_owned();
        after_rel.lease_id = "sum-released".to_owned();
        after_rel.now_ms = t0;
        after_rel.actual_micro_usd = 500;
        after_rel.budget_cap_micro_usd = Some(1_000);
        assert_eq!(
            store.record_outcome(&after_rel).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: true,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 1_200,
            })
        );
    }

    #[tokio::test]
    async fn reaping_multiple_expired_budget_leases_clamps_current_reserved_without_underflow() {
        let store = InMemoryQuotaStore::new();
        let t = tenant(81);
        let t0 = 1_700_000_000_000_u64;

        // Seed 2 expired budget leases whose combined reserved sum (600 + 600 = 1_200)
        // exceeds current_reserved (700) to verify sequential clamping and kill `current_reserved -= release` -> `+=`.
        {
            let mut guard = store.state.lock().unwrap();
            guard.budgets.insert(
                t,
                BudgetSnapshot {
                    spent_micro_usd: 100,
                    reserved_micro_usd: 700,
                },
            );
            let exp_ms = t0 + 1_000;
            let leases = guard.budget_leases.entry(t).or_default();
            leases.insert("exp-a".to_owned(), (600, exp_ms));
            leases.insert("exp-b".to_owned(), (600, exp_ms));
            let exp_set = guard.budget_lease_exp.entry(t).or_default();
            exp_set.insert((exp_ms, "exp-a".to_owned()));
            exp_set.insert((exp_ms, "exp-b".to_owned()));
        }

        let mut trigger = base_lease(81);
        trigger.lease_id = "reap-clamp-trigger".to_owned();
        trigger.now_ms = t0 + 1_000;
        trigger.is_paid = false;
        assert_eq!(
            store.lease_and_reserve(&trigger).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 0
            })
        );
        assert_eq!(
            store.budget_snapshot(t).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: 100,
                reserved_micro_usd: 0,
            })
        );
    }

    #[tokio::test]
    async fn in_memory_record_outcome_rejects_spent_overflow_before_mutating_reservation() {
        let store = InMemoryQuotaStore::new();
        let t_ov = tenant(99);
        let ov_base = LeaseRequest {
            tenant: t_ov,
            provider_id: "openai".to_owned(),
            key_id: "paid-ov".to_owned(),
            lease_id: "ov-seed".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: 1_700_000_000_000,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(MAX_LUA_SAFE_INT),
            reserve_micro_usd: 500,
        };
        assert_eq!(
            store.lease_and_reserve(&ov_base).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 500
            })
        );
        let seed_out = OutcomeRequest {
            tenant: t_ov,
            provider_id: "openai".to_owned(),
            key_id: "paid-ov".to_owned(),
            lease_id: "ov-seed".to_owned(),
            now_ms: 1_700_000_000_000,
            reserved_micro_usd: 500,
            actual_micro_usd: MAX_LUA_SAFE_INT - 500,
            budget_cap_micro_usd: Some(MAX_LUA_SAFE_INT),
            estimated_tokens: 10,
            actual_tokens: 10,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert!(store.record_outcome(&seed_out).await.is_ok());

        let mut ov_next = ov_base.clone();
        ov_next.lease_id = "ov-trigger".to_owned();
        assert_eq!(
            store.lease_and_reserve(&ov_next).await,
            Ok(LeaseOutcome::Leased {
                reserved_micro_usd: 500
            })
        );

        // Actual cost 501 pushes spent to MAX_LUA_SAFE_INT + 1 -> ProtocolError BEFORE any mutation.
        let ov_fail = OutcomeRequest {
            lease_id: "ov-trigger".to_owned(),
            actual_micro_usd: 501,
            ..seed_out.clone()
        };
        assert_eq!(
            store.record_outcome(&ov_fail).await,
            Err(QuotaStoreError::ProtocolError)
        );
        assert_eq!(
            store.budget_snapshot(t_ov).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: MAX_LUA_SAFE_INT - 500,
                reserved_micro_usd: 500,
            })
        );

        // Exact boundary (500 -> MAX_LUA_SAFE_INT) still settles cleanly on the intact lease!
        let ov_exact = OutcomeRequest {
            lease_id: "ov-trigger".to_owned(),
            actual_micro_usd: 500,
            ..seed_out
        };
        assert_eq!(
            store.record_outcome(&ov_exact).await,
            Ok(OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: MAX_LUA_SAFE_INT,
            })
        );
        assert_eq!(
            store.budget_snapshot(t_ov).await,
            Ok(BudgetSnapshot {
                spent_micro_usd: MAX_LUA_SAFE_INT,
                reserved_micro_usd: 0,
            })
        );
    }
}
