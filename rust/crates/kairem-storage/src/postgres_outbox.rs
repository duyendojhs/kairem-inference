//! PostgreSQL 16 durable [`SettlementOutbox`] backed by `kairem.settlement_outbox`
//! with transaction-local `FORCE ROW LEVEL SECURITY` (`ADR-006`, `I-02`, `I-03`, `I-17`).
//!
//! This connector uses `tokio_postgres::NoTls` for internal Compose loopback/bridge links
//! (`sslmode=disable` or `sslmode=prefer`) and fails closed whenever TLS is explicitly
//! required (`sslmode=require`, `verify-ca`, or `verify-full`).

#![forbid(unsafe_code)]

use crate::lua::UpstreamOutcomeKind;
use crate::outbox::{
    BoxFuture, PendingSettlementRecord, SettlementOutbox, SettlementOutboxError,
    validate_pending_record,
};
use crate::redis::{TenantNamespace, validate_segment};
use kairem_security::Uuid;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config, NoTls, Row};
use zeroize::Zeroizing;

/// Default bounded timeout for individual PostgreSQL outbox operations.
pub const DEFAULT_POSTGRES_OUTBOX_DEADLINE: Duration = Duration::from_secs(5);

const SQL_SET_TENANT: &str = "SELECT set_config('kairem.tenant_id', $1, true)";

const SQL_ENQUEUE_PENDING: &str = "\
INSERT INTO kairem.settlement_outbox (
    tenant_id,
    lease_id,
    provider_id,
    key_id,
    occurred_at_ms,
    reserved_micro_usd,
    actual_micro_usd,
    budget_cap_micro_usd,
    estimated_tokens,
    actual_tokens,
    outcome_code,
    failure_threshold,
    cooldown_ms
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (tenant_id, lease_id) DO NOTHING
RETURNING lease_id";

const SQL_LIST_PENDING: &str = "\
SELECT
    tenant_id,
    lease_id,
    provider_id,
    key_id,
    occurred_at_ms,
    reserved_micro_usd,
    actual_micro_usd,
    budget_cap_micro_usd,
    estimated_tokens,
    actual_tokens,
    outcome_code,
    failure_threshold,
    cooldown_ms
FROM kairem.settlement_outbox
WHERE tenant_id = $1 AND status = 'pending'
ORDER BY created_at ASC, lease_id ASC
LIMIT $2";

const SQL_MARK_RECONCILED: &str = "\
UPDATE kairem.settlement_outbox
SET status = 'reconciled', reconciled_at = now()
WHERE tenant_id = $1 AND lease_id = $2 AND status = 'pending'
RETURNING lease_id";

const SQL_LIST_TENANTS_WITH_PENDING: &str =
    "SELECT tenant_id FROM kairem.list_pending_outbox_tenants($1)";

const SQL_HEALTH_CHECK: &str = "SELECT 1";

fn tenant_to_uuid(tenant: TenantNamespace) -> Uuid {
    Uuid::from_bytes(tenant.as_bytes())
}

fn clamp_pg_limit_i32(limit: usize) -> i32 {
    i32::try_from(limit).unwrap_or(i32::MAX)
}

fn outcome_from_code(code: i16) -> Result<UpstreamOutcomeKind, SettlementOutboxError> {
    match code {
        0 => Ok(UpstreamOutcomeKind::Success),
        1 => Ok(UpstreamOutcomeKind::TransientError),
        2 => Ok(UpstreamOutcomeKind::PermanentAuthError),
        _ => Err(SettlementOutboxError::OutboxUnavailable),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_pending_record_fields(
    tenant_uuid: Uuid,
    lease_id: String,
    provider_id: String,
    key_id: String,
    occurred_at_ms: i64,
    reserved_micro_usd: i64,
    actual_micro_usd: i64,
    budget_cap_micro_usd: Option<i64>,
    estimated_tokens: i64,
    actual_tokens: i64,
    outcome_code: i16,
    failure_threshold: i32,
    cooldown_ms: i64,
) -> Result<PendingSettlementRecord, SettlementOutboxError> {
    let tenant = TenantNamespace::try_new(*tenant_uuid.as_bytes())?;
    let budget_cap_u64 = match budget_cap_micro_usd {
        Some(v) => Some(u64::try_from(v).map_err(|_| SettlementOutboxError::OutboxUnavailable)?),
        None => None,
    };

    let record = PendingSettlementRecord {
        tenant,
        provider_id,
        key_id,
        lease_id,
        occurred_at_ms: u64::try_from(occurred_at_ms)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        reserved_micro_usd: u64::try_from(reserved_micro_usd)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        actual_micro_usd: u64::try_from(actual_micro_usd)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        budget_cap_micro_usd: budget_cap_u64,
        estimated_tokens: u64::try_from(estimated_tokens)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        actual_tokens: u64::try_from(actual_tokens)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        outcome: outcome_from_code(outcome_code)?,
        failure_threshold: u32::try_from(failure_threshold)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        cooldown_ms: u64::try_from(cooldown_ms)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
    };
    validate_pending_record(&record)?;
    Ok(record)
}

fn row_to_pending_record(row: &Row) -> Result<PendingSettlementRecord, SettlementOutboxError> {
    decode_pending_record_fields(
        row.try_get(0)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(1)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(2)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(3)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(4)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(5)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(6)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(7)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(8)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(9)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(10)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(11)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
        row.try_get(12)
            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?,
    )
}

fn requires_tls_sslmode(raw: &str) -> bool {
    let Some((_, query)) = raw.split_once('?') else {
        return false;
    };
    query.split('&').any(|pair| {
        let Some((key, value)) = pair.split_once('=') else {
            return false;
        };
        key.eq_ignore_ascii_case("sslmode")
            && (value.eq_ignore_ascii_case("require")
                || value.eq_ignore_ascii_case("verify-ca")
                || value.eq_ignore_ascii_case("verify-full"))
    })
}

fn validate_postgres_url(raw: &str) -> Result<Config, SettlementOutboxError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(SettlementOutboxError::InvalidRecord(
            "PostgreSQL connection URL must not be empty or contain whitespace",
        ));
    }
    let has_scheme = (raw.len() > "postgres://".len()
        && raw[.."postgres://".len()].eq_ignore_ascii_case("postgres://"))
        || (raw.len() > "postgresql://".len()
            && raw[.."postgresql://".len()].eq_ignore_ascii_case("postgresql://"));
    if !has_scheme {
        return Err(SettlementOutboxError::InvalidRecord(
            "PostgreSQL connection URL must use postgres:// or postgresql:// scheme",
        ));
    }
    if requires_tls_sslmode(raw) {
        return Err(SettlementOutboxError::InvalidRecord(
            "PostgreSQL TLS sslmode=require/verify-ca/verify-full is not supported by NoTls connector",
        ));
    }
    let config = Config::from_str(raw).map_err(|_| {
        SettlementOutboxError::InvalidRecord("PostgreSQL connection URL could not be parsed")
    })?;
    if config.get_ssl_mode() == SslMode::Require {
        return Err(SettlementOutboxError::InvalidRecord(
            "PostgreSQL TLS sslmode=require/verify-ca/verify-full is not supported by NoTls connector",
        ));
    }
    Ok(config)
}

/// Durable PostgreSQL 16 [`SettlementOutbox`] enforcing transaction-local tenant RLS
/// (`kairem.tenant_id`) on every tenant-scoped query (`I-02`, `I-03`, `I-17`).
///
/// Uses `NoTls` intended strictly for internal Compose loopback/bridge links
/// (`sslmode=disable`/`prefer`) and fails closed if `sslmode=require`, `verify-ca`,
/// or `verify-full` is requested.
#[derive(Clone)]
pub struct PostgresSettlementOutbox {
    url_configured: bool,
    config: Config,
    deadline: Duration,
    client: Arc<AsyncMutex<Option<Client>>>,
}

impl PostgresSettlementOutbox {
    /// Creates a lazy-connecting [`PostgresSettlementOutbox`] from a PostgreSQL connection URL.
    ///
    /// The input URL buffer is zeroized immediately after parsing and never logged (`I-02`).
    pub fn new(database_url: impl Into<String>) -> Result<Self, SettlementOutboxError> {
        let raw = Zeroizing::new(database_url.into());
        let config = validate_postgres_url(&raw)?;
        Ok(Self {
            url_configured: true,
            config,
            deadline: DEFAULT_POSTGRES_OUTBOX_DEADLINE,
            client: Arc::new(AsyncMutex::new(None)),
        })
    }

    /// Creates a [`PostgresSettlementOutbox`] and immediately verifies connectivity via `SELECT 1`.
    pub async fn connect(database_url: impl Into<String>) -> Result<Self, SettlementOutboxError> {
        let outbox = Self::new(database_url)?;
        outbox.health_check().await?;
        Ok(outbox)
    }

    /// Overrides the per-operation PostgreSQL deadline (clamped `>= 1ms`).
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline.max(Duration::from_millis(1));
        self
    }

    /// Returns the configured per-operation deadline.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    async fn ensure_connected<'a>(
        &'a self,
        slot: &'a mut Option<Client>,
    ) -> Result<&'a mut Client, SettlementOutboxError> {
        let needs_connect = slot.as_ref().is_none_or(Client::is_closed);
        if needs_connect {
            *slot = None;
            let (client, connection) = timeout(self.deadline, self.config.connect(NoTls))
                .await
                .map_err(|_| SettlementOutboxError::OutboxUnavailable)?
                .map_err(|_| SettlementOutboxError::OutboxUnavailable)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            *slot = Some(client);
        }
        slot.as_mut()
            .ok_or(SettlementOutboxError::OutboxUnavailable)
    }
}

impl fmt::Debug for PostgresSettlementOutbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresSettlementOutbox")
            .field("database_url", &"[redacted]")
            .field("url_configured", &self.url_configured)
            .field("deadline", &self.deadline)
            .finish()
    }
}

impl SettlementOutbox for PostgresSettlementOutbox {
    fn enqueue_pending<'a>(
        &'a self,
        record: PendingSettlementRecord,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
        Box::pin(async move {
            validate_pending_record(&record)?;
            let tenant_uuid = tenant_to_uuid(record.tenant);
            let tenant_text = record.tenant.to_uuid_string();
            let occurred_at_ms = record.occurred_at_ms as i64;
            let reserved_micro_usd = record.reserved_micro_usd as i64;
            let actual_micro_usd = record.actual_micro_usd as i64;
            let budget_cap_micro_usd = record.budget_cap_micro_usd.map(|v| v as i64);
            let estimated_tokens = record.estimated_tokens as i64;
            let actual_tokens = record.actual_tokens as i64;
            let outcome_code = i16::from(record.outcome.as_code());
            let failure_threshold = i32::try_from(record.failure_threshold).map_err(|_| {
                SettlementOutboxError::InvalidRecord(
                    "failure_threshold must be within 1..=i32::MAX",
                )
            })?;
            let cooldown_ms = record.cooldown_ms as i64;

            let mut guard = self.client.lock().await;
            let client = self.ensure_connected(&mut guard).await?;
            let result = timeout(self.deadline, async {
                let tx = client.transaction().await?;
                tx.execute(SQL_SET_TENANT, &[&tenant_text]).await?;
                let row = tx
                    .query_opt(
                        SQL_ENQUEUE_PENDING,
                        &[
                            &tenant_uuid,
                            &record.lease_id,
                            &record.provider_id,
                            &record.key_id,
                            &occurred_at_ms,
                            &reserved_micro_usd,
                            &actual_micro_usd,
                            &budget_cap_micro_usd,
                            &estimated_tokens,
                            &actual_tokens,
                            &outcome_code,
                            &failure_threshold,
                            &cooldown_ms,
                        ],
                    )
                    .await?;
                tx.commit().await?;
                Ok::<bool, tokio_postgres::Error>(row.is_some())
            })
            .await;

            match result {
                Ok(Ok(inserted)) => Ok(inserted),
                _ => {
                    *guard = None;
                    Err(SettlementOutboxError::OutboxUnavailable)
                }
            }
        })
    }

    fn list_pending<'a>(
        &'a self,
        tenant: TenantNamespace,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<PendingSettlementRecord>, SettlementOutboxError>> {
        Box::pin(async move {
            let tenant_uuid = tenant_to_uuid(tenant);
            let tenant_text = tenant.to_uuid_string();
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

            let mut guard = self.client.lock().await;
            let client = self.ensure_connected(&mut guard).await?;
            let result = timeout(self.deadline, async {
                let tx = client.transaction().await?;
                tx.execute(SQL_SET_TENANT, &[&tenant_text]).await?;
                let rows = tx
                    .query(SQL_LIST_PENDING, &[&tenant_uuid, &limit_i64])
                    .await?;
                tx.commit().await?;
                Ok::<Vec<Row>, tokio_postgres::Error>(rows)
            })
            .await;

            match result {
                Ok(Ok(rows)) => rows.iter().map(row_to_pending_record).collect(),
                _ => {
                    *guard = None;
                    Err(SettlementOutboxError::OutboxUnavailable)
                }
            }
        })
    }

    fn mark_reconciled<'a>(
        &'a self,
        tenant: TenantNamespace,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SettlementOutboxError>> {
        Box::pin(async move {
            validate_segment(lease_id)?;
            let tenant_uuid = tenant_to_uuid(tenant);
            let tenant_text = tenant.to_uuid_string();

            let mut guard = self.client.lock().await;
            let client = self.ensure_connected(&mut guard).await?;
            let result = timeout(self.deadline, async {
                let tx = client.transaction().await?;
                tx.execute(SQL_SET_TENANT, &[&tenant_text]).await?;
                let row = tx
                    .query_opt(SQL_MARK_RECONCILED, &[&tenant_uuid, &lease_id])
                    .await?;
                tx.commit().await?;
                Ok::<bool, tokio_postgres::Error>(row.is_some())
            })
            .await;

            match result {
                Ok(Ok(updated)) => Ok(updated),
                _ => {
                    *guard = None;
                    Err(SettlementOutboxError::OutboxUnavailable)
                }
            }
        })
    }

    fn list_tenants_with_pending<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<TenantNamespace>, SettlementOutboxError>> {
        Box::pin(async move {
            if limit == 0 {
                self.health_check().await?;
                return Ok(Vec::new());
            }
            let limit_i32 = clamp_pg_limit_i32(limit);

            let mut guard = self.client.lock().await;
            let client = self.ensure_connected(&mut guard).await?;
            let result = timeout(
                self.deadline,
                client.query(SQL_LIST_TENANTS_WITH_PENDING, &[&limit_i32]),
            )
            .await;

            match result {
                Ok(Ok(rows)) => {
                    let mut tenants = Vec::with_capacity(rows.len());
                    for row in rows {
                        let tenant_uuid: Uuid = row
                            .try_get(0)
                            .map_err(|_| SettlementOutboxError::OutboxUnavailable)?;
                        tenants.push(TenantNamespace::try_new(*tenant_uuid.as_bytes())?);
                    }
                    Ok(tenants)
                }
                _ => {
                    *guard = None;
                    Err(SettlementOutboxError::OutboxUnavailable)
                }
            }
        })
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, Result<(), SettlementOutboxError>> {
        Box::pin(async move {
            let mut guard = self.client.lock().await;
            let client = self.ensure_connected(&mut guard).await?;
            let result = timeout(self.deadline, client.query_one(SQL_HEALTH_CHECK, &[])).await;
            match result {
                Ok(Ok(_)) => Ok(()),
                _ => {
                    *guard = None;
                    Err(SettlementOutboxError::OutboxUnavailable)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redis::KeyError;
    use tokio::net::TcpListener;

    fn tenant(id: u128) -> TenantNamespace {
        TenantNamespace::try_new(id.to_be_bytes()).unwrap()
    }

    #[test]
    fn validates_url_rejects_required_tls_and_redacts_credentials_in_debug() {
        assert_eq!(
            PostgresSettlementOutbox::new("").unwrap_err(),
            SettlementOutboxError::InvalidRecord(
                "PostgreSQL connection URL must not be empty or contain whitespace"
            )
        );
        assert_eq!(
            PostgresSettlementOutbox::new("postgres://user:pass@localhost/db bad").unwrap_err(),
            SettlementOutboxError::InvalidRecord(
                "PostgreSQL connection URL must not be empty or contain whitespace"
            )
        );
        assert_eq!(
            PostgresSettlementOutbox::new("postgres://user:pass@localhost/db\x00").unwrap_err(),
            SettlementOutboxError::InvalidRecord(
                "PostgreSQL connection URL must not be empty or contain whitespace"
            )
        );
        assert_eq!(
            PostgresSettlementOutbox::new("postgres://").unwrap_err(),
            SettlementOutboxError::InvalidRecord(
                "PostgreSQL connection URL must use postgres:// or postgresql:// scheme"
            )
        );
        assert_eq!(
            PostgresSettlementOutbox::new("postgresql://").unwrap_err(),
            SettlementOutboxError::InvalidRecord(
                "PostgreSQL connection URL must use postgres:// or postgresql:// scheme"
            )
        );
        assert_eq!(
            PostgresSettlementOutbox::new("http://localhost:5432/kairem").unwrap_err(),
            SettlementOutboxError::InvalidRecord(
                "PostgreSQL connection URL must use postgres:// or postgresql:// scheme"
            )
        );
        assert_eq!(
            PostgresSettlementOutbox::new("postgres://localhost:notaport/kairem").unwrap_err(),
            SettlementOutboxError::InvalidRecord("PostgreSQL connection URL could not be parsed")
        );

        // Fail-closed TLS downgrade guard: sslmode=require / verify-ca / verify-full MUST be rejected.
        for tls_url in [
            "postgres://u:p@127.0.0.1:5432/kairem?sslmode=require",
            "postgresql://u:p@127.0.0.1:5432/kairem?connect_timeout=5&SSLMODE=REQUIRE",
            "postgres://u:p@127.0.0.1:5432/kairem?sslmode=verify-ca",
            "postgres://u:p@127.0.0.1:5432/kairem?sslmode=verify-full",
        ] {
            assert_eq!(
                PostgresSettlementOutbox::new(tls_url).unwrap_err(),
                SettlementOutboxError::InvalidRecord(
                    "PostgreSQL TLS sslmode=require/verify-ca/verify-full is not supported by NoTls connector"
                )
            );
        }

        // Internal Compose disable/prefer URLs are accepted.
        assert!(
            PostgresSettlementOutbox::new("postgres://u:p@127.0.0.1:5432/kairem?sslmode=disable")
                .is_ok()
        );
        assert!(
            PostgresSettlementOutbox::new(
                "postgresql://u:p@127.0.0.1:5432/kairem?application_name=kairem&sslmode=prefer"
            )
            .is_ok()
        );

        let secret = "super-secret-pg-password-999";
        let outbox = PostgresSettlementOutbox::new(format!(
            "postgresql://kairem_runtime:{secret}@127.0.0.1:5432/kairem"
        ))
        .unwrap()
        .with_deadline(Duration::from_millis(250));
        assert_eq!(outbox.deadline(), Duration::from_millis(250));
        assert_eq!(
            tenant_to_uuid(tenant(0x1a)),
            Uuid::from_bytes(0x1a_u128.to_be_bytes())
        );
        assert_eq!(clamp_pg_limit_i32(64), 64);
        assert_eq!(clamp_pg_limit_i32(usize::MAX), i32::MAX);

        let dbg = format!("{outbox:?}");
        assert!(dbg.contains("PostgresSettlementOutbox"));
        assert!(dbg.contains("[redacted]"));
        assert!(dbg.contains("url_configured: true"));
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains("kairem_runtime"));
    }

    #[test]
    fn decode_pending_record_fields_validates_all_columns() {
        let tid = Uuid::from_bytes(tenant(0x42).as_bytes());
        let decoded = decode_pending_record_fields(
            tid,
            "lease-1".to_owned(),
            "openai".to_owned(),
            "paid-1".to_owned(),
            1_700_000_000_000,
            2_000,
            1_350,
            Some(5_000),
            1_500,
            1_200,
            1,
            3,
            10_000,
        )
        .unwrap();
        assert_eq!(decoded.tenant, tenant(0x42));
        assert_eq!(decoded.actual_micro_usd, 1_350);
        assert_eq!(decoded.budget_cap_micro_usd, Some(5_000));
        assert_eq!(decoded.outcome, UpstreamOutcomeKind::TransientError);

        let no_cap = decode_pending_record_fields(
            tid,
            "lease-2".to_owned(),
            "openai".to_owned(),
            "paid-1".to_owned(),
            1_700_000_000_000,
            2_000,
            1_350,
            None,
            1_500,
            1_200,
            0,
            3,
            10_000,
        )
        .unwrap();
        assert_eq!(no_cap.budget_cap_micro_usd, None);

        // Negative values and invalid outcome codes are rejected fail-closed.
        assert_eq!(
            decode_pending_record_fields(
                tid,
                "l".to_owned(),
                "p".to_owned(),
                "k".to_owned(),
                -1,
                0,
                0,
                None,
                0,
                0,
                0,
                1,
                0,
            ),
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            decode_pending_record_fields(
                tid,
                "l".to_owned(),
                "p".to_owned(),
                "k".to_owned(),
                0,
                0,
                0,
                Some(-1),
                0,
                0,
                0,
                1,
                0,
            ),
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            decode_pending_record_fields(
                tid,
                "l".to_owned(),
                "p".to_owned(),
                "k".to_owned(),
                0,
                0,
                0,
                None,
                0,
                0,
                0,
                -1,
                0,
            ),
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            decode_pending_record_fields(
                Uuid::from_bytes([0; 16]),
                "l".to_owned(),
                "p".to_owned(),
                "k".to_owned(),
                0,
                0,
                0,
                None,
                0,
                0,
                0,
                1,
                0,
            ),
            Err(SettlementOutboxError::InvalidKey(KeyError::NilTenantId))
        );
    }

    #[tokio::test]
    async fn unreachable_postgres_fails_closed_within_deadline_and_validates_before_io() {
        // Bind an ephemeral port and drop it so TCP connect fails closed immediately.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let url = format!("postgres://kairem_runtime:pass@127.0.0.1:{closed_port}/kairem");
        let outbox = PostgresSettlementOutbox::new(&url)
            .unwrap()
            .with_deadline(Duration::from_millis(150));

        // Invalid input is rejected before touching the network.
        let bad_rec = PendingSettlementRecord {
            tenant: tenant(1),
            provider_id: "bad:provider".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: "lease-1".to_owned(),
            occurred_at_ms: 1_700_000_000_000,
            reserved_micro_usd: 1_000,
            actual_micro_usd: 500,
            budget_cap_micro_usd: Some(5_000),
            estimated_tokens: 100,
            actual_tokens: 100,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            outbox.enqueue_pending(bad_rec).await,
            Err(SettlementOutboxError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );
        assert_eq!(
            outbox.mark_reconciled(tenant(1), "bad:lease").await,
            Err(SettlementOutboxError::InvalidKey(
                KeyError::InvalidResourceDelimiter
            ))
        );

        // Unreachable PostgreSQL fails closed with OutboxUnavailable across all operations.
        assert_eq!(
            outbox.health_check().await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            PostgresSettlementOutbox::connect(&url).await.unwrap_err(),
            SettlementOutboxError::OutboxUnavailable
        );
        assert_eq!(
            outbox.list_pending(tenant(1), 10).await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox.list_tenants_with_pending(10).await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox.list_tenants_with_pending(0).await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outbox.mark_reconciled(tenant(1), "lease-1").await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        let valid_rec = PendingSettlementRecord {
            tenant: tenant(1),
            provider_id: "openai".to_owned(),
            key_id: "paid-1".to_owned(),
            lease_id: "lease-1".to_owned(),
            occurred_at_ms: 1_700_000_000_000,
            reserved_micro_usd: 1_000,
            actual_micro_usd: 500,
            budget_cap_micro_usd: Some(5_000),
            estimated_tokens: 100,
            actual_tokens: 100,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            outbox.enqueue_pending(valid_rec).await,
            Err(SettlementOutboxError::OutboxUnavailable)
        );
    }

    #[test]
    fn outcome_code_decoding_validates_bounds() {
        assert_eq!(outcome_from_code(0), Ok(UpstreamOutcomeKind::Success));
        assert_eq!(
            outcome_from_code(1),
            Ok(UpstreamOutcomeKind::TransientError)
        );
        assert_eq!(
            outcome_from_code(2),
            Ok(UpstreamOutcomeKind::PermanentAuthError)
        );
        assert_eq!(
            outcome_from_code(3),
            Err(SettlementOutboxError::OutboxUnavailable)
        );
        assert_eq!(
            outcome_from_code(-1),
            Err(SettlementOutboxError::OutboxUnavailable)
        );
    }
}
