//! Live PostgreSQL 16 + Redis 7 Codex P0-02 crash-recovery drill for `PostgresSettlementOutbox`.
//!
//! Expects:
//! - `DATABASE_URL`: PostgreSQL 16 connection URL using an unprivileged login inheriting `kairem_runtime`
//!   (under `FORCE ROW LEVEL SECURITY` on `kairem.settlement_outbox`).
//! - `TEST_REDIS_HOST` (default `127.0.0.1`), `TEST_REDIS_PORT`, `TEST_REDIS_PASSWORD`.
//! - Migrations `0001..0005` applied and tenant `aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa` (and
//!   `bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb` for cross-tenant RLS check) present in `kairem.tenants`.

use kairem_security::Uuid;
use kairem_storage::lua::{
    BudgetSnapshot, DEFAULT_LEASE_TTL_MS, DEFAULT_PREEMPTIVE_PCT, LeaseOutcome, LeaseRequest,
    QuotaStore, RedisQuotaStore, UpstreamOutcomeKind,
};
use kairem_storage::outbox::{
    PendingSettlementRecord, PostgresSettlementOutbox, ReconcileReport, SettlementOutbox,
    reconcile_pending_settlements,
};
use kairem_storage::redis::{RedisPassword, TenantNamespace, client_for_tcp, ready};
use std::time::Duration;
use tokio_postgres::NoTls;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url = std::env::var("DATABASE_URL")?;
    let redis_host = std::env::var("TEST_REDIS_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let redis_port: u16 = std::env::var("TEST_REDIS_PORT")?.parse()?;
    let redis_password = RedisPassword::new(std::env::var("TEST_REDIS_PASSWORD")?);
    let deadline = Duration::from_secs(5);

    let redis_client = client_for_tcp(&redis_host, redis_port, Some(&redis_password))?;
    assert!(
        ready(&redis_client, deadline).await,
        "Redis 7 must be reachable"
    );
    let redis_store = RedisQuotaStore::new(redis_client.clone(), deadline);

    let tenant_a = TenantNamespace::try_new([0xAA; 16])?;
    let tenant_b = TenantNamespace::try_new([0xBB; 16])?;
    let now_ms = 1_785_000_000_000_u64;
    let lease_id = "pg-crash-drill-lease-1";

    // Clean any residual Redis keys for tenant_a before running the drill.
    delete_tenant_keys(&redis_client, tenant_a).await?;

    // Step 1: Reserve paid budget in live Redis 7 (cap = 5_000, reserve = 2_000).
    let lease_req = LeaseRequest {
        tenant: tenant_a,
        provider_id: "openai".to_owned(),
        key_id: "paid-drill-k1".to_owned(),
        lease_id: lease_id.to_owned(),
        lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
        now_ms,
        rpm_limit: Some(100),
        tpm_limit: Some(100_000),
        rpd_limit: Some(1_000),
        estimated_tokens: 1_500,
        preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
        half_open_probes: 1,
        is_paid: true,
        budget_cap_micro_usd: Some(5_000),
        reserve_micro_usd: 2_000,
    };
    assert_eq!(
        redis_store.lease_and_reserve(&lease_req).await?,
        LeaseOutcome::Leased {
            reserved_micro_usd: 2_000,
        }
    );
    assert_eq!(
        redis_store.budget_snapshot(tenant_a).await?,
        BudgetSnapshot {
            spent_micro_usd: 0,
            reserved_micro_usd: 2_000,
        }
    );

    // Simulate Redis outage / failed post-dispatch settlement: enqueue durable pending record
    // into PostgresSettlementOutbox #1 running as `kairem_runtime` under FORCE ROW LEVEL SECURITY!
    let pending_record = PendingSettlementRecord {
        tenant: tenant_a,
        provider_id: "openai".to_owned(),
        key_id: "paid-drill-k1".to_owned(),
        lease_id: lease_id.to_owned(),
        occurred_at_ms: now_ms,
        reserved_micro_usd: 2_000,
        actual_micro_usd: 1_350,
        budget_cap_micro_usd: Some(5_000),
        estimated_tokens: 1_500,
        actual_tokens: 1_400,
        outcome: UpstreamOutcomeKind::Success,
        failure_threshold: 3,
        cooldown_ms: 10_000,
    };

    {
        let outbox_1 = PostgresSettlementOutbox::connect(&database_url)
            .await?
            .with_deadline(deadline);
        outbox_1.health_check().await?;

        // First enqueue inserts; duplicate enqueue is idempotent (Ok(false)).
        assert!(outbox_1.enqueue_pending(pending_record.clone()).await?);
        assert!(!outbox_1.enqueue_pending(pending_record.clone()).await?);

        // Tenant B cannot see Tenant A's pending settlement under FORCE ROW LEVEL SECURITY (I-03).
        assert!(outbox_1.list_pending(tenant_b, 64).await?.is_empty());

        // Drop outbox_1 completely to simulate gateway process crash & restart!
    }

    // Step 2 & 3: Open a brand-new PostgresSettlementOutbox connection after simulated cold
    // restart (ZERO pre-registered tenants!), verify pending row survived crash and is discovered
    // under kairem_runtime FORCE ROW LEVEL SECURITY via kairem.list_pending_outbox_tenants, then
    // reconcile against live Redis 7.
    let outbox_2 = PostgresSettlementOutbox::connect(&database_url)
        .await?
        .with_deadline(deadline);

    assert_eq!(
        outbox_2.list_tenants_with_pending(64).await?,
        vec![tenant_a]
    );
    assert!(outbox_2.list_tenants_with_pending(0).await?.is_empty());
    assert_eq!(
        outbox_2.list_pending(tenant_a, 64).await?,
        vec![pending_record.clone()]
    );

    let report_1 = reconcile_pending_settlements(&outbox_2, &redis_store, now_ms + 5_000).await?;
    assert_eq!(
        report_1,
        ReconcileReport {
            attempted: 1,
            reconciled: 1,
            already_settled: 0,
            failed: 0,
        }
    );

    // Exact spent_micro_usd in live Redis 7 (1_350 spent, 0 reserved).
    assert_eq!(
        redis_store.budget_snapshot(tenant_a).await?,
        BudgetSnapshot {
            spent_micro_usd: 1_350,
            reserved_micro_usd: 0,
        }
    );

    // Outbox has no remaining pending records for tenant_a.
    assert!(outbox_2.list_pending(tenant_a, 64).await?.is_empty());
    assert!(outbox_2.list_tenants_with_pending(64).await?.is_empty());
    assert!(!outbox_2.mark_reconciled(tenant_a, lease_id).await?);
    assert!(!outbox_2.enqueue_pending(pending_record).await?);

    // Directly verify status = 'reconciled' and reconciled_at IS NOT NULL in PostgreSQL 16 under RLS.
    {
        let (mut pg_client, pg_conn) = tokio_postgres::connect(&database_url, NoTls).await?;
        tokio::spawn(async move {
            let _ = pg_conn.await;
        });
        let tx = pg_client.transaction().await?;
        let tenant_text = tenant_a.to_uuid_string();
        let tenant_uuid = Uuid::from_bytes(tenant_a.as_bytes());
        tx.execute(
            "SELECT set_config('kairem.tenant_id', $1, true)",
            &[&tenant_text],
        )
        .await?;
        let row = tx
            .query_one(
                "SELECT status, reconciled_at IS NOT NULL FROM kairem.settlement_outbox WHERE tenant_id = $1 AND lease_id = $2",
                &[&tenant_uuid, &lease_id],
            )
            .await?;
        tx.commit().await?;
        let status: String = row.get(0);
        let has_reconciled_at: bool = row.get(1);
        assert_eq!(status, "reconciled");
        assert!(has_reconciled_at);
    }

    // Step 4: Re-run reconciliation a second time -> reconciled == 0 and ZERO double-charge!
    let report_2 = reconcile_pending_settlements(&outbox_2, &redis_store, now_ms + 10_000).await?;
    assert_eq!(report_2, ReconcileReport::default());
    assert_eq!(
        redis_store.budget_snapshot(tenant_a).await?,
        BudgetSnapshot {
            spent_micro_usd: 1_350,
            reserved_micro_usd: 0,
        }
    );

    delete_tenant_keys(&redis_client, tenant_a).await?;
    println!(
        "outbox_postgres_smoke: live PostgreSQL 16 RLS + Redis 7 crash-recovery & zero-double-charge drill passed."
    );
    Ok(())
}

async fn delete_tenant_keys(
    client: &redis::Client,
    tenant: TenantNamespace,
) -> redis::RedisResult<()> {
    let mut conn = client.get_multiplexed_async_connection().await?;
    let pattern = format!("{}*", tenant.prefix());
    let mut cursor: u64 = 0;
    loop {
        let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(200)
            .query_async(&mut conn)
            .await?;
        if !keys.is_empty() {
            let _: usize = redis::cmd("DEL").arg(&keys).query_async(&mut conn).await?;
        }
        cursor = next_cursor;
        if cursor == 0 {
            break;
        }
    }
    Ok(())
}
