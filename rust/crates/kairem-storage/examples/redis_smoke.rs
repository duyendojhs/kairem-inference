//! Run against an isolated, password-protected Redis 7 instance.

use kairem_storage::lua::{
    BudgetSnapshot, DEFAULT_LEASE_TTL_MS, DEFAULT_PREEMPTIVE_PCT, LEASE_AND_RESERVE_LUA, LeaseKeys,
    LeaseOutcome, LeaseRequest, LuaScript, MAX_LUA_SAFE_INT, MAX_REAP_PER_CALL, OutcomeKeys,
    OutcomeRequest, OutcomeResult, QuotaStore, QuotaStoreError, RECORD_OUTCOME_LUA,
    RELEASE_LEASE_LUA, RedisQuotaStore, ReleaseKeys, ReleaseRequest, ReleaseResult,
    UpstreamOutcomeKind,
};
use kairem_storage::redis::{
    RedisPassword, TenantNamespace, client_for_tcp, client_for_tcp_with_user, ready,
};
use redis::AsyncCommands;
use std::process::Command;
use std::time::{Duration, Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = std::env::var("TEST_REDIS_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port: u16 = std::env::var("TEST_REDIS_PORT")?.parse()?;
    let password = RedisPassword::new(std::env::var("TEST_REDIS_PASSWORD")?);
    let deadline = Duration::from_secs(2);

    let unauthenticated = client_for_tcp(&host, port, None)?;
    assert!(!ready(&unauthenticated, deadline).await);

    let client = client_for_tcp(&host, port, Some(&password))?;
    assert!(ready(&client, deadline).await);

    let first = TenantNamespace::try_new([1; 16])?.key("quota")?;
    let second = TenantNamespace::try_new([2; 16])?.key("quota")?;
    assert_tenant_roundtrip(&client, &first, &second, 25, 40).await?;

    // Verify Redis 7 ACL tenant-prefix isolation (I-03 full) and Lua ERR_CROSS_TENANT_KEY guard.
    assert_acl_tenant_isolation(&client, &host, port, deadline).await?;

    // Verify live EVALSHA two-phase lease_and_reserve + record_outcome + release_lease behavior (ADR-006, I-09, I-17).
    assert_live_lua_two_phase(&client, deadline).await?;

    // Verify Issue #172 per-lease tracking, replay idempotency, release_lease, TTL lazy reaping, and over-cap detection.
    assert_live_lease_lifecycle(&client, deadline).await?;

    // Verify Issue #226 record_outcome.lua pre-validation (ERR_CORRUPT_KEY_TYPE & ERR_SPENT_OVERFLOW) before any mutation.
    assert_record_outcome_prevalidation(&client, deadline).await?;

    if let Some(container) = std::env::var("TEST_REDIS_CONTAINER")
        .ok()
        .filter(|value| !value.is_empty())
    {
        let mut restart = Command::new("docker");
        restart.args(["restart", &container]);
        let status = restart.status()?;
        assert!(status.success(), "docker restart failed with {status}");

        let recovery_deadline = Instant::now() + Duration::from_secs(30);
        let mut recovered = false;
        while Instant::now() < recovery_deadline {
            if ready(&client, deadline).await {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(recovered, "Redis client did not recover after restart");
        assert!(!ready(&unauthenticated, deadline).await);
        assert_tenant_roundtrip(&client, &first, &second, 55, 70).await?;
        assert_acl_tenant_isolation(&client, &host, port, deadline).await?;
    }

    println!(
        "redis_smoke: all connectivity, Redis 7 ACL I-03, EVALSHA Lua, and lease-lifecycle checks passed."
    );
    Ok(())
}

async fn assert_tenant_roundtrip(
    client: &redis::Client,
    first: &str,
    second: &str,
    first_value: u32,
    second_value: u32,
) -> redis::RedisResult<()> {
    let mut connection = client.get_multiplexed_async_connection().await?;
    let _: () = connection.set(first, first_value).await?;
    let _: () = connection.set(second, second_value).await?;
    assert_eq!(connection.get::<_, u32>(first).await?, first_value);
    assert_eq!(connection.get::<_, u32>(second).await?, second_value);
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

async fn assert_acl_tenant_isolation(
    admin_client: &redis::Client,
    host: &str,
    port: u16,
    deadline: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_a = TenantNamespace::try_new([0xA1; 16])?;
    let tenant_b = TenantNamespace::try_new([0xB2; 16])?;
    let now_ms = 1_750_000_000_000_u64;

    let keys_a = LeaseKeys::build(tenant_a, "openai", "acl-key", now_ms, "mixed-lease-1")?;
    let keys_b = LeaseKeys::build(tenant_b, "openai", "acl-key", now_ms, "mixed-lease-1")?;
    let probe_a = tenant_a.key("acl_probe")?;
    let probe_b = tenant_b.key("acl_probe")?;

    delete_tenant_keys(admin_client, tenant_a).await?;
    delete_tenant_keys(admin_client, tenant_b).await?;

    let acl_user = "kairem_smoke_tenant_a";
    let acl_pass_raw = "smoke-tenant-a-isolated-pass";
    let acl_pass = RedisPassword::new(acl_pass_raw);
    let key_pattern = format!("~{}*", tenant_a.prefix());
    let pass_rule = format!(">{acl_pass_raw}");

    {
        let mut admin_conn = admin_client.get_multiplexed_async_connection().await?;
        let _: String = redis::cmd("ACL")
            .arg("SETUSER")
            .arg(acl_user)
            .arg("reset")
            .arg("on")
            .arg(&pass_rule)
            .arg(&key_pattern)
            .arg("+ping")
            .arg("+type")
            .arg("+get")
            .arg("+set")
            .arg("+del")
            .arg("+exists")
            .arg("+hmget")
            .arg("+hget")
            .arg("+hset")
            .arg("+hdel")
            .arg("+hlen")
            .arg("+hexists")
            .arg("+hincrby")
            .arg("+zadd")
            .arg("+zrem")
            .arg("+zrangebyscore")
            .arg("+incrby")
            .arg("+expire")
            .arg("+evalsha")
            .arg("+eval")
            .arg("+script|load")
            .query_async(&mut admin_conn)
            .await?;
    }

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        // Seed tenant B probe key as admin so tenant A tries to read an existing cross-tenant key.
        {
            let mut admin_conn = admin_client.get_multiplexed_async_connection().await?;
            let _: () = admin_conn.set(&probe_b, "tenant-b-secret").await?;
        }

        let tenant_a_client =
            client_for_tcp_with_user(host, port, Some(acl_user), Some(&acl_pass))?;
        assert!(ready(&tenant_a_client, deadline).await);
        let tenant_a_store = RedisQuotaStore::new(tenant_a_client.clone(), deadline);

        // Tenant A succeeds on its own prefix via direct command and EVALSHA Lua scripts.
        {
            let mut conn_a = tenant_a_client.get_multiplexed_async_connection().await?;
            let _: () = conn_a.set(&probe_a, "tenant-a-ok").await?;
            assert_eq!(conn_a.get::<_, String>(&probe_a).await?, "tenant-a-ok");

            // Direct cross-tenant GET/SET MUST fail with NOPERM.
            let cross_get = conn_a.get::<_, Option<String>>(&probe_b).await;
            assert_eq!(
                cross_get.as_ref().err().and_then(redis::RedisError::code),
                Some("NOPERM"),
                "expected NOPERM on cross-tenant GET, got {cross_get:?}"
            );
            let cross_set = conn_a.set::<_, _, ()>(&probe_b, "tamper").await;
            assert_eq!(
                cross_set.as_ref().err().and_then(redis::RedisError::code),
                Some("NOPERM"),
                "expected NOPERM on cross-tenant SET, got {cross_set:?}"
            );
        }

        let req_a = LeaseRequest {
            tenant: tenant_a,
            provider_id: "openai".to_owned(),
            key_id: "acl-key".to_owned(),
            lease_id: "acl-lease-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: Some(100),
            tpm_limit: Some(10_000),
            rpd_limit: Some(1_000),
            estimated_tokens: 120,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(5_000),
            reserve_micro_usd: 1_000,
        };
        assert_eq!(
            tenant_a_store.lease_and_reserve(&req_a).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 1_000
            }
        );

        let outcome_a = OutcomeRequest {
            tenant: tenant_a,
            provider_id: "openai".to_owned(),
            key_id: "acl-key".to_owned(),
            lease_id: "acl-lease-1".to_owned(),
            now_ms,
            reserved_micro_usd: 1_000,
            actual_micro_usd: 400,
            budget_cap_micro_usd: Some(5_000),
            estimated_tokens: 120,
            actual_tokens: 150,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            tenant_a_store.record_outcome(&outcome_a).await?,
            OutcomeResult {
                refunded_micro_usd: 600,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 400,
            }
        );
        assert_eq!(
            tenant_a_store.budget_snapshot(tenant_a).await?,
            BudgetSnapshot {
                spent_micro_usd: 400,
                reserved_micro_usd: 0,
            }
        );

        // Tenant A ACL user attempting EVALSHA or HMGET against Tenant B MUST receive PermissionDenied (NOPERM).
        let mut req_b = req_a.clone();
        req_b.tenant = tenant_b;
        req_b.lease_id = "acl-lease-b".to_owned();
        assert_eq!(
            tenant_a_store.lease_and_reserve(&req_b).await,
            Err(QuotaStoreError::PermissionDenied)
        );
        let mut outcome_b = outcome_a.clone();
        outcome_b.tenant = tenant_b;
        outcome_b.lease_id = "acl-lease-b".to_owned();
        assert_eq!(
            tenant_a_store.record_outcome(&outcome_b).await,
            Err(QuotaStoreError::PermissionDenied)
        );
        assert_eq!(
            tenant_a_store
                .release_lease(&ReleaseRequest {
                    tenant: tenant_b,
                    provider_id: "openai".to_owned(),
                    key_id: "acl-key".to_owned(),
                    lease_id: "acl-lease-b".to_owned(),
                })
                .await,
            Err(QuotaStoreError::PermissionDenied)
        );
        assert_eq!(
            tenant_a_store.budget_snapshot(tenant_b).await,
            Err(QuotaStoreError::PermissionDenied)
        );

        // Defense-in-depth inside Lua: even as admin (who can touch both tenants), mixed KEYS MUST return ERR_CROSS_TENANT_KEY.
        {
            let mut admin_conn = admin_client.get_multiplexed_async_connection().await?;
            let lease_script = LuaScript::new(LEASE_AND_RESERVE_LUA);
            let prefix_a = tenant_a.prefix();
            let now_s = now_ms.to_string();
            let mixed_lease: redis::RedisResult<(String, i64)> = lease_script
                .invoke_async(
                    &mut admin_conn,
                    &[
                        keys_a.budget.as_str(),
                        keys_b.state.as_str(), // cross-tenant key injection!
                        keys_a.rpm.as_str(),
                        keys_a.tpm.as_str(),
                        keys_a.rpd.as_str(),
                        keys_a.budget_leases.as_str(),
                        keys_a.probe_leases.as_str(),
                        keys_a.settled.as_str(),
                        keys_a.budget_lease_exp.as_str(),
                        keys_a.probe_lease_exp.as_str(),
                    ],
                    &[
                        prefix_a.as_str(),
                        now_s.as_str(),
                        "100",
                        "10000",
                        "1000",
                        "100",
                        "85",
                        "1",
                        "0",
                        "0",
                        "0",
                        "mixed-lease-1",
                        "300000",
                    ],
                )
                .await;
            let lease_err = mixed_lease.expect_err("mixed-tenant lease MUST fail in Lua");
            assert!(
                lease_err.code() == Some("ERR_CROSS_TENANT_KEY")
                    || lease_err.detail() == Some("ERR_CROSS_TENANT_KEY"),
                "expected ERR_CROSS_TENANT_KEY in lease_and_reserve.lua, got {lease_err:?}"
            );

            let outcome_keys_a =
                OutcomeKeys::build(tenant_a, "openai", "acl-key", now_ms, "mixed-out-1")?;
            let outcome_keys_b =
                OutcomeKeys::build(tenant_b, "openai", "acl-key", now_ms, "mixed-out-1")?;
            let outcome_script = LuaScript::new(RECORD_OUTCOME_LUA);
            let mixed_outcome: redis::RedisResult<(i64, i64, i64, i64, i64, i64)> = outcome_script
                .invoke_async(
                    &mut admin_conn,
                    &[
                        outcome_keys_a.budget.as_str(),
                        outcome_keys_a.state.as_str(),
                        outcome_keys_b.tpm.as_str(), // cross-tenant key injection!
                        outcome_keys_a.budget_leases.as_str(),
                        outcome_keys_a.probe_leases.as_str(),
                        outcome_keys_a.settled.as_str(),
                        outcome_keys_a.budget_lease_exp.as_str(),
                        outcome_keys_a.probe_lease_exp.as_str(),
                    ],
                    &[
                        prefix_a.as_str(),
                        now_s.as_str(),
                        "0",
                        "0",
                        "0",
                        "0",
                        "0",
                        "3",
                        "10000",
                        "mixed-out-1",
                        "0",
                    ],
                )
                .await;
            let outcome_err = mixed_outcome.expect_err("mixed-tenant outcome MUST fail in Lua");
            assert!(
                outcome_err.code() == Some("ERR_CROSS_TENANT_KEY")
                    || outcome_err.detail() == Some("ERR_CROSS_TENANT_KEY"),
                "expected ERR_CROSS_TENANT_KEY in record_outcome.lua, got {outcome_err:?}"
            );

            let release_keys_a = ReleaseKeys::build(tenant_a, "openai", "acl-key", "mixed-rel-1")?;
            let release_keys_b = ReleaseKeys::build(tenant_b, "openai", "acl-key", "mixed-rel-1")?;
            let release_script = LuaScript::new(RELEASE_LEASE_LUA);
            let mixed_release: redis::RedisResult<(i64, i64, i64)> = release_script
                .invoke_async(
                    &mut admin_conn,
                    &[
                        release_keys_a.budget.as_str(),
                        release_keys_a.state.as_str(),
                        release_keys_a.budget_leases.as_str(),
                        release_keys_b.probe_leases.as_str(), // cross-tenant key injection!
                        release_keys_a.settled.as_str(),
                        release_keys_a.budget_lease_exp.as_str(),
                        release_keys_a.probe_lease_exp.as_str(),
                    ],
                    &[prefix_a.as_str(), "mixed-rel-1"],
                )
                .await;
            let release_err = mixed_release.expect_err("mixed-tenant release MUST fail in Lua");
            assert!(
                release_err.code() == Some("ERR_CROSS_TENANT_KEY")
                    || release_err.detail() == Some("ERR_CROSS_TENANT_KEY"),
                "expected ERR_CROSS_TENANT_KEY in release_lease.lua, got {release_err:?}"
            );
        }

        Ok(())
    }
    .await;

    // Always clean up the temporary ACL user and test keys.
    {
        let mut admin_conn = admin_client.get_multiplexed_async_connection().await?;
        let _: usize = redis::cmd("ACL")
            .arg("DELUSER")
            .arg(acl_user)
            .query_async(&mut admin_conn)
            .await?;
    }
    delete_tenant_keys(admin_client, tenant_a).await?;
    delete_tenant_keys(admin_client, tenant_b).await?;

    test_result
}

async fn assert_live_lua_two_phase(
    client: &redis::Client,
    deadline: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = RedisQuotaStore::new(client.clone(), deadline);
    let tenant_lua = TenantNamespace::try_new([0xC3; 16])?;
    let now_ms = 1_760_000_000_000_u64;
    let tenant_large = TenantNamespace::try_new([0xD4; 16])?;
    let large_now_ms = 1_700_000_000_000_000_u64;

    delete_tenant_keys(client, tenant_lua).await?;
    delete_tenant_keys(client, tenant_large).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        // 1. 85% pre-emptive rotation on live Redis EVALSHA.
        let mut preempt_req = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "modelscope".to_owned(),
            key_id: "free-k1".to_owned(),
            lease_id: "preempt-0".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: Some(10),
            tpm_limit: None,
            rpd_limit: Some(100),
            estimated_tokens: 50,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: false,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 0,
        };
        for idx in 0..9 {
            preempt_req.lease_id = format!("preempt-{idx}");
            assert_eq!(
                store.lease_and_reserve(&preempt_req).await?,
                LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                }
            );
        }
        preempt_req.lease_id = "preempt-9".to_owned();
        assert_eq!(
            store.lease_and_reserve(&preempt_req).await?,
            LeaseOutcome::Preempted85Pct
        );

        // 2. Fail-closed CapUnset, BudgetExceeded, and atomic reserve + partial refund reconciliation.
        let mut paid_req = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "paid-k1".to_owned(),
            lease_id: "paid-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: Some(100),
            tpm_limit: Some(100_000),
            rpd_limit: Some(1_000),
            estimated_tokens: 200,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 700,
        };
        assert_eq!(
            store.lease_and_reserve(&paid_req).await?,
            LeaseOutcome::CapUnset
        );

        paid_req.budget_cap_micro_usd = Some(1_000);
        assert_eq!(
            store.lease_and_reserve(&paid_req).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 700
            }
        );

        paid_req.lease_id = "paid-over".to_owned();
        paid_req.reserve_micro_usd = 400;
        assert_eq!(
            store.lease_and_reserve(&paid_req).await?,
            LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 700
            }
        );

        let paid_outcome = OutcomeRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "paid-k1".to_owned(),
            lease_id: "paid-1".to_owned(),
            now_ms,
            reserved_micro_usd: 700,
            actual_micro_usd: 250,
            budget_cap_micro_usd: Some(1_000),
            estimated_tokens: 200,
            actual_tokens: 320,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            store.record_outcome(&paid_outcome).await?,
            OutcomeResult {
                refunded_micro_usd: 450,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        assert_eq!(
            store.budget_snapshot(tenant_lua).await?,
            BudgetSnapshot {
                spent_micro_usd: 250,
                reserved_micro_usd: 0,
            }
        );

        // With 750 remaining under the 1_000 cap, a 750 reservation succeeds!
        paid_req.lease_id = "paid-2".to_owned();
        paid_req.reserve_micro_usd = 750;
        assert_eq!(
            store.lease_and_reserve(&paid_req).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 750
            }
        );

        // 3. Transient failure circuit-breaker cooldown + half-open recovery.
        let mut cb_fail = OutcomeRequest {
            tenant: tenant_lua,
            provider_id: "anthropic".to_owned(),
            key_id: "cb-k1".to_owned(),
            lease_id: "cb-fail-1".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: None,
            estimated_tokens: 0,
            actual_tokens: 0,
            outcome: UpstreamOutcomeKind::TransientError,
            failure_threshold: 2,
            cooldown_ms: 5_000,
        };
        assert_eq!(
            store.record_outcome(&cb_fail).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        cb_fail.lease_id = "cb-fail-2".to_owned();
        cb_fail.now_ms = now_ms + 100;
        assert_eq!(
            store.record_outcome(&cb_fail).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: true,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        let cooldown_until = now_ms + 5_100;

        let mut cb_lease = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "anthropic".to_owned(),
            key_id: "cb-k1".to_owned(),
            lease_id: "cb-cooldown".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: now_ms + 1_000,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: false,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 0,
        };
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Cooldown {
                until_ms: cooldown_until
            }
        );

        // Half-open recovery: 1st probe admitted, 2nd concurrent probe rejected with Cooldown.
        cb_lease.now_ms = cooldown_until;
        cb_lease.lease_id = "cb-probe-1".to_owned();
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        cb_lease.lease_id = "cb-probe-2".to_owned();
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Cooldown {
                until_ms: cooldown_until
            }
        );

        // Half-open probe fails -> breaker re-opens immediately.
        cb_fail.lease_id = "cb-probe-1".to_owned();
        cb_fail.now_ms = cooldown_until + 50;
        cb_fail.failure_threshold = 99;
        assert_eq!(
            store.record_outcome(&cb_fail).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: true,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        let second_until = cooldown_until + 5_050;

        // Second half-open probe succeeds -> breaker closes.
        cb_lease.now_ms = second_until;
        cb_lease.lease_id = "cb-probe-3".to_owned();
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        let cb_ok = OutcomeRequest {
            lease_id: "cb-probe-3".to_owned(),
            now_ms: second_until + 10,
            outcome: UpstreamOutcomeKind::Success,
            ..cb_fail.clone()
        };
        assert_eq!(
            store.record_outcome(&cb_ok).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        cb_lease.now_ms = second_until + 20;
        cb_lease.lease_id = "cb-after-close".to_owned();
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );

        // 4. Permanent auth error (401/403) disables key immediately and emits alert.
        let auth_err = OutcomeRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "auth-k1".to_owned(),
            lease_id: "auth-err-1".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: None,
            estimated_tokens: 0,
            actual_tokens: 0,
            outcome: UpstreamOutcomeKind::PermanentAuthError,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            store.record_outcome(&auth_err).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        let auth_lease = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "auth-k1".to_owned(),
            lease_id: "auth-after-disable".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: now_ms + 999_999,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: false,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 0,
        };
        assert_eq!(
            store.lease_and_reserve(&auth_lease).await?,
            LeaseOutcome::KeyDisabled
        );

        // 5. Large integers >= 10^14 (inside Lua 5.1 2^53-1 exact range) MUST NOT fail with
        // scientific notation ("1e+14") in HINCRBY/INCRBY/HSET on Redis 7.
        let large_cap = 500_000_000_000_000_u64;
        let large_reserve = 200_000_000_000_000_u64;
        let large_actual = 125_000_000_000_000_u64;
        let large_est_tokens = 100_000_000_000_000_u64;
        let large_act_tokens = 250_000_000_000_000_u64;
        let large_cooldown = 10_000_u64;

        let mut large_lease = LeaseRequest {
            tenant: tenant_large,
            provider_id: "openai".to_owned(),
            key_id: "large-k1".to_owned(),
            lease_id: "large-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: large_now_ms,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: large_est_tokens,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(large_cap),
            reserve_micro_usd: large_reserve,
        };
        assert_eq!(
            store.lease_and_reserve(&large_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: large_reserve,
            }
        );

        let large_outcome = OutcomeRequest {
            tenant: tenant_large,
            provider_id: "openai".to_owned(),
            key_id: "large-k1".to_owned(),
            lease_id: "large-1".to_owned(),
            now_ms: large_now_ms,
            reserved_micro_usd: large_reserve,
            actual_micro_usd: large_actual,
            budget_cap_micro_usd: Some(large_cap),
            estimated_tokens: large_est_tokens,
            actual_tokens: large_act_tokens,
            outcome: UpstreamOutcomeKind::TransientError,
            failure_threshold: 1,
            cooldown_ms: large_cooldown,
        };
        assert_eq!(
            store.record_outcome(&large_outcome).await?,
            OutcomeResult {
                refunded_micro_usd: large_reserve - large_actual,
                breaker_opened: true,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: large_actual,
            }
        );
        assert_eq!(
            store.budget_snapshot(tenant_large).await?,
            BudgetSnapshot {
                spent_micro_usd: large_actual,
                reserved_micro_usd: 0,
            }
        );
        large_lease.lease_id = "large-2".to_owned();
        assert_eq!(
            store.lease_and_reserve(&large_lease).await?,
            LeaseOutcome::Cooldown {
                until_ms: large_now_ms + large_cooldown,
            }
        );

        // 6. Negative numeric argument guard inside record_outcome.lua MUST return ERR_INVALID_ARG.
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let outcome_keys = OutcomeKeys::build(
                tenant_large,
                "openai",
                "large-k1",
                large_now_ms,
                "neg-arg-1",
            )?;
            let outcome_script = LuaScript::new(RECORD_OUTCOME_LUA);
            let prefix = tenant_large.prefix();
            let now_s = large_now_ms.to_string();
            let neg_res: redis::RedisResult<(i64, i64, i64, i64, i64, i64)> = outcome_script
                .invoke_async(
                    &mut conn,
                    &[
                        outcome_keys.budget.as_str(),
                        outcome_keys.state.as_str(),
                        outcome_keys.tpm.as_str(),
                        outcome_keys.budget_leases.as_str(),
                        outcome_keys.probe_leases.as_str(),
                        outcome_keys.settled.as_str(),
                        outcome_keys.budget_lease_exp.as_str(),
                        outcome_keys.probe_lease_exp.as_str(),
                    ],
                    &[
                        prefix.as_str(),
                        now_s.as_str(),
                        "-100",
                        "0",
                        "0",
                        "0",
                        "0",
                        "1",
                        "1000",
                        "neg-arg-1",
                        "0",
                    ],
                )
                .await;
            let neg_err = neg_res.expect_err("negative reserved_micro_usd MUST fail in Lua");
            assert!(
                neg_err.code() == Some("ERR_INVALID_ARG")
                    || neg_err.detail() == Some("ERR_INVALID_ARG"),
                "expected ERR_INVALID_ARG in record_outcome.lua, got {neg_err:?}"
            );
        }

        Ok(())
    }
    .await;

    delete_tenant_keys(client, tenant_lua).await?;
    delete_tenant_keys(client, tenant_large).await?;
    test_result
}

async fn assert_live_lease_lifecycle(
    client: &redis::Client,
    deadline: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = RedisQuotaStore::new(client.clone(), deadline);
    let t_idem = TenantNamespace::try_new([0xE5; 16])?;
    let t_release = TenantNamespace::try_new([0xE6; 16])?;
    let t_reap = TenantNamespace::try_new([0xE7; 16])?;
    let t_overcap = TenantNamespace::try_new([0xE8; 16])?;
    let t_stress = TenantNamespace::try_new([0xE9; 16])?;
    let now_ms = 1_770_000_000_000_u64;

    for t in [t_idem, t_release, t_reap, t_overcap, t_stress] {
        delete_tenant_keys(client, t).await?;
    }

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        // 1. Replay idempotency with concurrent second lease (proving reservation is NOT stolen!).
        let l1 = LeaseRequest {
            tenant: t_idem,
            provider_id: "openai".to_owned(),
            key_id: "idem-k1".to_owned(),
            lease_id: "idem-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 100,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(1_000),
            reserve_micro_usd: 600,
        };
        assert_eq!(
            store.lease_and_reserve(&l1).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 600
            }
        );

        let mut l2 = l1.clone();
        l2.lease_id = "idem-2".to_owned();
        l2.reserve_micro_usd = 400;
        assert_eq!(
            store.lease_and_reserve(&l2).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 400
            }
        );

        // Duplicate active lease_id guard in live Redis Lua!
        assert_eq!(
            store.lease_and_reserve(&l2).await,
            Err(QuotaStoreError::DuplicateLease)
        );

        let out1 = OutcomeRequest {
            tenant: t_idem,
            provider_id: "openai".to_owned(),
            key_id: "idem-k1".to_owned(),
            lease_id: "idem-1".to_owned(),
            now_ms,
            reserved_micro_usd: 600,
            actual_micro_usd: 250,
            budget_cap_micro_usd: Some(1_000),
            estimated_tokens: 100,
            actual_tokens: 100,
            outcome: UpstreamOutcomeKind::TransientError,
            failure_threshold: 2,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            store.record_outcome(&out1).await?,
            OutcomeResult {
                refunded_micro_usd: 350,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        // Replay MUST be a complete no-op on state while preserving refunded_micro_usd & flags!
        assert_eq!(
            store.record_outcome(&out1).await?,
            OutcomeResult {
                refunded_micro_usd: 350,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: true,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 250,
            }
        );
        assert_eq!(
            store.budget_snapshot(t_idem).await?,
            BudgetSnapshot {
                spent_micro_usd: 250,
                reserved_micro_usd: 400,
            }
        );

        // Reusing an already-settled lease_id after record_outcome MUST return DuplicateLease!
        assert_eq!(
            store.lease_and_reserve(&l1).await,
            Err(QuotaStoreError::DuplicateLease)
        );

        // 2. release_lease freeing budget + half-open probe WITHOUT tripping breaker.
        let trip = OutcomeRequest {
            tenant: t_release,
            provider_id: "anthropic".to_owned(),
            key_id: "rel-k1".to_owned(),
            lease_id: "rel-trip".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: None,
            estimated_tokens: 0,
            actual_tokens: 0,
            outcome: UpstreamOutcomeKind::TransientError,
            failure_threshold: 1,
            cooldown_ms: 5_000,
        };
        assert!(store.record_outcome(&trip).await?.breaker_opened);
        let probe_t = now_ms + 5_000;

        let mut probe_lease = LeaseRequest {
            tenant: t_release,
            provider_id: "anthropic".to_owned(),
            key_id: "rel-k1".to_owned(),
            lease_id: "rel-probe-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: probe_t,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(1_000),
            reserve_micro_usd: 500,
        };
        assert_eq!(
            store.lease_and_reserve(&probe_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 500
            }
        );
        let mut second_probe = probe_lease.clone();
        second_probe.lease_id = "rel-probe-2".to_owned();
        assert_eq!(
            store.lease_and_reserve(&second_probe).await?,
            LeaseOutcome::Cooldown { until_ms: probe_t }
        );

        let rel_req = ReleaseRequest {
            tenant: t_release,
            provider_id: "anthropic".to_owned(),
            key_id: "rel-k1".to_owned(),
            lease_id: "rel-probe-1".to_owned(),
        };
        assert_eq!(
            store.release_lease(&rel_req).await?,
            ReleaseResult {
                released_micro_usd: 500,
                released_probe: true,
                already_settled: false,
            }
        );
        assert_eq!(
            store.release_lease(&rel_req).await?,
            ReleaseResult {
                released_micro_usd: 0,
                released_probe: false,
                already_settled: true,
            }
        );
        // Late record_outcome after release_lease ("R" marker) returns zeros + already_settled.
        let late_after_release = OutcomeRequest {
            tenant: t_release,
            provider_id: "anthropic".to_owned(),
            key_id: "rel-k1".to_owned(),
            lease_id: "rel-probe-1".to_owned(),
            now_ms: probe_t + 1,
            reserved_micro_usd: 500,
            actual_micro_usd: 400,
            budget_cap_micro_usd: Some(1_000),
            estimated_tokens: 10,
            actual_tokens: 10,
            outcome: UpstreamOutcomeKind::PermanentAuthError,
            failure_threshold: 1,
            cooldown_ms: 5_000,
        };
        assert_eq!(
            store.record_outcome(&late_after_release).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: true,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 0,
            }
        );
        assert_eq!(
            store.budget_snapshot(t_release).await?,
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 0,
            }
        );
        // Reusing an already-released lease_id after release_lease MUST return DuplicateLease!
        assert_eq!(
            store.lease_and_reserve(&probe_lease).await,
            Err(QuotaStoreError::DuplicateLease)
        );
        // Immediately acquire replacement half-open probe cleanly!
        assert_eq!(
            store.lease_and_reserve(&second_probe).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 500
            }
        );

        // Verify ALL THREE Lua scripts are cached in Redis 7 under computed EVALSHA digests!
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let exists: Vec<u8> = redis::cmd("SCRIPT")
                .arg("EXISTS")
                .arg(store.lease_script_sha1())
                .arg(store.outcome_script_sha1())
                .arg(store.release_script_sha1())
                .query_async(&mut conn)
                .await?;
            assert_eq!(
                exists,
                vec![1, 1, 1],
                "expected all 3 Lua scripts cached in Redis 7 under computed EVALSHA digests"
            );
        }

        // 3. TTL lazy reaping for both cross-key budget reservations and half-open probes.
        let orphan_paid = LeaseRequest {
            tenant: t_reap,
            provider_id: "openai".to_owned(),
            key_id: "reap-a".to_owned(),
            lease_id: "orphan-paid-1".to_owned(),
            lease_ttl_ms: 1_000,
            now_ms,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(1_000),
            reserve_micro_usd: 800,
        };
        assert_eq!(
            store.lease_and_reserve(&orphan_paid).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 800
            }
        );

        let mut key_b = LeaseRequest {
            key_id: "reap-b".to_owned(),
            lease_id: "reap-b-early".to_owned(),
            now_ms: now_ms + 500,
            reserve_micro_usd: 300,
            ..orphan_paid.clone()
        };
        assert_eq!(
            store.lease_and_reserve(&key_b).await?,
            LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 800
            }
        );

        key_b.lease_id = "reap-b-after".to_owned();
        key_b.now_ms = now_ms + 1_000;
        key_b.reserve_micro_usd = 900;
        assert_eq!(
            store.lease_and_reserve(&key_b).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 900
            }
        );
        assert_eq!(
            store.budget_snapshot(t_reap).await?,
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 900,
            }
        );

        // Half-open probe lazy TTL reaping on key reap-c.
        let trip_c = OutcomeRequest {
            tenant: t_reap,
            provider_id: "openai".to_owned(),
            key_id: "reap-c".to_owned(),
            lease_id: "trip-c".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: None,
            estimated_tokens: 0,
            actual_tokens: 0,
            outcome: UpstreamOutcomeKind::TransientError,
            failure_threshold: 1,
            cooldown_ms: 2_000,
        };
        assert!(store.record_outcome(&trip_c).await?.breaker_opened);
        let probe_c1 = LeaseRequest {
            tenant: t_reap,
            provider_id: "openai".to_owned(),
            key_id: "reap-c".to_owned(),
            lease_id: "orphan-probe-c1".to_owned(),
            lease_ttl_ms: 1_500,
            now_ms: now_ms + 2_000,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: false,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 0,
        };
        assert_eq!(
            store.lease_and_reserve(&probe_c1).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        let mut probe_c2 = probe_c1.clone();
        probe_c2.lease_id = "probe-c2-early".to_owned();
        probe_c2.now_ms = now_ms + 3_000;
        assert_eq!(
            store.lease_and_reserve(&probe_c2).await?,
            LeaseOutcome::Cooldown {
                until_ms: now_ms + 2_000
            }
        );
        probe_c2.lease_id = "probe-c2-after".to_owned();
        probe_c2.now_ms = now_ms + 3_500;
        assert_eq!(
            store.lease_and_reserve(&probe_c2).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );

        // 4. actual > reserved exceeding budget_cap returns budget_cap_exceeded = true & blocks next paid lease.
        let over_lease = LeaseRequest {
            tenant: t_overcap,
            provider_id: "openai".to_owned(),
            key_id: "over-k1".to_owned(),
            lease_id: "over-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 50,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(1_000),
            reserve_micro_usd: 400,
        };
        assert_eq!(
            store.lease_and_reserve(&over_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 400
            }
        );
        let over_out = OutcomeRequest {
            tenant: t_overcap,
            provider_id: "openai".to_owned(),
            key_id: "over-k1".to_owned(),
            lease_id: "over-1".to_owned(),
            now_ms,
            reserved_micro_usd: 400,
            actual_micro_usd: 1_300,
            budget_cap_micro_usd: Some(1_000),
            estimated_tokens: 50,
            actual_tokens: 50,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            store.record_outcome(&over_out).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: true,
                new_spent_micro_usd: 1_300,
            }
        );
        // Replaying over-cap outcome against live Redis 7 preserves budget_cap_exceeded & new_spent!
        assert_eq!(
            store.record_outcome(&over_out).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: true,
                budget_cap_exceeded: true,
                new_spent_micro_usd: 1_300,
            }
        );
        // Replaying PermanentAuthError outcome against live Redis 7 preserves key_disabled_alert!
        let auth_replay = OutcomeRequest {
            tenant: t_overcap,
            provider_id: "openai".to_owned(),
            key_id: "over-auth-k2".to_owned(),
            lease_id: "over-auth-1".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: Some(1_000),
            estimated_tokens: 10,
            actual_tokens: 10,
            outcome: UpstreamOutcomeKind::PermanentAuthError,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            store.record_outcome(&auth_replay).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 1_300,
            }
        );
        assert_eq!(
            store.record_outcome(&auth_replay).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: true,
                already_settled: true,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 1_300,
            }
        );
        let mut over_next = over_lease.clone();
        over_next.lease_id = "over-2".to_owned();
        over_next.reserve_micro_usd = 1;
        assert_eq!(
            store.lease_and_reserve(&over_next).await?,
            LeaseOutcome::BudgetExceeded {
                committed_micro_usd: 1_300
            }
        );

        // Subsequent Tier 1 Free / zero-actual call MUST NOT spam budget_cap_exceeded!
        let free_after_overcap = OutcomeRequest {
            tenant: t_overcap,
            provider_id: "groq".to_owned(),
            key_id: "free-k1".to_owned(),
            lease_id: "over-free-after".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
            budget_cap_micro_usd: Some(1_000),
            estimated_tokens: 50,
            actual_tokens: 50,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        assert_eq!(
            store.record_outcome(&free_after_overcap).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 1_300,
            }
        );

        // 5. 1,000-active-lease ZSET O(log N) bounded reaping stress check on live Redis 7.
        let mut stress_active = LeaseRequest {
            tenant: t_stress,
            provider_id: "openai".to_owned(),
            key_id: "stress-k1".to_owned(),
            lease_id: String::new(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: None,
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 10,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(100_000),
            reserve_micro_usd: 10,
        };
        for idx in 0..1_000 {
            stress_active.lease_id = format!("stress-active-{idx}");
            assert_eq!(
                store.lease_and_reserve(&stress_active).await?,
                LeaseOutcome::Leased {
                    reserved_micro_usd: 10
                }
            );
        }
        let mut stress_short = stress_active.clone();
        stress_short.lease_ttl_ms = 1_000;
        stress_short.reserve_micro_usd = 100;
        for idx in 0..40 {
            stress_short.lease_id = format!("stress-short-{idx}");
            assert_eq!(
                store.lease_and_reserve(&stress_short).await?,
                LeaseOutcome::Leased {
                    reserved_micro_usd: 100
                }
            );
        }
        assert_eq!(
            store.budget_snapshot(t_stress).await?,
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 14_000,
            }
        );

        // Trigger bounded ZSET reaping at now_ms + 1_000: 1st call reaps 32, 2nd reaps 8, leaving 1,000 active!
        let mut trigger = LeaseRequest {
            tenant: t_stress,
            provider_id: "groq".to_owned(),
            key_id: "stress-free".to_owned(),
            lease_id: "stress-reap-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms: now_ms + 1_000,
            rpm_limit: None,
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 1,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: false,
            budget_cap_micro_usd: None,
            reserve_micro_usd: 0,
        };
        assert_eq!(
            store.lease_and_reserve(&trigger).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        assert_eq!(
            store.budget_snapshot(t_stress).await?,
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 14_000 - (MAX_REAP_PER_CALL as u64) * 100,
            }
        );
        trigger.lease_id = "stress-reap-2".to_owned();
        assert_eq!(
            store.lease_and_reserve(&trigger).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        assert_eq!(
            store.budget_snapshot(t_stress).await?,
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 10_000,
            }
        );

        // Verify Redis ZSET cardinality matches HLEN (exactly 1,000 active leases remaining).
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let exp_key = t_stress.key("budget_lease_exp")?;
            let hash_key = t_stress.key("budget_leases")?;
            let zcard: usize = redis::cmd("ZCARD")
                .arg(&exp_key)
                .query_async(&mut conn)
                .await?;
            let hlen: usize = redis::cmd("HLEN")
                .arg(&hash_key)
                .query_async(&mut conn)
                .await?;
            assert_eq!(zcard, 1_000);
            assert_eq!(hlen, 1_000);
        }

        // Keep probe_lease mutable warning-free by testing one final non-reused assertion.
        probe_lease.lease_id = "rel-probe-3".to_owned();
        assert_eq!(
            store.lease_and_reserve(&probe_lease).await?,
            LeaseOutcome::Cooldown { until_ms: probe_t }
        );

        Ok(())
    }
    .await;

    for t in [t_idem, t_release, t_reap, t_overcap, t_stress] {
        delete_tenant_keys(client, t).await?;
    }
    test_result
}

async fn assert_record_outcome_prevalidation(
    client: &redis::Client,
    deadline: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = RedisQuotaStore::new(client.clone(), deadline);
    let tenant_corrupt = TenantNamespace::try_new([0xEA; 16])?;
    let tenant_overflow = TenantNamespace::try_new([0xEB; 16])?;
    let now_ms = 1_780_000_000_000_u64;

    delete_tenant_keys(client, tenant_corrupt).await?;
    delete_tenant_keys(client, tenant_overflow).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        // 1. Acquire a valid paid lease (reserved = 1_000, spent = 0).
        let lease_req = LeaseRequest {
            tenant: tenant_corrupt,
            provider_id: "openai".to_owned(),
            key_id: "corrupt-k1".to_owned(),
            lease_id: "corrupt-lease-1".to_owned(),
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            now_ms,
            rpm_limit: Some(100),
            tpm_limit: None,
            rpd_limit: None,
            estimated_tokens: 100,
            preemptive_pct: DEFAULT_PREEMPTIVE_PCT,
            half_open_probes: 1,
            is_paid: true,
            budget_cap_micro_usd: Some(5_000),
            reserve_micro_usd: 1_000,
        };
        assert_eq!(
            store.lease_and_reserve(&lease_req).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 1_000
            }
        );

        let outcome_req = OutcomeRequest {
            tenant: tenant_corrupt,
            provider_id: "openai".to_owned(),
            key_id: "corrupt-k1".to_owned(),
            lease_id: "corrupt-lease-1".to_owned(),
            now_ms,
            reserved_micro_usd: 1_000,
            actual_micro_usd: 400,
            budget_cap_micro_usd: Some(5_000),
            estimated_tokens: 100,
            actual_tokens: 100,
            outcome: UpstreamOutcomeKind::Success,
            failure_threshold: 3,
            cooldown_ms: 10_000,
        };
        let outcome_keys = OutcomeKeys::build(
            tenant_corrupt,
            "openai",
            "corrupt-k1",
            now_ms,
            "corrupt-lease-1",
        )?;

        // Intentionally corrupt KEYS[2] (key state) with a Redis LIST!
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let _: usize = redis::cmd("DEL")
                .arg(&outcome_keys.state)
                .query_async(&mut conn)
                .await?;
            let _: usize = redis::cmd("RPUSH")
                .arg(&outcome_keys.state)
                .arg("wrong-type-entry")
                .query_async(&mut conn)
                .await?;

            // Direct Lua invocation MUST return ERR_CORRUPT_KEY_TYPE BEFORE any mutation.
            let script = LuaScript::new(RECORD_OUTCOME_LUA);
            let prefix = tenant_corrupt.prefix();
            let now_s = now_ms.to_string();
            let raw_err = script
                .invoke_async::<(i64, i64, i64, i64, i64, i64)>(
                    &mut conn,
                    &[
                        outcome_keys.budget.as_str(),
                        outcome_keys.state.as_str(),
                        outcome_keys.tpm.as_str(),
                        outcome_keys.budget_leases.as_str(),
                        outcome_keys.probe_leases.as_str(),
                        outcome_keys.settled.as_str(),
                        outcome_keys.budget_lease_exp.as_str(),
                        outcome_keys.probe_lease_exp.as_str(),
                    ],
                    &[
                        prefix.as_str(),
                        now_s.as_str(),
                        "1000",
                        "400",
                        "100",
                        "100",
                        "0",
                        "3",
                        "10000",
                        "corrupt-lease-1",
                        "5000",
                    ],
                )
                .await
                .expect_err("corrupted KEYS[2] LIST MUST fail in record_outcome.lua");
            assert!(
                raw_err.code() == Some("ERR_CORRUPT_KEY_TYPE")
                    || raw_err.detail() == Some("ERR_CORRUPT_KEY_TYPE"),
                "expected ERR_CORRUPT_KEY_TYPE, got {raw_err:?}"
            );
        }

        // Store-level record_outcome MUST also fail cleanly AND leave spent/reserved untouched!
        assert_eq!(
            store.record_outcome(&outcome_req).await,
            Err(QuotaStoreError::ProtocolError)
        );
        assert_eq!(
            store.budget_snapshot(tenant_corrupt).await?,
            BudgetSnapshot {
                spent_micro_usd: 0,
                reserved_micro_usd: 1_000,
            }
        );

        // Repair KEYS[2] and retry record_outcome: charges 400 once, refunds 600, zero double-charge!
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let _: usize = redis::cmd("DEL")
                .arg(&outcome_keys.state)
                .query_async(&mut conn)
                .await?;
        }
        assert_eq!(
            store.record_outcome(&outcome_req).await?,
            OutcomeResult {
                refunded_micro_usd: 600,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: false,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 400,
            }
        );
        assert_eq!(
            store.budget_snapshot(tenant_corrupt).await?,
            BudgetSnapshot {
                spent_micro_usd: 400,
                reserved_micro_usd: 0,
            }
        );
        // Replay MUST be an idempotent no-op with zero double-charge!
        assert_eq!(
            store.record_outcome(&outcome_req).await?,
            OutcomeResult {
                refunded_micro_usd: 600,
                breaker_opened: false,
                key_disabled_alert: false,
                already_settled: true,
                budget_cap_exceeded: false,
                new_spent_micro_usd: 400,
            }
        );
        assert_eq!(
            store.budget_snapshot(tenant_corrupt).await?,
            BudgetSnapshot {
                spent_micro_usd: 400,
                reserved_micro_usd: 0,
            }
        );

        // 2. Pre-check spent_micro_usd + actual_micro_usd <= MAX_LUA_SAFE_INT before any write!
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let budget_key = tenant_overflow.key("budget")?;
            let near_max = MAX_LUA_SAFE_INT - 500;
            let _: usize = redis::cmd("HSET")
                .arg(&budget_key)
                .arg("spent_micro_usd")
                .arg(near_max.to_string())
                .query_async(&mut conn)
                .await?;

            let ov_lease = LeaseRequest {
                tenant: tenant_overflow,
                provider_id: "openai".to_owned(),
                key_id: "ov-k1".to_owned(),
                lease_id: "ov-lease-1".to_owned(),
                lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
                now_ms,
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
                store.lease_and_reserve(&ov_lease).await?,
                LeaseOutcome::Leased {
                    reserved_micro_usd: 500
                }
            );

            // Actual cost 501 pushes spent to MAX_LUA_SAFE_INT + 1 -> MUST fail BEFORE releasing reservation!
            let ov_out = OutcomeRequest {
                tenant: tenant_overflow,
                provider_id: "openai".to_owned(),
                key_id: "ov-k1".to_owned(),
                lease_id: "ov-lease-1".to_owned(),
                now_ms,
                reserved_micro_usd: 500,
                actual_micro_usd: 501,
                budget_cap_micro_usd: Some(MAX_LUA_SAFE_INT),
                estimated_tokens: 10,
                actual_tokens: 10,
                outcome: UpstreamOutcomeKind::Success,
                failure_threshold: 3,
                cooldown_ms: 10_000,
            };
            assert_eq!(
                store.record_outcome(&ov_out).await,
                Err(QuotaStoreError::ProtocolError)
            );
            assert_eq!(
                store.budget_snapshot(tenant_overflow).await?,
                BudgetSnapshot {
                    spent_micro_usd: near_max,
                    reserved_micro_usd: 500,
                }
            );
        }

        Ok(())
    }
    .await;

    delete_tenant_keys(client, tenant_corrupt).await?;
    delete_tenant_keys(client, tenant_overflow).await?;
    test_result
}
