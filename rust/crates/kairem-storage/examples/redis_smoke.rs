//! Run against an isolated, password-protected Redis 7 instance.

use kairem_storage::lua::{
    BudgetSnapshot, DEFAULT_PREEMPTIVE_PCT, LEASE_AND_RESERVE_LUA, LeaseKeys, LeaseOutcome,
    LeaseRequest, LuaScript, OutcomeKeys, OutcomeRequest, OutcomeResult, QuotaStore,
    QuotaStoreError, RECORD_OUTCOME_LUA, RedisQuotaStore, UpstreamOutcomeKind,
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

    // Verify live EVALSHA two-phase lease_and_reserve + record_outcome behavior (ADR-006, I-09, I-17).
    assert_live_lua_two_phase(&client, deadline).await?;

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

    println!("redis_smoke: all connectivity, Redis 7 ACL I-03, and EVALSHA Lua checks passed.");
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

async fn delete_keys(client: &redis::Client, keys: &[String]) -> redis::RedisResult<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut conn = client.get_multiplexed_async_connection().await?;
    let _: usize = redis::cmd("DEL").arg(keys).query_async(&mut conn).await?;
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

    let keys_a = LeaseKeys::build(tenant_a, "openai", "acl-key", now_ms)?;
    let keys_b = LeaseKeys::build(tenant_b, "openai", "acl-key", now_ms)?;
    let probe_a = tenant_a.key("acl_probe")?;
    let probe_b = tenant_b.key("acl_probe")?;

    let cleanup_list = vec![
        keys_a.budget.clone(),
        keys_a.state.clone(),
        keys_a.rpm.clone(),
        keys_a.tpm.clone(),
        keys_a.rpd.clone(),
        keys_b.budget.clone(),
        keys_b.state.clone(),
        keys_b.rpm.clone(),
        keys_b.tpm.clone(),
        keys_b.rpd.clone(),
        probe_a.clone(),
        probe_b.clone(),
    ];
    delete_keys(admin_client, &cleanup_list).await?;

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
            .arg("+get")
            .arg("+set")
            .arg("+hmget")
            .arg("+hget")
            .arg("+hset")
            .arg("+hincrby")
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
            now_ms,
            reserved_micro_usd: 1_000,
            actual_micro_usd: 400,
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
        assert_eq!(
            tenant_a_store.lease_and_reserve(&req_b).await,
            Err(QuotaStoreError::PermissionDenied)
        );
        let mut outcome_b = outcome_a.clone();
        outcome_b.tenant = tenant_b;
        assert_eq!(
            tenant_a_store.record_outcome(&outcome_b).await,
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
                    ],
                )
                .await;
            let lease_err = mixed_lease.expect_err("mixed-tenant lease MUST fail in Lua");
            assert!(
                lease_err.code() == Some("ERR_CROSS_TENANT_KEY")
                    || lease_err.detail() == Some("ERR_CROSS_TENANT_KEY"),
                "expected ERR_CROSS_TENANT_KEY in lease_and_reserve.lua, got {lease_err:?}"
            );

            let outcome_keys_a = OutcomeKeys::build(tenant_a, "openai", "acl-key", now_ms)?;
            let outcome_keys_b = OutcomeKeys::build(tenant_b, "openai", "acl-key", now_ms)?;
            let outcome_script = LuaScript::new(RECORD_OUTCOME_LUA);
            let mixed_outcome: redis::RedisResult<(i64, i64, i64)> = outcome_script
                .invoke_async(
                    &mut admin_conn,
                    &[
                        outcome_keys_a.budget.as_str(),
                        outcome_keys_a.state.as_str(),
                        outcome_keys_b.tpm.as_str(), // cross-tenant key injection!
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
                    ],
                )
                .await;
            let outcome_err = mixed_outcome.expect_err("mixed-tenant outcome MUST fail in Lua");
            assert!(
                outcome_err.code() == Some("ERR_CROSS_TENANT_KEY")
                    || outcome_err.detail() == Some("ERR_CROSS_TENANT_KEY"),
                "expected ERR_CROSS_TENANT_KEY in record_outcome.lua, got {outcome_err:?}"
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
    delete_keys(admin_client, &cleanup_list).await?;

    test_result
}

async fn assert_live_lua_two_phase(
    client: &redis::Client,
    deadline: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = RedisQuotaStore::new(client.clone(), deadline);
    let tenant_lua = TenantNamespace::try_new([0xC3; 16])?;
    let now_ms = 1_760_000_000_000_u64;

    let keys_preempt = LeaseKeys::build(tenant_lua, "modelscope", "free-k1", now_ms)?;
    let keys_budget = LeaseKeys::build(tenant_lua, "openai", "paid-k1", now_ms)?;
    let keys_breaker = LeaseKeys::build(tenant_lua, "anthropic", "cb-k1", now_ms)?;
    let keys_breaker_t2 = LeaseKeys::build(tenant_lua, "anthropic", "cb-k1", now_ms + 15_000)?;
    let keys_auth = LeaseKeys::build(tenant_lua, "openai", "auth-k1", now_ms)?;
    let tenant_large = TenantNamespace::try_new([0xD4; 16])?;
    let large_now_ms = 1_700_000_000_000_000_u64;
    let keys_large = LeaseKeys::build(tenant_large, "openai", "large-k1", large_now_ms)?;

    let cleanup_list = vec![
        keys_preempt.budget.clone(),
        keys_preempt.state.clone(),
        keys_preempt.rpm.clone(),
        keys_preempt.tpm.clone(),
        keys_preempt.rpd.clone(),
        keys_budget.state.clone(),
        keys_budget.rpm.clone(),
        keys_budget.tpm.clone(),
        keys_budget.rpd.clone(),
        keys_breaker.state.clone(),
        keys_breaker.rpm.clone(),
        keys_breaker.tpm.clone(),
        keys_breaker.rpd.clone(),
        keys_breaker_t2.rpm.clone(),
        keys_breaker_t2.tpm.clone(),
        keys_breaker_t2.rpd.clone(),
        keys_auth.state.clone(),
        keys_auth.rpm.clone(),
        keys_auth.tpm.clone(),
        keys_auth.rpd.clone(),
        keys_large.budget.clone(),
        keys_large.state.clone(),
        keys_large.rpm.clone(),
        keys_large.tpm.clone(),
        keys_large.rpd.clone(),
    ];
    delete_keys(client, &cleanup_list).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        // 1. 85% pre-emptive rotation on live Redis EVALSHA.
        let preempt_req = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "modelscope".to_owned(),
            key_id: "free-k1".to_owned(),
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
        for _ in 0..9 {
            assert_eq!(
                store.lease_and_reserve(&preempt_req).await?,
                LeaseOutcome::Leased {
                    reserved_micro_usd: 0
                }
            );
        }
        assert_eq!(
            store.lease_and_reserve(&preempt_req).await?,
            LeaseOutcome::Preempted85Pct
        );

        // 2. Fail-closed CapUnset, BudgetExceeded, and atomic reserve + partial refund reconciliation.
        let mut paid_req = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "paid-k1".to_owned(),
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
            now_ms,
            reserved_micro_usd: 700,
            actual_micro_usd: 250,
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
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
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
            }
        );
        cb_fail.now_ms = now_ms + 100;
        assert_eq!(
            store.record_outcome(&cb_fail).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: true,
                key_disabled_alert: false,
            }
        );
        let cooldown_until = now_ms + 5_100;

        let mut cb_lease = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "anthropic".to_owned(),
            key_id: "cb-k1".to_owned(),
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
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Cooldown {
                until_ms: cooldown_until
            }
        );

        // Half-open probe fails -> breaker re-opens immediately.
        cb_fail.now_ms = cooldown_until + 50;
        cb_fail.failure_threshold = 99;
        assert_eq!(
            store.record_outcome(&cb_fail).await?,
            OutcomeResult {
                refunded_micro_usd: 0,
                breaker_opened: true,
                key_disabled_alert: false,
            }
        );
        let second_until = cooldown_until + 5_050;

        // Second half-open probe succeeds -> breaker closes.
        cb_lease.now_ms = second_until;
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );
        let cb_ok = OutcomeRequest {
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
            }
        );
        cb_lease.now_ms = second_until + 20;
        assert_eq!(
            store.lease_and_reserve(&cb_lease).await?,
            LeaseOutcome::Leased {
                reserved_micro_usd: 0
            }
        );

        // Verify our EVALSHA SHA-1 matches Redis 7's script cache (1-RTT EVALSHA hot path).
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let exists: Vec<u8> = redis::cmd("SCRIPT")
                .arg("EXISTS")
                .arg(store.lease_script_sha1())
                .arg(store.outcome_script_sha1())
                .query_async(&mut conn)
                .await?;
            assert_eq!(
                exists,
                vec![1, 1],
                "expected both Lua scripts cached in Redis 7 under computed EVALSHA digests"
            );
        }

        // 4. Permanent auth error (401/403) disables key immediately and emits alert.
        let auth_err = OutcomeRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "auth-k1".to_owned(),
            now_ms,
            reserved_micro_usd: 0,
            actual_micro_usd: 0,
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
            }
        );
        let auth_lease = LeaseRequest {
            tenant: tenant_lua,
            provider_id: "openai".to_owned(),
            key_id: "auth-k1".to_owned(),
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

        let large_lease = LeaseRequest {
            tenant: tenant_large,
            provider_id: "openai".to_owned(),
            key_id: "large-k1".to_owned(),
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
            now_ms: large_now_ms,
            reserved_micro_usd: large_reserve,
            actual_micro_usd: large_actual,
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
            }
        );
        assert_eq!(
            store.budget_snapshot(tenant_large).await?,
            BudgetSnapshot {
                spent_micro_usd: large_actual,
                reserved_micro_usd: 0,
            }
        );
        assert_eq!(
            store.lease_and_reserve(&large_lease).await?,
            LeaseOutcome::Cooldown {
                until_ms: large_now_ms + large_cooldown,
            }
        );

        // 6. Negative numeric argument guard inside record_outcome.lua MUST return ERR_INVALID_ARG.
        {
            let mut conn = client.get_multiplexed_async_connection().await?;
            let outcome_keys =
                OutcomeKeys::build(tenant_large, "openai", "large-k1", large_now_ms)?;
            let outcome_script = LuaScript::new(RECORD_OUTCOME_LUA);
            let prefix = tenant_large.prefix();
            let now_s = large_now_ms.to_string();
            let neg_res: redis::RedisResult<(i64, i64, i64)> = outcome_script
                .invoke_async(
                    &mut conn,
                    &[
                        outcome_keys.budget.as_str(),
                        outcome_keys.state.as_str(),
                        outcome_keys.tpm.as_str(),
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

    delete_keys(client, &cleanup_list).await?;
    test_result
}
