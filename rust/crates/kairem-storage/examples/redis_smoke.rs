//! Run against an isolated, password-protected Redis 7 instance.

use kairem_storage::redis::{RedisPassword, TenantNamespace, client_for_tcp, ready};
use redis::AsyncCommands;
use std::process::Command;
use std::time::{Duration, Instant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("TEST_REDIS_PORT")?.parse()?;
    let password = RedisPassword::new(std::env::var("TEST_REDIS_PASSWORD")?);
    let deadline = Duration::from_secs(2);

    let unauthenticated = client_for_tcp("127.0.0.1", port, None)?;
    assert!(!ready(&unauthenticated, deadline).await);

    let client = client_for_tcp("127.0.0.1", port, Some(&password))?;
    assert!(ready(&client, deadline).await);

    let first = TenantNamespace::try_new([1; 16])?.key("quota")?;
    let second = TenantNamespace::try_new([2; 16])?.key("quota")?;
    assert_tenant_roundtrip(&client, &first, &second, 25, 40).await?;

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
    }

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
