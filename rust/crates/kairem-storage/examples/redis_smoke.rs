//! Run against an isolated, password-protected Redis 7 instance.
use kairem_storage::redis::{TenantNamespace, ready};
use redis::{AsyncCommands, Client};
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() -> redis::RedisResult<()> {
    let port: u16 = std::env::var("TEST_REDIS_PORT").unwrap().parse().unwrap();
    let password = std::env::var("TEST_REDIS_PASSWORD").unwrap();
    let deadline = Duration::from_secs(2);
    let unauthenticated = Client::open(format!("redis://127.0.0.1:{port}/"))?;
    assert!(!ready(&unauthenticated, deadline).await);

    let client = Client::open(format!("redis://:{password}@127.0.0.1:{port}/"))?;
    assert!(ready(&client, deadline).await);
    let mut connection = client.get_multiplexed_async_connection().await?;
    let first = TenantNamespace::new([1; 16]).key("quota");
    let second = TenantNamespace::new([2; 16]).key("quota");
    let _: () = connection.set(&first, 25).await?;
    let _: () = connection.set(&second, 40).await?;
    assert_eq!(connection.get::<_, u32>(&first).await?, 25);
    assert_eq!(connection.get::<_, u32>(&second).await?, 40);
    Ok(())
}
