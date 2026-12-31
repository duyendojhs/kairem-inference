//! Redis hot-state keys and a bounded, reconnecting health probe.

use redis::Client;
use std::time::Duration;
use tokio::time::timeout;

/// Construct only after authenticating the tenant at the gateway.
pub struct TenantNamespace(u128);

impl TenantNamespace {
    pub fn new(tenant_id: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(tenant_id))
    }

    pub fn key(&self, resource: &str) -> String {
        // A single tenant's Lua keys must share one Redis Cluster hash slot.
        format!("kairem:v1:{{{:032x}}}:{resource}", self.0)
    }
}

/// Use a fresh connection per health probe so a restart clears stale state.
/// The deadline includes connection setup, authentication and PING.
pub async fn ready(client: &Client, deadline: Duration) -> bool {
    let probe = async {
        let mut connection = client.get_multiplexed_async_connection().await?;
        redis::cmd("PING")
            .query_async::<String>(&mut connection)
            .await
    };
    matches!(timeout(deadline, probe).await, Ok(Ok(reply)) if reply == "PONG")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn shared_resource_is_scoped_to_the_verified_tenant() {
        let first = TenantNamespace::new(1_u128.to_be_bytes());
        let second = TenantNamespace::new(2_u128.to_be_bytes());
        assert_eq!(
            first.key("quota"),
            "kairem:v1:{00000000000000000000000000000001}:quota"
        );
        assert_ne!(first.key("quota"), second.key("quota"));
        assert_ne!(first.key("{}:quota"), second.key("{}:quota"));
    }

    #[tokio::test]
    async fn stalled_or_unavailable_service_fails_readiness() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = Client::open(format!("redis://{}/", listener.local_addr().unwrap())).unwrap();
        assert!(!ready(&client, Duration::from_millis(50)).await);
        drop(listener);
        assert!(!ready(&client, Duration::from_secs(1)).await);
    }
}
