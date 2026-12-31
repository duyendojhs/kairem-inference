//! Redis hot-state keys and a bounded, reconnecting health probe.

use redis::{Client, ConnectionAddr, IntoConnectionInfo, RedisConnectionInfo, RedisResult};
use std::fmt;
use std::time::Duration;
use tokio::time::timeout;

const MAX_RESOURCE_LEN: usize = 128;

/// Validation error for tenant-scoped Redis keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    NilTenantId,
    EmptyResource,
    ResourceTooLong,
    InvalidResourceCharacter,
    InvalidResourceDelimiter,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NilTenantId => "tenant ID must not be nil",
            Self::EmptyResource => "resource name must not be empty",
            Self::ResourceTooLong => "resource name exceeds 128 bytes",
            Self::InvalidResourceCharacter => "resource name contains disallowed characters",
            Self::InvalidResourceDelimiter => "resource name has invalid ':' delimiter",
        };
        f.write_str(message)
    }
}

impl std::error::Error for KeyError {}

/// Construct only after authenticating the tenant at the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantNamespace(u128);

impl TenantNamespace {
    pub fn try_new(tenant_id: [u8; 16]) -> Result<Self, KeyError> {
        let raw = u128::from_be_bytes(tenant_id);
        if raw == 0 {
            return Err(KeyError::NilTenantId);
        }
        Ok(Self(raw))
    }

    pub fn key(&self, resource: &str) -> Result<String, KeyError> {
        validate_resource(resource)?;
        // A single tenant's Lua keys must share one Redis Cluster hash slot.
        Ok(format!("kairem:v1:{{{:032x}}}:{resource}", self.0))
    }
}

fn is_allowed_resource_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':')
}

fn validate_resource(resource: &str) -> Result<(), KeyError> {
    if resource.is_empty() {
        return Err(KeyError::EmptyResource);
    }
    if resource.len() > MAX_RESOURCE_LEN {
        return Err(KeyError::ResourceTooLong);
    }
    if !resource.bytes().all(is_allowed_resource_byte) {
        return Err(KeyError::InvalidResourceCharacter);
    }
    if resource.starts_with(':') || resource.ends_with(':') || resource.contains("::") {
        return Err(KeyError::InvalidResourceDelimiter);
    }
    Ok(())
}

/// Redacted Redis password wrapper that zeroes its byte buffer on drop.
pub struct RedisPassword(Vec<u8>);

impl RedisPassword {
    pub fn new(password: impl Into<String>) -> Self {
        Self(password.into().into_bytes())
    }

    fn expose(&self) -> &str {
        // `Self::new` only accepts valid UTF-8 `String` values.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Debug for RedisPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl fmt::Display for RedisPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Drop for RedisPassword {
    fn drop(&mut self) {
        self.0.fill(0);
        let _ = std::hint::black_box(self.0.as_slice());
        self.0.clear();
    }
}

/// Build a Redis client from structured TCP parameters without URL interpolation.
pub fn client_for_tcp(
    host: impl Into<String>,
    port: u16,
    password: Option<&RedisPassword>,
) -> RedisResult<Client> {
    let mut settings = RedisConnectionInfo::default();
    if let Some(password) = password {
        settings = settings.set_password(password.expose());
    }
    let info = ConnectionAddr::Tcp(host.into(), port)
        .into_connection_info()?
        .set_redis_settings(settings);
    Client::open(info)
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

    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::thread;
    use tokio::net::TcpListener;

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

    fn spawn_mock_redis(
        handler: impl Fn(&[String]) -> &'static [u8] + Send + 'static,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let Ok(reader_stream) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(reader_stream);
            while let Some(args) = read_resp_command(&mut reader) {
                let is_ping = matches!(args.first(), Some(cmd) if cmd.eq_ignore_ascii_case("PING"));
                let reply = handler(&args);
                if stream.write_all(reply).is_err() || stream.flush().is_err() {
                    break;
                }
                if is_ping {
                    break;
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn shared_resource_is_scoped_to_the_verified_tenant() {
        let first = TenantNamespace::try_new(1_u128.to_be_bytes()).unwrap();
        let second = TenantNamespace::try_new(2_u128.to_be_bytes()).unwrap();
        assert_eq!(
            first.key("quota").unwrap(),
            "kairem:v1:{00000000000000000000000000000001}:quota"
        );
        assert_eq!(
            first.key("pool:key-1_a.b").unwrap(),
            "kairem:v1:{00000000000000000000000000000001}:pool:key-1_a.b"
        );
        assert_ne!(first.key("quota").unwrap(), second.key("quota").unwrap());
        assert!(first.key(&"a".repeat(MAX_RESOURCE_LEN)).is_ok());
    }

    #[test]
    fn rejects_nil_tenant_id() {
        assert_eq!(
            TenantNamespace::try_new([0; 16]),
            Err(KeyError::NilTenantId)
        );
    }

    #[test]
    fn rejects_invalid_resource_names() {
        let tenant = TenantNamespace::try_new([1; 16]).unwrap();
        assert_eq!(tenant.key(""), Err(KeyError::EmptyResource));
        let too_long = "a".repeat(MAX_RESOURCE_LEN + 1);
        assert_eq!(tenant.key(&too_long), Err(KeyError::ResourceTooLong));

        for invalid in ["{}:quota", "a\r\nb", "a\0b", "a b"] {
            assert_eq!(tenant.key(invalid), Err(KeyError::InvalidResourceCharacter));
        }
        for invalid in ["quota*", "quota?", "[a]", "a\\b"] {
            assert_eq!(tenant.key(invalid), Err(KeyError::InvalidResourceCharacter));
        }
        for invalid in [":quota", "quota:", ":", "a::b"] {
            assert_eq!(tenant.key(invalid), Err(KeyError::InvalidResourceDelimiter));
        }
    }

    #[test]
    fn redis_password_is_redacted_in_debug_and_display() {
        let password = RedisPassword::new("super-secret@:/?#%");
        assert_eq!(format!("{password:?}"), "[redacted]");
        assert_eq!(format!("{password}"), "[redacted]");
    }

    #[tokio::test]
    async fn stalled_or_unavailable_service_fails_readiness() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = client_for_tcp("127.0.0.1", port, None).unwrap();
        assert!(!ready(&client, Duration::from_millis(50)).await);
        drop(listener);
        assert!(!ready(&client, Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn noauth_reply_fails_readiness() {
        let (port, handle) = spawn_mock_redis(|_| b"-NOAUTH Authentication required.\r\n");
        let client = client_for_tcp("127.0.0.1", port, None).unwrap();
        assert!(!ready(&client, Duration::from_secs(1)).await);
        tokio::task::yield_now().await;
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn non_pong_reply_fails_readiness() {
        let (port, handle) = spawn_mock_redis(|_| b"+OK\r\n");
        let client = client_for_tcp("127.0.0.1", port, None).unwrap();
        assert!(!ready(&client, Duration::from_secs(1)).await);
        tokio::task::yield_now().await;
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn special_character_password_authenticates_without_url_parsing() {
        let expected = "p@ss:w/o?r#d%";
        let (port, handle) = spawn_mock_redis(move |args| {
            let cmd = args.first().map_or("", String::as_str);
            if cmd.eq_ignore_ascii_case("AUTH") {
                if args.last().map(String::as_str) == Some(expected) {
                    b"+OK\r\n"
                } else {
                    b"-WRONGPASS invalid password\r\n"
                }
            } else if cmd.eq_ignore_ascii_case("PING") {
                b"+PONG\r\n"
            } else {
                b"+OK\r\n"
            }
        });
        let password = RedisPassword::new(expected);
        let client = client_for_tcp("127.0.0.1", port, Some(&password)).unwrap();
        assert!(ready(&client, Duration::from_secs(1)).await);
        tokio::task::yield_now().await;
        handle.join().unwrap();
    }
}
