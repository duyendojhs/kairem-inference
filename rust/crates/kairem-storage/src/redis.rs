//! Redis hot-state keys and a bounded, reconnecting health probe.

use redis::{Client, ConnectionAddr, IntoConnectionInfo, RedisConnectionInfo, RedisResult};
use std::fmt;
use std::time::Duration;
use tokio::time::timeout;
use zeroize::Zeroizing;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantNamespace(u128);

impl TenantNamespace {
    pub fn try_new(tenant_id: [u8; 16]) -> Result<Self, KeyError> {
        let raw = u128::from_be_bytes(tenant_id);
        if raw == 0 {
            return Err(KeyError::NilTenantId);
        }
        Ok(Self(raw))
    }

    /// Returns the raw big-endian 16-byte tenant UUID bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    /// Formats the tenant identifier as a canonical lowercase hyphenated UUID string.
    #[must_use]
    pub fn to_uuid_string(&self) -> String {
        let b = self.as_bytes();
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }

    /// Canonical tenant key prefix sharing a single Redis Cluster hash slot.
    #[must_use]
    pub fn prefix(&self) -> String {
        format!("kairem:v1:{{{:032x}}}:", self.0)
    }

    pub fn key(&self, resource: &str) -> Result<String, KeyError> {
        validate_resource(resource)?;
        // A single tenant's Lua keys must share one Redis Cluster hash slot.
        Ok(format!("{}{resource}", self.prefix()))
    }
}

fn is_allowed_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn is_allowed_resource_byte(byte: u8) -> bool {
    is_allowed_segment_byte(byte) || byte == b':'
}

/// Validates a single Redis key segment (such as `provider_id` or `key_id`).
///
/// Disallows `:`, glob metacharacters (`*`, `?`, `[`, `]`), whitespace, and control bytes
/// to prevent key-structure or ACL-pattern injection in Lua scripts.
pub fn validate_segment(segment: &str) -> Result<(), KeyError> {
    if segment.is_empty() {
        return Err(KeyError::EmptyResource);
    }
    if segment.len() > MAX_RESOURCE_LEN {
        return Err(KeyError::ResourceTooLong);
    }
    if segment.contains(':') {
        return Err(KeyError::InvalidResourceDelimiter);
    }
    if !segment.bytes().all(is_allowed_segment_byte) {
        return Err(KeyError::InvalidResourceCharacter);
    }
    Ok(())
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
pub struct RedisPassword(Zeroizing<String>);

impl RedisPassword {
    pub fn new(password: impl Into<String>) -> Self {
        Self(Zeroizing::new(password.into()))
    }

    fn expose(&self) -> &str {
        self.0.as_str()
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

/// Build a Redis client from structured TCP parameters without URL interpolation.
pub fn client_for_tcp(
    host: impl Into<String>,
    port: u16,
    password: Option<&RedisPassword>,
) -> RedisResult<Client> {
    client_for_tcp_with_user(host, port, None, password)
}

/// Build a Redis client with optional ACL username and password without URL interpolation.
pub fn client_for_tcp_with_user(
    host: impl Into<String>,
    port: u16,
    username: Option<&str>,
    password: Option<&RedisPassword>,
) -> RedisResult<Client> {
    let mut settings = RedisConnectionInfo::default();
    if let Some(username) = username {
        settings = settings.set_username(username);
    }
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

    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Instant;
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

    struct MockRedisServer {
        port: u16,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<usize>>,
    }

    impl MockRedisServer {
        fn spawn(handler: impl Fn(&[String]) -> &'static [u8] + Send + 'static) -> Self {
            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            if thread_stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
                                return 0;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return 0,
                    }
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
                let Ok(reader_stream) = stream.try_clone() else {
                    return 1;
                };
                let mut reader = BufReader::new(reader_stream);
                while let Some(args) = read_resp_command(&mut reader) {
                    let is_ping =
                        matches!(args.first(), Some(cmd) if cmd.eq_ignore_ascii_case("PING"));
                    let reply = handler(&args);
                    if stream.write_all(reply).is_err() || stream.flush().is_err() {
                        break;
                    }
                    if is_ping {
                        break;
                    }
                }
                1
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
    fn prefix_and_validate_segment_enforce_safe_key_segments() {
        let tenant = TenantNamespace::try_new(0x1a_u128.to_be_bytes()).unwrap();
        assert_eq!(
            tenant.prefix(),
            "kairem:v1:{0000000000000000000000000000001a}:"
        );
        assert_eq!(tenant.as_bytes(), 0x1a_u128.to_be_bytes());
        assert_eq!(
            tenant.to_uuid_string(),
            "00000000-0000-0000-0000-00000000001a"
        );
        assert!(validate_segment("openai").is_ok());
        assert!(validate_segment("key-1_a.b").is_ok());
        assert!(validate_segment(&"a".repeat(MAX_RESOURCE_LEN)).is_ok());

        assert_eq!(validate_segment(""), Err(KeyError::EmptyResource));
        assert_eq!(
            validate_segment(&"a".repeat(MAX_RESOURCE_LEN + 1)),
            Err(KeyError::ResourceTooLong)
        );
        for invalid in ["a:b", ":a", "a:", ":"] {
            assert_eq!(
                validate_segment(invalid),
                Err(KeyError::InvalidResourceDelimiter)
            );
        }
        for invalid in ["a*", "a?", "a b", "a\nb", "a\0b", "{a}", "a\\b", "a/b"] {
            assert_eq!(
                validate_segment(invalid),
                Err(KeyError::InvalidResourceCharacter)
            );
        }
    }

    #[test]
    fn redis_password_is_redacted_in_debug_and_display() {
        let password = RedisPassword::new("super-secret@:/?#%");
        assert_eq!(format!("{password:?}"), "[redacted]");
        assert_eq!(format!("{password}"), "[redacted]");
    }

    #[test]
    fn key_error_display_messages_are_non_empty_and_distinct() {
        let errors = [
            KeyError::NilTenantId,
            KeyError::EmptyResource,
            KeyError::ResourceTooLong,
            KeyError::InvalidResourceCharacter,
            KeyError::InvalidResourceDelimiter,
        ];
        let mut rendered = HashSet::new();
        for error in errors {
            let msg = error.to_string();
            assert!(!msg.is_empty());
            assert!(rendered.insert(msg));
        }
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
        let server = MockRedisServer::spawn(|_| b"-NOAUTH Authentication required.\r\n");
        let client = client_for_tcp("127.0.0.1", server.port(), None).unwrap();
        assert!(!ready(&client, Duration::from_secs(1)).await);
        tokio::task::yield_now().await;
        assert_eq!(server.finish(), 1);
    }

    #[tokio::test]
    async fn non_pong_reply_fails_readiness() {
        let server = MockRedisServer::spawn(|_| b"+OK\r\n");
        let client = client_for_tcp("127.0.0.1", server.port(), None).unwrap();
        assert!(!ready(&client, Duration::from_secs(1)).await);
        tokio::task::yield_now().await;
        assert_eq!(server.finish(), 1);
    }

    #[tokio::test]
    async fn special_character_password_authenticates_without_url_parsing() {
        let expected = "p@ss:w/o?r#d%";
        let server = MockRedisServer::spawn(move |args| {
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
        let client = client_for_tcp("127.0.0.1", server.port(), Some(&password)).unwrap();
        assert!(ready(&client, Duration::from_secs(1)).await);
        tokio::task::yield_now().await;
        assert_eq!(server.finish(), 1);
    }
}
