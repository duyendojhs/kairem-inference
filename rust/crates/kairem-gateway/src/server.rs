//! Production HTTP/1.1 gateway server, readiness/liveness probes, background outbox
//! reconciler, graceful shutdown, and mTLS WSS tunnel listener (`ADR-002..ADR-007`,
//! `I-01`..`I-03`, `I-05`..`I-09`, `I-11`, `I-17`).

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, StatusCode, Uri};
use kairem_ir::{Dialect, ProtocolCodec};
use kairem_registry::RequiredCapabilities;
use kairem_router::UpstreamOutcome;
use kairem_security::Zeroizing;
use kairem_security::auth::Authenticator;
use kairem_storage::lua::QuotaStore;
use kairem_storage::outbox::{SettlementOutbox, reconcile_pending_settlements};
use kairem_storage::redis::TenantNamespace;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::abort::{AbortSignal, abort_channel};
use crate::pipeline::{
    GatewayRoute, ProtocolError, StreamTranslator, codec_for, translate_request, translate_response,
};
use crate::routing::{GatewayRouteError, GatewayRouter, GatewayRoutingInput};
use crate::tunnel::NodeTunnelHub;

/// Default HTTP bind address when `KAIREM_GATEWAY_BIND_ADDR` is unset.
pub const DEFAULT_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

/// Default interval between background settlement outbox reconciliation passes (15 seconds).
pub const DEFAULT_RECONCILE_INTERVAL_MS: u64 = 15_000;

/// Lower clamp for background settlement outbox reconciliation interval (10 ms).
pub const MIN_RECONCILE_INTERVAL_MS: u64 = 10;

/// Default maximum HTTP request header block size (64 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Default maximum HTTP request body size (4 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default mTLS handshake timeout for local-node tunnel connections (5 seconds).
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;

/// Default graceful shutdown drain timeout (5 seconds).
pub const DEFAULT_SHUTDOWN_TIMEOUT_MS: u64 = 5_000;

/// Default response write and shutdown timeout (30 seconds).
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 30_000;

/// Default maximum number of concurrent client connections accepted by the server.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 1_024;

const REQUEST_READ_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_MAX_OUTPUT_TOKENS: u64 = 1_024;
const MAX_CHUNK_LINE_BYTES: usize = 1_024;

/// Redacted secret wrapper backed by [`Zeroizing`] whose `Debug` and `Display` never leak bytes (`I-02`).
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedSecret(Zeroizing<String>);

impl RedactedSecret {
    /// Wraps a secret string in a zeroizing, redacted container.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the underlying secret value for internal wiring only.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Redacted configuration validation errors that never echo secret values (`I-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerConfigError {
    MissingEnvVar(&'static str),
    InvalidEnvVar(&'static str),
    PlaceholderSecret(&'static str),
    InvalidLimit(&'static str),
}

impl fmt::Display for ServerConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEnvVar(name) => write!(f, "missing required environment variable {name}"),
            Self::InvalidEnvVar(name) => {
                write!(f, "invalid value for environment variable {name}")
            }
            Self::PlaceholderSecret(name) => {
                write!(
                    f,
                    "environment variable {name} still contains a placeholder secret"
                )
            }
            Self::InvalidLimit(name) => write!(f, "invalid server limit: {name} must be > 0"),
        }
    }
}

impl std::error::Error for ServerConfigError {}

/// Errors returned while binding or running [`GatewayHttpServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayServerError {
    Config(ServerConfigError),
    BindFailed,
    Io,
}

impl From<ServerConfigError> for GatewayServerError {
    fn from(err: ServerConfigError) -> Self {
        Self::Config(err)
    }
}

impl fmt::Display for GatewayServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => err.fmt(f),
            Self::BindFailed => f.write_str("failed to bind gateway TCP listener"),
            Self::Io => f.write_str("gateway server transport I/O error"),
        }
    }
}

impl std::error::Error for GatewayServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(err) => Some(err),
            Self::BindFailed | Self::Io => None,
        }
    }
}

/// Validated runtime configuration for [`GatewayHttpServer`].
///
/// `fmt::Debug` strictly redacts `redis_url` and `database_url` (`I-02`).
#[derive(Clone, PartialEq, Eq)]
pub struct GatewayServerConfig {
    pub bind_addr: SocketAddr,
    pub tunnel_bind_addr: Option<SocketAddr>,
    redis_url: Option<RedactedSecret>,
    database_url: Option<RedactedSecret>,
    pub reconcile_interval_ms: u64,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub tls_handshake_timeout_ms: u64,
    pub shutdown_timeout_ms: u64,
    pub write_timeout_ms: u64,
    pub max_concurrent_connections: usize,
}

impl Default for GatewayServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR,
            tunnel_bind_addr: None,
            redis_url: None,
            database_url: None,
            reconcile_interval_ms: DEFAULT_RECONCILE_INTERVAL_MS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            tls_handshake_timeout_ms: DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS,
            shutdown_timeout_ms: DEFAULT_SHUTDOWN_TIMEOUT_MS,
            write_timeout_ms: DEFAULT_WRITE_TIMEOUT_MS,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        }
    }
}

impl fmt::Debug for GatewayServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("tunnel_bind_addr", &self.tunnel_bind_addr)
            .field("redis_url", &self.redis_url)
            .field("database_url", &self.database_url)
            .field("reconcile_interval_ms", &self.reconcile_interval_ms)
            .field("max_header_bytes", &self.max_header_bytes)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("tls_handshake_timeout_ms", &self.tls_handshake_timeout_ms)
            .field("shutdown_timeout_ms", &self.shutdown_timeout_ms)
            .field("write_timeout_ms", &self.write_timeout_ms)
            .field(
                "max_concurrent_connections",
                &self.max_concurrent_connections,
            )
            .finish()
    }
}

impl GatewayServerConfig {
    /// Loads and validates production server configuration from process environment variables.
    ///
    /// Fails closed when required connection secrets (`KAIREM_REDIS_URL` / `REDIS_URL`,
    /// `KAIREM_DATABASE_URL` / `DATABASE_URL`) are missing, malformed, or contain template
    /// placeholder markers (`I-02`).
    pub fn from_env() -> Result<Self, ServerConfigError> {
        Self::from_env_with(|name| std::env::var(name).ok())
    }

    /// Loads and validates server configuration using a caller-supplied environment lookup.
    pub fn from_env_with(
        env_fn: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ServerConfigError> {
        let bind_addr = match non_empty(&env_fn, "KAIREM_GATEWAY_BIND_ADDR") {
            Some(raw) => raw
                .parse::<SocketAddr>()
                .map_err(|_| ServerConfigError::InvalidEnvVar("KAIREM_GATEWAY_BIND_ADDR"))?,
            None => DEFAULT_BIND_ADDR,
        };

        let tunnel_bind_addr = match non_empty(&env_fn, "KAIREM_TUNNEL_BIND_ADDR") {
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|_| ServerConfigError::InvalidEnvVar("KAIREM_TUNNEL_BIND_ADDR"))?,
            ),
            None => None,
        };

        let (redis_name, redis_raw) = non_empty_pair(&env_fn, "KAIREM_REDIS_URL", "REDIS_URL")
            .ok_or(ServerConfigError::MissingEnvVar("REDIS_URL"))?;
        validate_connection_url(redis_name, &redis_raw, &["redis://", "rediss://"])?;

        let (db_name, db_raw) = non_empty_pair(&env_fn, "KAIREM_DATABASE_URL", "DATABASE_URL")
            .ok_or(ServerConfigError::MissingEnvVar("DATABASE_URL"))?;
        validate_connection_url(db_name, &db_raw, &["postgres://", "postgresql://"])?;

        for secret_var in [
            "KAIREM_MASTER_ENCRYPTION_KEY",
            "KAIREM_API_KEY_HMAC_SECRET",
            "KAIREM_AUDIT_HMAC_SECRET",
        ] {
            if let Some(val) = env_fn(secret_var) {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(ServerConfigError::InvalidEnvVar(secret_var));
                }
                if looks_like_placeholder(trimmed) {
                    return Err(ServerConfigError::PlaceholderSecret(secret_var));
                }
            }
        }

        let reconcile_interval_ms = parse_optional_u64(
            non_empty(&env_fn, "KAIREM_RECONCILE_INTERVAL_MS"),
            DEFAULT_RECONCILE_INTERVAL_MS,
            "KAIREM_RECONCILE_INTERVAL_MS",
        )?
        .max(MIN_RECONCILE_INTERVAL_MS);

        let max_header_bytes = parse_optional_usize(
            non_empty(&env_fn, "KAIREM_MAX_HEADER_BYTES"),
            DEFAULT_MAX_HEADER_BYTES,
            "KAIREM_MAX_HEADER_BYTES",
        )?;

        let max_body_bytes = parse_optional_usize(
            non_empty(&env_fn, "KAIREM_MAX_BODY_BYTES"),
            DEFAULT_MAX_BODY_BYTES,
            "KAIREM_MAX_BODY_BYTES",
        )?;

        let tls_handshake_timeout_ms = parse_optional_u64(
            non_empty(&env_fn, "KAIREM_TLS_HANDSHAKE_TIMEOUT_MS"),
            DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS,
            "KAIREM_TLS_HANDSHAKE_TIMEOUT_MS",
        )?;

        let shutdown_timeout_ms = parse_optional_u64(
            non_empty(&env_fn, "KAIREM_SHUTDOWN_TIMEOUT_MS"),
            DEFAULT_SHUTDOWN_TIMEOUT_MS,
            "KAIREM_SHUTDOWN_TIMEOUT_MS",
        )?;

        let write_timeout_ms = parse_optional_u64(
            non_empty(&env_fn, "KAIREM_WRITE_TIMEOUT_MS"),
            DEFAULT_WRITE_TIMEOUT_MS,
            "KAIREM_WRITE_TIMEOUT_MS",
        )?;

        let max_concurrent_connections = parse_optional_usize(
            non_empty(&env_fn, "KAIREM_MAX_CONCURRENT_CONNECTIONS"),
            DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            "KAIREM_MAX_CONCURRENT_CONNECTIONS",
        )?;

        let cfg = Self {
            bind_addr,
            tunnel_bind_addr,
            redis_url: Some(RedactedSecret::new(redis_raw)),
            database_url: Some(RedactedSecret::new(db_raw)),
            reconcile_interval_ms,
            max_header_bytes,
            max_body_bytes,
            tls_handshake_timeout_ms,
            shutdown_timeout_ms,
            write_timeout_ms,
            max_concurrent_connections,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Sets the redacted Redis URL on this configuration.
    #[must_use]
    pub fn with_redis_url(mut self, url: impl Into<String>) -> Self {
        self.redis_url = Some(RedactedSecret::new(url));
        self
    }

    /// Sets the redacted PostgreSQL database URL on this configuration.
    #[must_use]
    pub fn with_database_url(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(RedactedSecret::new(url));
        self
    }

    /// Returns `true` if a Redis URL is configured.
    #[must_use]
    pub const fn has_redis_url(&self) -> bool {
        self.redis_url.is_some()
    }

    /// Returns `true` if a PostgreSQL database URL is configured.
    #[must_use]
    pub const fn has_database_url(&self) -> bool {
        self.database_url.is_some()
    }

    /// Returns the configured Redis URL slice, if present.
    #[must_use]
    pub fn redis_url(&self) -> Option<&str> {
        self.redis_url.as_ref().map(RedactedSecret::as_str)
    }

    /// Returns the configured PostgreSQL database URL slice, if present.
    #[must_use]
    pub fn database_url(&self) -> Option<&str> {
        self.database_url.as_ref().map(RedactedSecret::as_str)
    }

    /// Returns the effective reconciler interval clamped to `>= 10ms`.
    #[must_use]
    pub const fn effective_reconcile_interval_ms(&self) -> u64 {
        if self.reconcile_interval_ms < MIN_RECONCILE_INTERVAL_MS {
            MIN_RECONCILE_INTERVAL_MS
        } else {
            self.reconcile_interval_ms
        }
    }

    /// Validates numeric bounds and any configured secret URLs.
    pub fn validate(&self) -> Result<(), ServerConfigError> {
        if self.max_header_bytes == 0 {
            return Err(ServerConfigError::InvalidLimit("max_header_bytes"));
        }
        if self.max_body_bytes == 0 {
            return Err(ServerConfigError::InvalidLimit("max_body_bytes"));
        }
        if self.tls_handshake_timeout_ms == 0 {
            return Err(ServerConfigError::InvalidLimit("tls_handshake_timeout_ms"));
        }
        if self.shutdown_timeout_ms == 0 {
            return Err(ServerConfigError::InvalidLimit("shutdown_timeout_ms"));
        }
        if self.write_timeout_ms == 0 {
            return Err(ServerConfigError::InvalidLimit("write_timeout_ms"));
        }
        if self.max_concurrent_connections == 0 {
            return Err(ServerConfigError::InvalidLimit(
                "max_concurrent_connections",
            ));
        }
        if let Some(ref redis) = self.redis_url {
            validate_connection_url("REDIS_URL", redis.as_str(), &["redis://", "rediss://"])?;
        }
        if let Some(ref db) = self.database_url {
            validate_connection_url(
                "DATABASE_URL",
                db.as_str(),
                &["postgres://", "postgresql://"],
            )?;
        }
        Ok(())
    }

    /// Produces a single-line redacted configuration summary safe for `--check-config` stdout (`I-02`).
    #[must_use]
    pub fn redacted_summary(&self) -> String {
        let tunnel = self
            .tunnel_bind_addr
            .map_or_else(|| String::from("disabled"), |addr| addr.to_string());
        format!(
            "kairem-gateway config ok: bind_addr={} tunnel_bind_addr={} redis={} database={} reconcile_interval_ms={} max_header_bytes={} max_body_bytes={} tls_handshake_timeout_ms={} shutdown_timeout_ms={} write_timeout_ms={} max_concurrent_connections={}",
            self.bind_addr,
            tunnel,
            if self.has_redis_url() {
                "configured"
            } else {
                "unset"
            },
            if self.has_database_url() {
                "configured"
            } else {
                "unset"
            },
            self.effective_reconcile_interval_ms(),
            self.max_header_bytes,
            self.max_body_bytes,
            self.tls_handshake_timeout_ms,
            self.shutdown_timeout_ms,
            self.write_timeout_ms,
            self.max_concurrent_connections,
        )
    }
}

fn non_empty(env_fn: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    env_fn(name).and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn non_empty_pair(
    env_fn: &impl Fn(&str) -> Option<String>,
    primary: &'static str,
    fallback: &'static str,
) -> Option<(&'static str, String)> {
    if let Some(val) = non_empty(env_fn, primary) {
        return Some((primary, val));
    }
    non_empty(env_fn, fallback).map(|val| (fallback, val))
}

fn parse_optional_u64(
    value: Option<String>,
    default: u64,
    name: &'static str,
) -> Result<u64, ServerConfigError> {
    match value {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ServerConfigError::InvalidEnvVar(name)),
        None => Ok(default),
    }
}

fn parse_optional_usize(
    value: Option<String>,
    default: usize,
    name: &'static str,
) -> Result<usize, ServerConfigError> {
    match value {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ServerConfigError::InvalidEnvVar(name)),
        None => Ok(default),
    }
}

fn validate_connection_url(
    name: &'static str,
    raw: &str,
    allowed_schemes: &[&str],
) -> Result<(), ServerConfigError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ServerConfigError::InvalidEnvVar(name));
    }
    let has_scheme = allowed_schemes
        .iter()
        .any(|scheme| raw.len() > scheme.len() && raw[..scheme.len()].eq_ignore_ascii_case(scheme));
    if !has_scheme {
        return Err(ServerConfigError::InvalidEnvVar(name));
    }
    if looks_like_placeholder(raw) {
        return Err(ServerConfigError::PlaceholderSecret(name));
    }
    Ok(())
}

fn looks_like_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("changeme")
        || lower.contains("replace-with")
        || lower.contains("replace_me")
        || lower.contains("placeholder")
        || lower.contains('<')
        || lower.contains('>')
}

/// Request handed to an [`UpstreamClient`] after authentication, routing, and optional translation.
///
/// `fmt::Debug` redacts `payload` bytes (`I-01`).
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamRequest {
    pub provider_id: String,
    pub key_id: String,
    pub canonical_model: String,
    pub upstream_model: String,
    pub ingress_dialect: Dialect,
    pub egress_dialect: Dialect,
    pub stream: bool,
    pub attempt: u8,
    pub reserved_micro_usd: u64,
    pub payload: Vec<u8>,
}

impl fmt::Debug for UpstreamRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamRequest")
            .field("provider_id", &self.provider_id)
            .field("key_id", &self.key_id)
            .field("canonical_model", &self.canonical_model)
            .field("upstream_model", &self.upstream_model)
            .field("ingress_dialect", &self.ingress_dialect)
            .field("egress_dialect", &self.egress_dialect)
            .field("stream", &self.stream)
            .field("attempt", &self.attempt)
            .field("reserved_micro_usd", &self.reserved_micro_usd)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Final token accounting reported when an upstream stream completes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamUsageReport {
    pub actual_prompt_tokens: u64,
    pub actual_output_tokens: u64,
    pub error_status: Option<u16>,
}

/// Upstream response payload returned by [`UpstreamClient::invoke`].
pub enum UpstreamBody {
    /// Complete unary response body with exact token accounting.
    Unary {
        body: Vec<u8>,
        actual_prompt_tokens: u64,
        actual_output_tokens: u64,
    },
    /// Streaming wire chunks (SSE or NDJSON in `egress_dialect`) plus optional final usage report.
    Stream {
        chunks: mpsc::Receiver<Vec<u8>>,
        completion: Option<oneshot::Receiver<StreamUsageReport>>,
    },
}

impl fmt::Debug for UpstreamBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unary {
                body,
                actual_prompt_tokens,
                actual_output_tokens,
            } => f
                .debug_struct("UpstreamBody::Unary")
                .field("body_len", &body.len())
                .field("actual_prompt_tokens", actual_prompt_tokens)
                .field("actual_output_tokens", actual_output_tokens)
                .finish(),
            Self::Stream { completion, .. } => f
                .debug_struct("UpstreamBody::Stream")
                .field("has_completion", &completion.is_some())
                .finish(),
        }
    }
}

/// Upstream HTTP status and body returned by [`UpstreamClient::invoke`].
#[derive(Debug)]
pub struct UpstreamResponse {
    pub status: u16,
    pub body: UpstreamBody,
}

/// Pluggable async upstream inference transport used by [`GatewayHttpServer`].
pub trait UpstreamClient: Send + Sync + 'static {
    /// Dispatches a routed request to the selected upstream provider.
    ///
    /// Returns `Err(http_status)` for pre-first-byte transport or upstream status failures.
    fn invoke(
        &self,
        req: UpstreamRequest,
        abort: AbortSignal,
    ) -> impl Future<Output = Result<UpstreamResponse, u16>> + Send;
}

/// Fail-closed placeholder [`UpstreamClient`] returning `503 Service Unavailable`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedUpstreamClient;

impl UpstreamClient for FailClosedUpstreamClient {
    async fn invoke(
        &self,
        _req: UpstreamRequest,
        _abort: AbortSignal,
    ) -> Result<UpstreamResponse, u16> {
        Err(StatusCode::SERVICE_UNAVAILABLE.as_u16())
    }
}

/// Async readiness check callback type used by `GET /readyz`.
pub type ReadyCheckFn = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Shared runtime dependencies wired into [`GatewayHttpServer`].
pub struct GatewayRuntime<S, U>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    config: GatewayServerConfig,
    router: GatewayRouter<S>,
    auth: Arc<Authenticator>,
    upstream: Arc<U>,
    outbox: Option<Arc<dyn SettlementOutbox>>,
    tunnel_hub: Option<Arc<NodeTunnelHub>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ready_check: Option<ReadyCheckFn>,
    jitter_counter: AtomicU64,
}

impl<S, U> fmt::Debug for GatewayRuntime<S, U>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayRuntime")
            .field("config", &self.config)
            .field("auth", &self.auth)
            .field("has_outbox", &self.outbox.is_some())
            .field("has_tunnel_hub", &self.tunnel_hub.is_some())
            .field("has_custom_ready_check", &self.ready_check.is_some())
            .finish()
    }
}

impl<S, U> GatewayRuntime<S, U>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    /// Constructs a new [`GatewayRuntime`] with system wall clock and automatic quota-store readiness probe.
    #[must_use]
    pub fn new(
        config: GatewayServerConfig,
        router: GatewayRouter<S>,
        auth: Arc<Authenticator>,
        upstream: Arc<U>,
    ) -> Self {
        Self {
            config,
            router,
            auth,
            upstream,
            outbox: None,
            tunnel_hub: None,
            clock: Arc::new(system_unix_ms),
            ready_check: None,
            jitter_counter: AtomicU64::new(1),
        }
    }

    /// Attaches a durable [`SettlementOutbox`] reconciled periodically in the background (`I-17`).
    #[must_use]
    pub fn with_outbox(mut self, outbox: Arc<dyn SettlementOutbox>) -> Self {
        self.outbox = Some(outbox);
        self
    }

    /// Attaches a [`NodeTunnelHub`] for mTLS reverse-tunnel local nodes (`I-11`).
    #[must_use]
    pub fn with_tunnel_hub(mut self, tunnel_hub: Arc<NodeTunnelHub>) -> Self {
        self.tunnel_hub = Some(tunnel_hub);
        self
    }

    /// Overrides the wall clock used for routing timestamps and background outbox reconciliation.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the `GET /readyz` readiness probe closure.
    #[must_use]
    pub fn with_ready_check(mut self, ready_check: ReadyCheckFn) -> Self {
        self.ready_check = Some(ready_check);
        self
    }

    /// Returns the validated server configuration.
    #[must_use]
    pub fn config(&self) -> &GatewayServerConfig {
        &self.config
    }

    /// Returns the authenticated [`GatewayRouter`].
    #[must_use]
    pub fn router(&self) -> &GatewayRouter<S> {
        &self.router
    }

    /// Returns the gateway [`Authenticator`].
    #[must_use]
    pub fn auth(&self) -> &Arc<Authenticator> {
        &self.auth
    }

    /// Returns the attached [`SettlementOutbox`], if any (single source of truth: prefers explicit
    /// runtime outbox override and falls back to [`GatewayRouter::outbox`]).
    #[must_use]
    pub fn outbox(&self) -> Option<&Arc<dyn SettlementOutbox>> {
        self.outbox.as_ref().or_else(|| self.router.outbox())
    }

    /// Returns the attached [`NodeTunnelHub`], if any.
    #[must_use]
    pub fn tunnel_hub(&self) -> Option<&Arc<NodeTunnelHub>> {
        self.tunnel_hub.as_ref()
    }

    /// Evaluates gateway readiness (`GET /readyz`), failing closed when the quota store or
    /// attached durable settlement outbox is unreachable.
    pub async fn is_ready(&self) -> bool {
        if let Some(ref check) = self.ready_check {
            return check().await;
        }
        let Ok(probe_tenant) = TenantNamespace::try_new(HEALTH_PROBE_TENANT_ID) else {
            return false;
        };
        if self
            .router
            .router()
            .store()
            .budget_snapshot(probe_tenant)
            .await
            .is_err()
        {
            return false;
        }
        if let Some(outbox) = self.outbox()
            && outbox.health_check().await.is_err()
        {
            return false;
        }
        true
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn next_jitter_seed(&self) -> u64 {
        self.jitter_counter.fetch_add(1, Ordering::Relaxed)
    }
}

const HEALTH_PROBE_TENANT_ID: [u8; 16] = [0xFF; 16];

fn system_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Production HTTP/1.1 gateway server built directly on `tokio::net::TcpListener`.
pub struct GatewayHttpServer<S, U>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    listener: TcpListener,
    local_addr: SocketAddr,
    runtime: Arc<GatewayRuntime<S, U>>,
}

impl<S, U> fmt::Debug for GatewayHttpServer<S, U>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayHttpServer")
            .field("local_addr", &self.local_addr)
            .field("runtime", &self.runtime)
            .finish()
    }
}

impl<S, U> GatewayHttpServer<S, U>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    /// Validates configuration and binds a TCP listener on `runtime.config().bind_addr`.
    pub async fn bind(runtime: Arc<GatewayRuntime<S, U>>) -> Result<Self, GatewayServerError> {
        runtime.config().validate()?;
        let listener = TcpListener::bind(runtime.config().bind_addr)
            .await
            .map_err(|_| GatewayServerError::BindFailed)?;
        Self::from_listener(listener, runtime)
    }

    /// Wraps an already-bound [`TcpListener`] into a [`GatewayHttpServer`].
    pub fn from_listener(
        listener: TcpListener,
        runtime: Arc<GatewayRuntime<S, U>>,
    ) -> Result<Self, GatewayServerError> {
        runtime.config().validate()?;
        let local_addr = listener.local_addr().map_err(|_| GatewayServerError::Io)?;
        Ok(Self {
            listener,
            local_addr,
            runtime,
        })
    }

    /// Returns the actual bound socket address (useful when binding port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves incoming HTTP/1.1 connections and runs the background outbox reconciler until
    /// `shutdown` transitions to `true`, then stops accepting new connections and drains
    /// in-flight requests within `shutdown_timeout_ms`.
    pub async fn serve(
        self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), GatewayServerError> {
        let Self {
            listener,
            runtime,
            local_addr: _,
        } = self;

        let reconciler = spawn_outbox_reconciler(Arc::clone(&runtime), shutdown.clone());
        let conn_sem = Arc::new(Semaphore::new(runtime.config().max_concurrent_connections));
        let mut tasks = JoinSet::new();

        loop {
            let permit = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => {
                    break;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                res = Arc::clone(&conn_sem).acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };

            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => {
                    drop(permit);
                    break;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                    drop(permit);
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let rt = Arc::clone(&runtime);
                            tasks.spawn(async move {
                                let _permit = permit;
                                let _ = stream.set_nodelay(true);
                                handle_connection(stream, rt).await;
                            });
                        }
                        Err(_) => {
                            drop(permit);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }

        // Stop accepting new TCP connections immediately once shutdown fires.
        drop(listener);

        let drain_deadline = tokio::time::Instant::now()
            + Duration::from_millis(runtime.config().shutdown_timeout_ms);

        if let Some(mut handle) = reconciler
            && tokio::time::timeout_at(drain_deadline, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }

        let drain = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout_at(drain_deadline, drain)
            .await
            .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }

        Ok(())
    }
}

fn spawn_outbox_reconciler<S, U>(
    runtime: Arc<GatewayRuntime<S, U>>,
    mut shutdown: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>>
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    let outbox = runtime.outbox().cloned()?;
    let interval_ms = runtime.config().effective_reconcile_interval_ms();
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => {
                    break;
                }
                _ = ticker.tick() => {
                    let now_ms = runtime.now_ms();
                    if runtime.router().router().outbox().is_some() {
                        let _ = runtime.router().router().reconcile_outbox(now_ms).await;
                    } else {
                        let _ = reconcile_pending_settlements(
                            outbox.as_ref(),
                            runtime.router().router().store(),
                            now_ms,
                        )
                        .await;
                    }
                }
            }
        }
    }))
}

/// Spawns an mTLS + WebSocket reverse-tunnel accept loop delegating to
/// [`NodeTunnelHub::accept_mtls_connection`] with a bounded TLS/WS handshake timeout (`I-11`)
/// and [`DEFAULT_MAX_CONCURRENT_CONNECTIONS`] concurrent handshake bound.
///
/// Stops accepting immediately when `shutdown` transitions to `true` and cleans up pending
/// handshake tasks before exiting.
pub fn spawn_tunnel_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    hub: Arc<NodeTunnelHub>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    spawn_tunnel_listener_with_limit(
        listener,
        acceptor,
        hub,
        handshake_timeout,
        DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        shutdown,
    )
}

/// Spawns an mTLS + WebSocket reverse-tunnel accept loop with an explicit concurrent handshake
/// semaphore limit (`>= 1`) and bounded TLS/WS handshake timeout (`I-11`).
pub fn spawn_tunnel_listener_with_limit(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    hub: Arc<NodeTunnelHub>,
    handshake_timeout: Duration,
    max_concurrent_handshakes: usize,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let timeout_dur = handshake_timeout.max(Duration::from_millis(1));
    let conn_sem = Arc::new(Semaphore::new(max_concurrent_handshakes.max(1)));
    tokio::spawn(async move {
        let mut handshakes = JoinSet::new();
        loop {
            let permit = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => {
                    break;
                }
                Some(_) = handshakes.join_next(), if !handshakes.is_empty() => continue,
                res = Arc::clone(&conn_sem).acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };

            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => {
                    drop(permit);
                    break;
                }
                Some(_) = handshakes.join_next(), if !handshakes.is_empty() => {
                    drop(permit);
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let hub = Arc::clone(&hub);
                            let acceptor = acceptor.clone();
                            handshakes.spawn(async move {
                                let _permit = permit;
                                let _ = tokio::time::timeout(
                                    timeout_dur,
                                    hub.accept_mtls_connection(&acceptor, stream),
                                )
                                .await;
                            });
                        }
                        Err(_) => {
                            drop(permit);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }
        drop(listener);
        handshakes.abort_all();
        while handshakes.join_next().await.is_some() {}
    })
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow_and_update() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow_and_update() {
            return;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MatchedRoute {
    Healthz,
    Readyz,
    Inference {
        dialect: Dialect,
        path_model: Option<String>,
        stream_hint: Option<bool>,
    },
    MethodNotAllowed,
    NotFound,
}

fn match_route(method: &Method, uri: &Uri) -> MatchedRoute {
    let path = uri.path();
    match path {
        "/healthz" => {
            if *method == Method::GET {
                MatchedRoute::Healthz
            } else {
                MatchedRoute::MethodNotAllowed
            }
        }
        "/readyz" => {
            if *method == Method::GET {
                MatchedRoute::Readyz
            } else {
                MatchedRoute::MethodNotAllowed
            }
        }
        "/v1/chat/completions" => {
            if *method == Method::POST {
                MatchedRoute::Inference {
                    dialect: Dialect::OpenAi,
                    path_model: None,
                    stream_hint: None,
                }
            } else {
                MatchedRoute::MethodNotAllowed
            }
        }
        "/v1/messages" => {
            if *method == Method::POST {
                MatchedRoute::Inference {
                    dialect: Dialect::Anthropic,
                    path_model: None,
                    stream_hint: None,
                }
            } else {
                MatchedRoute::MethodNotAllowed
            }
        }
        "/api/chat" => {
            if *method == Method::POST {
                MatchedRoute::Inference {
                    dialect: Dialect::Ollama,
                    path_model: None,
                    stream_hint: None,
                }
            } else {
                MatchedRoute::MethodNotAllowed
            }
        }
        _ => {
            if let Some((model, is_stream)) = parse_gemini_path(path) {
                if *method == Method::POST {
                    MatchedRoute::Inference {
                        dialect: Dialect::Gemini,
                        path_model: Some(model.to_owned()),
                        stream_hint: Some(is_stream),
                    }
                } else {
                    MatchedRoute::MethodNotAllowed
                }
            } else {
                MatchedRoute::NotFound
            }
        }
    }
}

fn parse_gemini_path(path: &str) -> Option<(&str, bool)> {
    let rest = path.strip_prefix("/v1beta/models/")?;
    let (model, is_stream) = if let Some(m) = rest.strip_suffix(":streamGenerateContent") {
        (m, true)
    } else {
        let m = rest.strip_suffix(":generateContent")?;
        (m, false)
    };
    if model.is_empty()
        || model
            .bytes()
            .any(|b| b == b'/' || b == b'?' || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some((model, is_stream))
}

#[derive(Deserialize)]
struct RequestMetadata {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    max_tokens: Option<u64>,
    #[serde(default)]
    max_completion_tokens: Option<u64>,
    #[serde(default, rename = "generationConfig", alias = "generation_config")]
    generation_config: Option<GeminiMetaConfig>,
    #[serde(default)]
    options: Option<OllamaMetaOptions>,
}

#[derive(Deserialize)]
struct GeminiMetaConfig {
    #[serde(default, rename = "maxOutputTokens", alias = "max_output_tokens")]
    max_output_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct OllamaMetaOptions {
    #[serde(default)]
    num_predict: Option<i64>,
}

struct ExtractedRoutingMeta {
    canonical_model: String,
    stream: bool,
    estimated_prompt_tokens: u64,
    max_output_tokens: u64,
}

fn extract_routing_metadata(
    body: &[u8],
    path_model: Option<&str>,
    stream_hint: Option<bool>,
) -> Option<ExtractedRoutingMeta> {
    let meta: RequestMetadata = serde_json::from_slice(body).ok()?;
    let model = path_model
        .map(str::to_owned)
        .or(meta.model)
        .filter(|m| !m.trim().is_empty())?;
    let stream = stream_hint.unwrap_or_else(|| meta.stream.unwrap_or(false));
    let max_output_tokens = meta
        .max_tokens
        .or(meta.max_completion_tokens)
        .or_else(|| {
            meta.generation_config
                .as_ref()
                .and_then(|cfg| cfg.max_output_tokens)
        })
        .or_else(|| {
            meta.options
                .as_ref()
                .and_then(|opts| opts.num_predict)
                .and_then(|n| u64::try_from(n).ok())
        })
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS);
    let estimated_prompt_tokens = ((body.len() as u64) / 4).max(1);
    Some(ExtractedRoutingMeta {
        canonical_model: model,
        stream,
        estimated_prompt_tokens,
        max_output_tokens,
    })
}

enum DispatchPayload {
    Unary {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    },
    Streamed,
}

async fn handle_connection<S, U>(stream: TcpStream, runtime: Arc<GatewayRuntime<S, U>>)
where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    let (mut reader, writer_half) = stream.into_split();
    let max_header_bytes = runtime.config().max_header_bytes;
    let max_body_bytes = runtime.config().max_body_bytes;
    let write_timeout = Duration::from_millis(runtime.config().write_timeout_ms);

    let read_res = tokio::time::timeout(
        Duration::from_millis(REQUEST_READ_TIMEOUT_MS),
        read_http_request(&mut reader, max_header_bytes, max_body_bytes),
    )
    .await;

    let request = match read_res {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return,
        Ok(Err(err)) => {
            let mut writer = writer_half;
            let _ = write_json_response(&mut writer, err.status(), err.body(), write_timeout).await;
            shutdown_writer(&mut writer, write_timeout).await;
            return;
        }
        Err(_) => {
            let mut writer = writer_half;
            let _ = write_json_response(
                &mut writer,
                StatusCode::REQUEST_TIMEOUT,
                r#"{"error":"request_timeout"}"#,
                write_timeout,
            )
            .await;
            shutdown_writer(&mut writer, write_timeout).await;
            return;
        }
    };

    let matched = match_route(request.method(), request.uri());
    match matched {
        MatchedRoute::Healthz => {
            let mut writer = writer_half;
            let _ = write_json_response(
                &mut writer,
                StatusCode::OK,
                r#"{"status":"ok"}"#,
                write_timeout,
            )
            .await;
            shutdown_writer(&mut writer, write_timeout).await;
        }
        MatchedRoute::Readyz => {
            let mut writer = writer_half;
            if runtime.is_ready().await {
                let _ = write_json_response(
                    &mut writer,
                    StatusCode::OK,
                    r#"{"status":"ready"}"#,
                    write_timeout,
                )
                .await;
            } else {
                let _ = write_json_response(
                    &mut writer,
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"status":"unavailable"}"#,
                    write_timeout,
                )
                .await;
            }
            shutdown_writer(&mut writer, write_timeout).await;
        }
        MatchedRoute::MethodNotAllowed => {
            let mut writer = writer_half;
            let _ = write_json_response(
                &mut writer,
                StatusCode::METHOD_NOT_ALLOWED,
                r#"{"error":"method_not_allowed"}"#,
                write_timeout,
            )
            .await;
            shutdown_writer(&mut writer, write_timeout).await;
        }
        MatchedRoute::NotFound => {
            let mut writer = writer_half;
            let _ = write_json_response(
                &mut writer,
                StatusCode::NOT_FOUND,
                r#"{"error":"not_found"}"#,
                write_timeout,
            )
            .await;
            shutdown_writer(&mut writer, write_timeout).await;
        }
        MatchedRoute::Inference {
            dialect,
            path_model,
            stream_hint,
        } => {
            handle_inference(
                reader,
                writer_half,
                request,
                dialect,
                path_model,
                stream_hint,
                runtime,
            )
            .await;
        }
    }
}

async fn handle_inference<S, U>(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    writer_half: OwnedWriteHalf,
    request: Request<Vec<u8>>,
    ingress_dialect: Dialect,
    path_model: Option<String>,
    stream_hint: Option<bool>,
    runtime: Arc<GatewayRuntime<S, U>>,
) where
    S: QuotaStore + Clone + Send + Sync + 'static,
    U: UpstreamClient,
{
    let writer = Arc::new(Mutex::new(writer_half));
    let write_timeout = Duration::from_millis(runtime.config().write_timeout_ms);

    // Fail-closed authentication before touching or parsing the request body (I-03).
    if crate::authenticate(runtime.auth(), &request).is_none() {
        let mut guard = writer.lock().await;
        let _ = write_json_response(
            &mut guard,
            StatusCode::UNAUTHORIZED,
            r#"{"error":"unauthorized"}"#,
            write_timeout,
        )
        .await;
        shutdown_writer(&mut guard, write_timeout).await;
        return;
    }

    let Some(meta) = extract_routing_metadata(request.body(), path_model.as_deref(), stream_hint)
    else {
        let mut guard = writer.lock().await;
        let _ = write_json_response(
            &mut guard,
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_request"}"#,
            write_timeout,
        )
        .await;
        shutdown_writer(&mut guard, write_timeout).await;
        return;
    };

    let routing_input = GatewayRoutingInput {
        canonical_model: meta.canonical_model.clone(),
        required: RequiredCapabilities::default(),
        estimated_prompt_tokens: meta.estimated_prompt_tokens,
        max_output_tokens: meta.max_output_tokens,
        normalized_prefix: None,
        now_ms: runtime.now_ms(),
        jitter_seed: runtime.next_jitter_seed(),
    };

    // Watch the client TCP read half so any client FIN/RST immediately fires client_abort (<50ms, I-08).
    let (client_abort_handle, client_abort_signal) = abort_channel();
    let eof_watcher = tokio::spawn(async move {
        let mut probe = [0u8; 64];
        loop {
            match reader.read(&mut probe).await {
                Ok(0) | Err(_) => {
                    client_abort_handle.abort();
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let any_byte_written = Arc::new(AtomicBool::new(false));
    let raw_body: &[u8] = request.body();
    let canonical_model = meta.canonical_model.as_str();
    let requested_stream = meta.stream;

    let dispatch_res = runtime
        .router()
        .dispatch_http(runtime.auth(), &request, &routing_input, |target, latch| {
            let upstream = Arc::clone(&runtime.upstream);
            let writer = Arc::clone(&writer);
            let any_byte_written = Arc::clone(&any_byte_written);
            let mut client_abort = client_abort_signal.clone();

            let egress_dialect = target.endpoint.dialect;
            let route = GatewayRoute::direct(ingress_dialect, egress_dialect);
            let translated_req =
                translate_request_for_route(&route, raw_body, canonical_model, stream_hint);
            let upstream_req = translated_req.map(|payload| UpstreamRequest {
                provider_id: target.endpoint.provider_id.clone(),
                key_id: target.endpoint.key_id.clone(),
                canonical_model: target.endpoint.canonical_model.clone(),
                upstream_model: target.endpoint.upstream_model.clone(),
                ingress_dialect,
                egress_dialect,
                stream: requested_stream,
                attempt: target.attempt,
                reserved_micro_usd: target.reserved_micro_usd,
                payload: payload.into_owned(),
            });

            async move {
                let upstream_req = match upstream_req {
                    Ok(req) => req,
                    Err(_) => {
                        return UpstreamOutcome::Failed {
                            status: 400,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        };
                    }
                };

                let (attempt_abort, attempt_signal) = abort_channel();
                let invoke_res = tokio::select! {
                    biased;
                    () = client_abort.cancelled() => {
                        attempt_abort.abort();
                        return UpstreamOutcome::Failed {
                            status: 499,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        };
                    }
                    res = upstream.invoke(upstream_req, attempt_signal) => res,
                };

                let response = match invoke_res {
                    Ok(resp) => resp,
                    Err(status) => {
                        return UpstreamOutcome::Failed {
                            status,
                            first_byte_emitted: false,
                            actual_prompt_tokens: 0,
                            actual_output_tokens: 0,
                        };
                    }
                };

                if !(200..300).contains(&response.status) {
                    return UpstreamOutcome::Failed {
                        status: response.status,
                        first_byte_emitted: false,
                        actual_prompt_tokens: 0,
                        actual_output_tokens: 0,
                    };
                }

                let response_route = route.response_route();
                match response.body {
                    UpstreamBody::Unary {
                        body,
                        actual_prompt_tokens,
                        actual_output_tokens,
                    } => {
                        let translated = match translate_response(&response_route, &body) {
                            Ok(Cow::Borrowed(_)) => body,
                            Ok(Cow::Owned(bytes)) => bytes,
                            Err(_) => {
                                return UpstreamOutcome::Failed {
                                    status: 502,
                                    first_byte_emitted: false,
                                    actual_prompt_tokens,
                                    actual_output_tokens,
                                };
                            }
                        };
                        UpstreamOutcome::Success {
                            value: DispatchPayload::Unary {
                                status: response.status,
                                content_type: "application/json",
                                body: translated,
                            },
                            actual_prompt_tokens,
                            actual_output_tokens,
                        }
                    }
                    UpstreamBody::Stream {
                        mut chunks,
                        completion,
                    } => {
                        let mut translator = StreamTranslator::new(response_route);
                        let content_type = stream_content_type(ingress_dialect);
                        let mut headers_sent = false;

                        loop {
                            let next = tokio::select! {
                                biased;
                                () = client_abort.cancelled() => {
                                    attempt_abort.abort();
                                    drop(chunks);
                                    return UpstreamOutcome::Failed {
                                        status: 499,
                                        first_byte_emitted: latch.was_emitted(),
                                        actual_prompt_tokens: 0,
                                        actual_output_tokens: 0,
                                    };
                                }
                                chunk = chunks.recv() => chunk,
                            };

                            match next {
                                Some(raw_chunk) => {
                                    let out = match translator.feed(&raw_chunk) {
                                        Ok(bytes) => bytes,
                                        Err(_) => {
                                            attempt_abort.abort();
                                            drop(chunks);
                                            return UpstreamOutcome::Failed {
                                                status: 502,
                                                first_byte_emitted: latch.was_emitted(),
                                                actual_prompt_tokens: 0,
                                                actual_output_tokens: 0,
                                            };
                                        }
                                    };
                                    if out.is_empty() {
                                        continue;
                                    }
                                    let write_ok = write_stream_chunk(
                                        &writer,
                                        &mut headers_sent,
                                        response.status,
                                        content_type,
                                        &out,
                                        &latch,
                                        &any_byte_written,
                                        &mut client_abort,
                                        write_timeout,
                                    )
                                    .await;
                                    if !write_ok {
                                        attempt_abort.abort();
                                        drop(chunks);
                                        return UpstreamOutcome::Failed {
                                            status: 499,
                                            first_byte_emitted: latch.was_emitted(),
                                            actual_prompt_tokens: 0,
                                            actual_output_tokens: 0,
                                        };
                                    }
                                }
                                None => {
                                    match translator.finish() {
                                        Ok(tail) => {
                                            if !tail.is_empty()
                                                && !write_stream_chunk(
                                                    &writer,
                                                    &mut headers_sent,
                                                    response.status,
                                                    content_type,
                                                    &tail,
                                                    &latch,
                                                    &any_byte_written,
                                                    &mut client_abort,
                                                    write_timeout,
                                                )
                                                .await
                                            {
                                                attempt_abort.abort();
                                                return UpstreamOutcome::Failed {
                                                    status: 499,
                                                    first_byte_emitted: latch.was_emitted(),
                                                    actual_prompt_tokens: 0,
                                                    actual_output_tokens: 0,
                                                };
                                            }
                                        }
                                        Err(_) => {
                                            attempt_abort.abort();
                                            return UpstreamOutcome::Failed {
                                                status: 502,
                                                first_byte_emitted: latch.was_emitted(),
                                                actual_prompt_tokens: 0,
                                                actual_output_tokens: 0,
                                            };
                                        }
                                    }
                                    break;
                                }
                            }
                        }

                        // Await stream completion BEFORE emitting headers on an empty stream so
                        // pre-first-byte upstream failures can retry/failover cleanly (I-09, I-17).
                        let report = match completion {
                            Some(rx) => tokio::select! {
                                biased;
                                () = client_abort.cancelled() => {
                                    return UpstreamOutcome::Failed {
                                        status: 499,
                                        first_byte_emitted: latch.was_emitted(),
                                        actual_prompt_tokens: 0,
                                        actual_output_tokens: 0,
                                    };
                                }
                                res = rx => match res {
                                    Ok(report) => report,
                                    Err(_) => StreamUsageReport {
                                        actual_prompt_tokens: 0,
                                        actual_output_tokens: 0,
                                        error_status: Some(StatusCode::BAD_GATEWAY.as_u16()),
                                    },
                                },
                            },
                            None => StreamUsageReport::default(),
                        };
                        if let Some(err_status) = report.error_status {
                            return UpstreamOutcome::Failed {
                                status: err_status,
                                first_byte_emitted: latch.was_emitted(),
                                actual_prompt_tokens: report.actual_prompt_tokens,
                                actual_output_tokens: report.actual_output_tokens,
                            };
                        }
                        if !headers_sent
                            && !write_stream_headers(
                                &writer,
                                response.status,
                                content_type,
                                &latch,
                                &any_byte_written,
                                &mut client_abort,
                                write_timeout,
                            )
                            .await
                        {
                            return UpstreamOutcome::Failed {
                                status: 499,
                                first_byte_emitted: latch.was_emitted(),
                                actual_prompt_tokens: report.actual_prompt_tokens,
                                actual_output_tokens: report.actual_output_tokens,
                            };
                        }
                        UpstreamOutcome::Success {
                            value: DispatchPayload::Streamed,
                            actual_prompt_tokens: report.actual_prompt_tokens,
                            actual_output_tokens: report.actual_output_tokens,
                        }
                    }
                }
            }
        })
        .await;

    eof_watcher.abort();

    let mut guard = writer.lock().await;
    match dispatch_res {
        Ok(res) => match res.value {
            DispatchPayload::Unary {
                status,
                content_type,
                body,
            } => {
                let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
                let _ =
                    write_raw_response(&mut guard, code, content_type, &body, write_timeout).await;
            }
            DispatchPayload::Streamed => {}
        },
        Err(err) => {
            if !any_byte_written.load(Ordering::Acquire) {
                let code =
                    StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::BAD_GATEWAY);
                let _ = write_json_response(
                    &mut guard,
                    code,
                    redacted_route_error_json(&err),
                    write_timeout,
                )
                .await;
            }
        }
    }
    shutdown_writer(&mut guard, write_timeout).await;
}

fn translate_request_for_route<'a>(
    route: &GatewayRoute,
    payload: &'a [u8],
    canonical_model: &str,
    stream_hint: Option<bool>,
) -> Result<Cow<'a, [u8]>, ProtocolError> {
    if route.is_fast_path() {
        return translate_request(route, payload);
    }
    let mut canonical = codec_for(route.ingress).decode_request(payload)?;
    if canonical.model.is_empty() && !canonical_model.is_empty() {
        canonical.model = canonical_model.to_owned();
    }
    if let Some(stream) = stream_hint {
        canonical.stream = stream;
    }
    let encoded = codec_for(route.egress).encode_request(&canonical)?;
    Ok(Cow::Owned(encoded))
}

const fn stream_content_type(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Ollama => "application/x-ndjson",
        Dialect::OpenAi | Dialect::Anthropic | Dialect::Gemini => "text/event-stream",
    }
}

const fn redacted_route_error_json(err: &GatewayRouteError) -> &'static str {
    match err {
        GatewayRouteError::Unauthorized | GatewayRouteError::InvalidTenant => {
            r#"{"error":"unauthorized"}"#
        }
        GatewayRouteError::UnknownModel => r#"{"error":"unknown_model"}"#,
        GatewayRouteError::BudgetExceeded => r#"{"error":"budget_exceeded"}"#,
        GatewayRouteError::BudgetCapUnset
        | GatewayRouteError::BudgetStoreUnavailable
        | GatewayRouteError::NoEligibleCandidate
        | GatewayRouteError::RetriesExhausted { .. }
        | GatewayRouteError::SettlementFailed { .. }
        | GatewayRouteError::SettlementOutboxUnavailable { .. } => {
            r#"{"error":"service_unavailable"}"#
        }
        GatewayRouteError::UpstreamFailedAfterFirstByte { .. } => r#"{"error":"bad_gateway"}"#,
        GatewayRouteError::UpstreamNonRetryable { .. } => r#"{"error":"upstream_error"}"#,
        GatewayRouteError::PricingOverflow => r#"{"error":"internal_error"}"#,
        GatewayRouteError::InvalidRequest => r#"{"error":"invalid_request"}"#,
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_stream_chunk(
    writer: &Arc<Mutex<OwnedWriteHalf>>,
    headers_sent: &mut bool,
    status: u16,
    content_type: &'static str,
    chunk: &[u8],
    latch: &crate::routing::FirstByteLatch,
    any_byte_written: &AtomicBool,
    client_abort: &mut AbortSignal,
    write_timeout: Duration,
) -> bool {
    let mut guard = writer.lock().await;
    let write_fut = tokio::time::timeout(write_timeout, async {
        if !*headers_sent {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            let reason = code.canonical_reason().unwrap_or("OK");
            let head = format!(
                "HTTP/1.1 {} {reason}\r\nContent-Type: {content_type}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                code.as_u16()
            );
            guard.write_all(head.as_bytes()).await?;
            *headers_sent = true;
            any_byte_written.store(true, Ordering::Release);
            latch.mark_emitted();
        }
        guard.write_all(chunk).await?;
        guard.flush().await
    });
    tokio::select! {
        biased;
        () = client_abort.cancelled() => false,
        res = write_fut => matches!(res, Ok(Ok(()))),
    }
}

async fn write_stream_headers(
    writer: &Arc<Mutex<OwnedWriteHalf>>,
    status: u16,
    content_type: &'static str,
    latch: &crate::routing::FirstByteLatch,
    any_byte_written: &AtomicBool,
    client_abort: &mut AbortSignal,
    write_timeout: Duration,
) -> bool {
    let mut guard = writer.lock().await;
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let reason = code.canonical_reason().unwrap_or("OK");
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {content_type}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
        code.as_u16()
    );
    let write_fut = tokio::time::timeout(write_timeout, async {
        guard.write_all(head.as_bytes()).await?;
        guard.flush().await
    });
    let ok = tokio::select! {
        biased;
        () = client_abort.cancelled() => false,
        res = write_fut => matches!(res, Ok(Ok(()))),
    };
    if ok {
        any_byte_written.store(true, Ordering::Release);
        latch.mark_emitted();
    }
    ok
}

async fn write_json_response(
    writer: &mut OwnedWriteHalf,
    status: StatusCode,
    json: &str,
    write_timeout: Duration,
) -> std::io::Result<()> {
    write_raw_response(
        writer,
        status,
        "application/json",
        json.as_bytes(),
        write_timeout,
    )
    .await
}

async fn write_raw_response(
    writer: &mut OwnedWriteHalf,
    status: StatusCode,
    content_type: &str,
    body: &[u8],
    write_timeout: Duration,
) -> std::io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("OK");
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        body.len()
    );
    let write_fut = async {
        writer.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            writer.write_all(body).await?;
        }
        writer.flush().await
    };
    match tokio::time::timeout(write_timeout, write_fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "response write timed out",
        )),
    }
}

async fn shutdown_writer(writer: &mut OwnedWriteHalf, write_timeout: Duration) {
    let _ = tokio::time::timeout(write_timeout, writer.shutdown()).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpParseError {
    BadRequest,
    HeadersTooLarge,
    PayloadTooLarge,
    NotImplemented,
}

impl HttpParseError {
    const fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::HeadersTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::NotImplemented => StatusCode::NOT_IMPLEMENTED,
        }
    }

    const fn body(self) -> &'static str {
        match self {
            Self::BadRequest => r#"{"error":"bad_request"}"#,
            Self::HeadersTooLarge => r#"{"error":"headers_too_large"}"#,
            Self::PayloadTooLarge => r#"{"error":"payload_too_large"}"#,
            Self::NotImplemented => r#"{"error":"not_implemented"}"#,
        }
    }
}

async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<Option<Request<Vec<u8>>>, HttpParseError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > max_header_bytes {
            return Err(HttpParseError::HeadersTooLarge);
        }
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|_| HttpParseError::BadRequest)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(HttpParseError::BadRequest);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            if pos > max_header_bytes {
                return Err(HttpParseError::HeadersTooLarge);
            }
            break pos;
        }
        if buf.len() > max_header_bytes {
            return Err(HttpParseError::HeadersTooLarge);
        }
    };

    let header_block =
        std::str::from_utf8(&buf[..header_end - 4]).map_err(|_| HttpParseError::BadRequest)?;
    let mut lines = header_block.split("\r\n");
    let request_line = lines.next().ok_or(HttpParseError::BadRequest)?;
    let mut parts = request_line.split(' ');
    let method_str = parts.next().ok_or(HttpParseError::BadRequest)?;
    let target_str = parts.next().ok_or(HttpParseError::BadRequest)?;
    let version_str = parts.next().ok_or(HttpParseError::BadRequest)?;
    if parts.next().is_some() || !matches!(version_str, "HTTP/1.1" | "HTTP/1.0") {
        return Err(HttpParseError::BadRequest);
    }

    let method =
        Method::from_bytes(method_str.as_bytes()).map_err(|_| HttpParseError::BadRequest)?;
    let uri = target_str
        .parse::<Uri>()
        .map_err(|_| HttpParseError::BadRequest)?;

    let mut builder = Request::builder().method(method).uri(uri);
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut saw_transfer_encoding = false;

    for line in lines {
        let (raw_name, raw_value) = line.split_once(':').ok_or(HttpParseError::BadRequest)?;
        if raw_name.is_empty()
            || raw_name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(HttpParseError::BadRequest);
        }
        let name =
            HeaderName::from_bytes(raw_name.as_bytes()).map_err(|_| HttpParseError::BadRequest)?;
        let value_str = raw_value.trim();
        let value = HeaderValue::from_str(value_str).map_err(|_| HttpParseError::BadRequest)?;

        if name == http::header::CONTENT_LENGTH {
            if value_str.is_empty() || !value_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpParseError::BadRequest);
            }
            let parsed = value_str
                .parse::<usize>()
                .map_err(|_| HttpParseError::BadRequest)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(HttpParseError::BadRequest);
            }
            content_length = Some(parsed);
        } else if name == http::header::TRANSFER_ENCODING {
            if saw_transfer_encoding {
                return Err(HttpParseError::BadRequest);
            }
            saw_transfer_encoding = true;
            if value_str.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(HttpParseError::NotImplemented);
            }
        }

        if let Some(headers) = builder.headers_mut() {
            headers.append(name, value);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(HttpParseError::BadRequest);
    }

    let mut remaining = buf.split_off(header_end);
    let body = if is_chunked {
        read_chunked_body(reader, &mut remaining, max_body_bytes).await?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(HttpParseError::PayloadTooLarge);
        }
        read_fixed_body(reader, remaining, len).await?
    } else {
        Vec::new()
    };

    let req = builder.body(body).map_err(|_| HttpParseError::BadRequest)?;
    Ok(Some(req))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn read_fixed_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut body: Vec<u8>,
    expected_len: usize,
) -> Result<Vec<u8>, HttpParseError> {
    if body.len() >= expected_len {
        body.truncate(expected_len);
        return Ok(body);
    }
    body.reserve(expected_len - body.len());
    let mut tmp = [0u8; 4096];
    while body.len() < expected_len {
        let need = (expected_len - body.len()).min(tmp.len());
        let n = reader
            .read(&mut tmp[..need])
            .await
            .map_err(|_| HttpParseError::BadRequest)?;
        if n == 0 {
            return Err(HttpParseError::BadRequest);
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Ok(body)
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > MAX_CHUNK_LINE_BYTES {
                return Err(HttpParseError::BadRequest);
            }
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|_| HttpParseError::BadRequest)?;
            if n == 0 {
                return Err(HttpParseError::BadRequest);
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line =
            std::str::from_utf8(&buf[..line_end]).map_err(|_| HttpParseError::BadRequest)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpParseError::BadRequest);
        }
        let chunk_len =
            usize::from_str_radix(size_hex, 16).map_err(|_| HttpParseError::BadRequest)?;
        buf.drain(..line_end + 2);

        if chunk_len == 0 {
            // Drain optional trailing headers ending with CRLF.
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    return Ok(out);
                }
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.drain(..pos + 4);
                    return Ok(out);
                }
                if buf.len() > MAX_CHUNK_LINE_BYTES {
                    return Err(HttpParseError::BadRequest);
                }
                let n = reader
                    .read(&mut tmp)
                    .await
                    .map_err(|_| HttpParseError::BadRequest)?;
                if n == 0 {
                    return Err(HttpParseError::BadRequest);
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        if out
            .len()
            .checked_add(chunk_len)
            .is_none_or(|total| total > max_body_bytes)
        {
            return Err(HttpParseError::PayloadTooLarge);
        }

        let need_total = chunk_len
            .checked_add(2)
            .ok_or(HttpParseError::PayloadTooLarge)?;
        while buf.len() < need_total {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|_| HttpParseError::BadRequest)?;
            if n == 0 {
                return Err(HttpParseError::BadRequest);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[chunk_len..need_total] != b"\r\n" {
            return Err(HttpParseError::BadRequest);
        }
        out.extend_from_slice(&buf[..chunk_len]);
        buf.drain(..need_total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn base_env() -> HashMap<&'static str, String> {
        let mut env = HashMap::new();
        env.insert("KAIREM_GATEWAY_BIND_ADDR", "127.0.0.1:9090".to_owned());
        env.insert(
            "REDIS_URL",
            "redis://:super_secret_redis_pw@127.0.0.1:6379/0".to_owned(),
        );
        env.insert(
            "DATABASE_URL",
            "postgres://kairem:super_secret_pg_pw@127.0.0.1:5432/kairem".to_owned(),
        );
        env
    }

    #[test]
    fn config_from_env_validates_and_redacts_secrets() {
        let env = base_env();
        let cfg =
            GatewayServerConfig::from_env_with(|k| env.get(k).cloned()).expect("valid config");
        assert_eq!(
            cfg.bind_addr,
            "127.0.0.1:9090".parse::<SocketAddr>().unwrap()
        );
        assert!(cfg.has_redis_url());
        assert!(cfg.has_database_url());
        assert_eq!(cfg.reconcile_interval_ms, DEFAULT_RECONCILE_INTERVAL_MS);

        let dbg = format!("{cfg:?}");
        let summary = cfg.redacted_summary();
        assert!(!dbg.contains("super_secret_redis_pw"));
        assert!(!dbg.contains("super_secret_pg_pw"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!summary.contains("super_secret_redis_pw"));
        assert!(!summary.contains("super_secret_pg_pw"));
        assert!(summary.contains("redis=configured"));
        assert!(summary.contains("database=configured"));
    }

    #[test]
    fn config_from_env_rejects_missing_and_placeholder_secrets_without_leaking_values() {
        let mut env = base_env();
        env.remove("REDIS_URL");
        assert_eq!(
            GatewayServerConfig::from_env_with(|k| env.get(k).cloned()),
            Err(ServerConfigError::MissingEnvVar("REDIS_URL"))
        );

        let mut env = base_env();
        env.insert(
            "DATABASE_URL",
            "postgres://kairem:changeme-local-postgres-password@localhost:5432/kairem".to_owned(),
        );
        let err = GatewayServerConfig::from_env_with(|k| env.get(k).cloned())
            .expect_err("placeholder must fail closed");
        assert_eq!(err, ServerConfigError::PlaceholderSecret("DATABASE_URL"));
        assert!(!err.to_string().contains("changeme-local-postgres-password"));

        let mut env = base_env();
        env.insert(
            "KAIREM_API_KEY_HMAC_SECRET",
            "replace-with-64-char-hex-secret".to_owned(),
        );
        assert_eq!(
            GatewayServerConfig::from_env_with(|k| env.get(k).cloned()),
            Err(ServerConfigError::PlaceholderSecret(
                "KAIREM_API_KEY_HMAC_SECRET"
            ))
        );

        let mut env = base_env();
        env.insert("KAIREM_RECONCILE_INTERVAL_MS", "1".to_owned());
        let clamped =
            GatewayServerConfig::from_env_with(|k| env.get(k).cloned()).expect("clamped interval");
        assert_eq!(clamped.reconcile_interval_ms, MIN_RECONCILE_INTERVAL_MS);
    }

    #[test]
    fn route_matching_covers_all_dialects_and_probes() {
        assert_eq!(
            match_route(&Method::GET, &"/healthz".parse().unwrap()),
            MatchedRoute::Healthz
        );
        assert_eq!(
            match_route(&Method::GET, &"/readyz".parse().unwrap()),
            MatchedRoute::Readyz
        );
        assert_eq!(
            match_route(&Method::POST, &"/v1/chat/completions".parse().unwrap()),
            MatchedRoute::Inference {
                dialect: Dialect::OpenAi,
                path_model: None,
                stream_hint: None,
            }
        );
        assert_eq!(
            match_route(&Method::POST, &"/v1/messages".parse().unwrap()),
            MatchedRoute::Inference {
                dialect: Dialect::Anthropic,
                path_model: None,
                stream_hint: None,
            }
        );
        assert_eq!(
            match_route(&Method::POST, &"/api/chat".parse().unwrap()),
            MatchedRoute::Inference {
                dialect: Dialect::Ollama,
                path_model: None,
                stream_hint: None,
            }
        );
        assert_eq!(
            match_route(
                &Method::POST,
                &"/v1beta/models/gemini-2.5-pro:generateContent"
                    .parse()
                    .unwrap()
            ),
            MatchedRoute::Inference {
                dialect: Dialect::Gemini,
                path_model: Some("gemini-2.5-pro".to_owned()),
                stream_hint: Some(false),
            }
        );
        assert_eq!(
            match_route(
                &Method::POST,
                &"/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
                    .parse()
                    .unwrap()
            ),
            MatchedRoute::Inference {
                dialect: Dialect::Gemini,
                path_model: Some("gemini-2.5-pro".to_owned()),
                stream_hint: Some(true),
            }
        );
        assert_eq!(
            match_route(&Method::GET, &"/v1/chat/completions".parse().unwrap()),
            MatchedRoute::MethodNotAllowed
        );
        assert_eq!(
            match_route(&Method::GET, &"/unknown".parse().unwrap()),
            MatchedRoute::NotFound
        );
    }
}
