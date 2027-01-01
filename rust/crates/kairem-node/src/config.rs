//! Validated configuration, loopback enforcement, PEM loading, and reconnect backoff for `kairem-node`.

use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec, MAX_REGISTERED_MODELS};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName,
};
use url::Url;
use zeroize::Zeroizing;

/// Default initial reconnect backoff delay in milliseconds.
pub const DEFAULT_RECONNECT_BASE_MS: u64 = 100;

/// Default maximum reconnect backoff delay in milliseconds.
pub const DEFAULT_RECONNECT_MAX_MS: u64 = 2_000;

/// Hard upper cap for reconnect backoff delay in milliseconds.
pub const MAX_RECONNECT_DELAY_MS: u64 = 4_500;

/// Default heartbeat inactivity timeout in milliseconds.
pub const DEFAULT_HEARTBEAT_TIMEOUT_MS: u64 = 45_000;

/// Default maximum concurrent inference streams handled by a node.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 32;

/// Hard upper cap for concurrent inference streams on a node.
pub const MAX_CONCURRENT_STREAMS_LIMIT: usize = 64;

/// Default TCP connect timeout to a local loopback inference backend in milliseconds.
pub const DEFAULT_BRIDGE_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Default timeout for writing the request and reading HTTP response headers from a local backend in milliseconds.
pub const DEFAULT_BRIDGE_RESPONSE_HEADERS_TIMEOUT_MS: u64 = 30_000;

/// Default per-chunk idle read timeout while streaming from a local backend in milliseconds.
pub const DEFAULT_BRIDGE_CHUNK_IDLE_TIMEOUT_MS: u64 = 60_000;

/// Default total wall-clock timeout for a single local inference stream in milliseconds.
pub const DEFAULT_BRIDGE_TOTAL_STREAM_TIMEOUT_MS: u64 = 240_000;

const MAX_NODE_TOKEN_LEN: usize = 4_096;

/// Timeout configuration for outbound loopback HTTP/1.1 streaming to local inference engines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalBridgeTimeouts {
    pub connect_ms: u64,
    pub response_headers_ms: u64,
    pub chunk_idle_ms: u64,
    pub total_stream_ms: u64,
}

impl Default for LocalBridgeTimeouts {
    fn default() -> Self {
        Self {
            connect_ms: DEFAULT_BRIDGE_CONNECT_TIMEOUT_MS,
            response_headers_ms: DEFAULT_BRIDGE_RESPONSE_HEADERS_TIMEOUT_MS,
            chunk_idle_ms: DEFAULT_BRIDGE_CHUNK_IDLE_TIMEOUT_MS,
            total_stream_ms: DEFAULT_BRIDGE_TOTAL_STREAM_TIMEOUT_MS,
        }
    }
}

impl LocalBridgeTimeouts {
    /// Validates that every configured bridge timeout is strictly greater than zero.
    pub const fn validate(&self) -> Result<(), ConfigError> {
        if self.connect_ms == 0
            || self.response_headers_ms == 0
            || self.chunk_idle_ms == 0
            || self.total_stream_ms == 0
        {
            return Err(ConfigError::InvalidBridgeTimeouts);
        }
        Ok(())
    }
}

/// Redacted configuration errors returned by `kairem-node` (`I-01`, `I-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidGatewayUrl,
    InvalidTlsSni,
    InvalidNodeToken,
    MissingClientCertificate,
    InvalidClientCertificate,
    InvalidPrivateKey,
    MissingGatewayCaRoots,
    InvalidGatewayCaRoots,
    InvalidBackendUrl,
    NonLoopbackBackend,
    EmptyBackends,
    DuplicateBackend,
    EmptyModels,
    TooManyModels,
    InvalidModelSpec,
    DuplicateModelId,
    MissingBackendForModel,
    InvalidReconnectBounds,
    InvalidHeartbeatTimeout,
    InvalidMaxConcurrentStreams,
    InvalidBridgeTimeouts,
    MissingEnvVar(&'static str),
    InvalidEnvVar(&'static str),
    Io(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGatewayUrl => {
                f.write_str("gateway endpoint must be a valid wss:// URL without credentials")
            }
            Self::InvalidTlsSni => f.write_str("invalid TLS server name override"),
            Self::InvalidNodeToken => {
                f.write_str("node token must be non-empty printable ASCII without whitespace")
            }
            Self::MissingClientCertificate => {
                f.write_str("at least one client mTLS certificate is required")
            }
            Self::InvalidClientCertificate => f.write_str("invalid client mTLS certificate PEM/DER"),
            Self::InvalidPrivateKey => f.write_str("invalid client mTLS private key PEM/DER"),
            Self::MissingGatewayCaRoots => {
                f.write_str("at least one gateway CA root certificate is required")
            }
            Self::InvalidGatewayCaRoots => f.write_str("invalid gateway CA root PEM/DER"),
            Self::InvalidBackendUrl => {
                f.write_str("local backend URL must be valid http:// loopback URL without credentials, query, or fragment")
            }
            Self::NonLoopbackBackend => {
                f.write_str("local backend host must be strictly loopback (localhost, 127.0.0.1, or ::1)")
            }
            Self::EmptyBackends => f.write_str("at least one local backend must be configured"),
            Self::DuplicateBackend => f.write_str("duplicate local backend kind in configuration"),
            Self::EmptyModels => f.write_str("at least one local model must be configured"),
            Self::TooManyModels => f.write_str("configured model count exceeds protocol limit"),
            Self::InvalidModelSpec => f.write_str("invalid local model specification"),
            Self::DuplicateModelId => f.write_str("duplicate model identifier in configuration"),
            Self::MissingBackendForModel => {
                f.write_str("configured model references a local backend kind that is not configured")
            }
            Self::InvalidReconnectBounds => {
                f.write_str("reconnect backoff bounds must satisfy 0 < base_ms <= max_ms <= 4500")
            }
            Self::InvalidHeartbeatTimeout => {
                f.write_str("heartbeat timeout must be greater than zero")
            }
            Self::InvalidMaxConcurrentStreams => {
                f.write_str("max concurrent streams must be between 1 and 64")
            }
            Self::InvalidBridgeTimeouts => {
                f.write_str("local bridge timeouts must all be greater than zero")
            }
            Self::MissingEnvVar(name) => write!(f, "missing required environment variable {name}"),
            Self::InvalidEnvVar(name) => write!(f, "invalid value for environment variable {name}"),
            Self::Io(ctx) => write!(f, "configuration I/O error: {ctx}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Returns `true` if and only if `host` is a strict loopback literal (`localhost`, `127.0.0.1`,
/// `::1`, or `[::1]`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
        || host.eq_ignore_ascii_case("localhost")
}

/// Computes a saturating exponential reconnect backoff delay clamped to `[base_ms, max_ms]`.
#[must_use]
pub fn compute_reconnect_delay_ms(attempt: u32, base_ms: u64, max_ms: u64) -> u64 {
    if base_ms >= max_ms {
        return max_ms;
    }
    let shift = attempt.min(63);
    let factor = 1u64 << shift;
    base_ms.saturating_mul(factor).min(max_ms)
}

/// Encoding format of a client mTLS private key stored in DER form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateKeyKind {
    Pkcs8,
    Sec1,
    Pkcs1,
}

/// Parses one or more X.509 certificates from PEM-encoded bytes.
pub fn parse_cert_chain_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|_| ConfigError::InvalidClientCertificate)?;
        if cert.as_ref().is_empty() {
            return Err(ConfigError::InvalidClientCertificate);
        }
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ConfigError::MissingClientCertificate);
    }
    Ok(certs)
}

/// Parses a PKCS#8, SEC1 (EC), or PKCS#1 (RSA) private key from PEM-encoded bytes into a
/// zeroizing DER buffer.
pub fn parse_private_key_pem(
    pem: &[u8],
) -> Result<(PrivateKeyKind, Zeroizing<Vec<u8>>), ConfigError> {
    let key = PrivateKeyDer::from_pem_slice(pem).map_err(|_| ConfigError::InvalidPrivateKey)?;
    let (kind, der) = match key {
        PrivateKeyDer::Pkcs8(inner) => (
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(inner.secret_pkcs8_der().to_vec()),
        ),
        PrivateKeyDer::Sec1(inner) => (
            PrivateKeyKind::Sec1,
            Zeroizing::new(inner.secret_sec1_der().to_vec()),
        ),
        PrivateKeyDer::Pkcs1(inner) => (
            PrivateKeyKind::Pkcs1,
            Zeroizing::new(inner.secret_pkcs1_der().to_vec()),
        ),
        _ => return Err(ConfigError::InvalidPrivateKey),
    };
    if der.is_empty() {
        return Err(ConfigError::InvalidPrivateKey);
    }
    Ok((kind, der))
}

/// Validated outbound `wss://` endpoint for the remote Kairem Gateway tunnel hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayEndpointConfig {
    url: String,
    host: String,
    port: u16,
    tls_sni: Option<String>,
}

impl GatewayEndpointConfig {
    /// Parses and validates a `wss://` gateway URL and optional TLS SNI override.
    pub fn parse(raw_url: &str, tls_sni: Option<String>) -> Result<Self, ConfigError> {
        let bytes = raw_url.as_bytes();
        let Some(prefix) = bytes.get(..6) else {
            return Err(ConfigError::InvalidGatewayUrl);
        };
        if !prefix.eq_ignore_ascii_case(b"wss://") || bytes.get(6).is_none_or(|&b| b == b'/') {
            return Err(ConfigError::InvalidGatewayUrl);
        }
        let parsed = Url::parse(raw_url).map_err(|_| ConfigError::InvalidGatewayUrl)?;
        if parsed.scheme() != "wss" {
            return Err(ConfigError::InvalidGatewayUrl);
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ConfigError::InvalidGatewayUrl);
        }

        let raw_host = parsed.host_str().ok_or(ConfigError::InvalidGatewayUrl)?;
        if raw_host.is_empty() {
            return Err(ConfigError::InvalidGatewayUrl);
        }
        let host = strip_ipv6_brackets(raw_host).to_owned();
        if host.is_empty() {
            return Err(ConfigError::InvalidGatewayUrl);
        }

        let port = parsed.port_or_known_default().unwrap_or(443);
        if port == 0 {
            return Err(ConfigError::InvalidGatewayUrl);
        }

        let normalized_sni = match tls_sni {
            Some(sni) => {
                if sni.is_empty() || sni.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
                    return Err(ConfigError::InvalidTlsSni);
                }
                ServerName::try_from(sni.clone()).map_err(|_| ConfigError::InvalidTlsSni)?;
                Some(sni)
            }
            None => {
                ServerName::try_from(host.clone()).map_err(|_| ConfigError::InvalidGatewayUrl)?;
                None
            }
        };

        Ok(Self {
            url: parsed.into(),
            host,
            port,
            tls_sni: normalized_sni,
        })
    }

    /// Returns the normalized `wss://` URL string.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the validated gateway host (IPv6 brackets stripped for socket connect).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the validated gateway TCP port (defaults to `443`).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the optional TLS SNI override (useful for loopback/IP test certificates).
    #[must_use]
    pub fn tls_sni(&self) -> Option<&str> {
        self.tls_sni.as_deref()
    }

    /// Builds the `rustls_pki_types::ServerName` used during outbound mTLS handshake.
    pub fn effective_server_name(&self) -> Result<ServerName<'static>, ConfigError> {
        let target = self.tls_sni.as_deref().unwrap_or(self.host.as_str());
        ServerName::try_from(target.to_owned()).map_err(|_| ConfigError::InvalidTlsSni)
    }
}

/// Validated loopback-only configuration for a local inference engine (Ollama or OpenAI-compatible).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalBackendConfig {
    backend: LocalBackendKind,
    url: String,
    socket_addr: SocketAddr,
    base_path: String,
}

impl LocalBackendConfig {
    /// Parses and validates a strictly loopback `http://` backend URL.
    pub fn parse(backend: LocalBackendKind, raw_url: &str) -> Result<Self, ConfigError> {
        let bytes = raw_url.as_bytes();
        let Some(prefix) = bytes.get(..7) else {
            return Err(ConfigError::InvalidBackendUrl);
        };
        if !prefix.eq_ignore_ascii_case(b"http://") || bytes.get(7).is_none_or(|&b| b == b'/') {
            return Err(ConfigError::InvalidBackendUrl);
        }
        let parsed = Url::parse(raw_url).map_err(|_| ConfigError::InvalidBackendUrl)?;
        if parsed.scheme() != "http" {
            return Err(ConfigError::InvalidBackendUrl);
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ConfigError::InvalidBackendUrl);
        }

        let host = parsed.host_str().ok_or(ConfigError::InvalidBackendUrl)?;
        if !is_loopback_host(host) {
            return Err(ConfigError::NonLoopbackBackend);
        }

        let port = parsed
            .port_or_known_default()
            .ok_or(ConfigError::InvalidBackendUrl)?;
        if port == 0 {
            return Err(ConfigError::InvalidBackendUrl);
        }

        let socket_addr = if matches!(host, "::1" | "[::1]") {
            SocketAddr::from((Ipv6Addr::LOCALHOST, port))
        } else {
            SocketAddr::from((Ipv4Addr::LOCALHOST, port))
        };

        let base_path = parsed.path().trim_end_matches('/').to_owned();
        if base_path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || b == b'?' || b == b'#')
        {
            return Err(ConfigError::InvalidBackendUrl);
        }

        Ok(Self {
            backend,
            url: parsed.into(),
            socket_addr,
            base_path,
        })
    }

    /// Returns the local inference runtime dialect kind.
    #[must_use]
    pub const fn backend(&self) -> LocalBackendKind {
        self.backend
    }

    /// Returns the normalized loopback URL string.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the concrete loopback `SocketAddr` (`127.0.0.1:<port>` or `[::1]:<port>`).
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        self.socket_addr
    }

    /// Returns the normalized base path with any trailing `/` stripped.
    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Returns the HTTP `Host` header value matching [`Self::socket_addr`].
    #[must_use]
    pub fn host_header_value(&self) -> String {
        match self.socket_addr {
            SocketAddr::V4(addr) => format!("{}:{}", addr.ip(), addr.port()),
            SocketAddr::V6(addr) => format!("[{}]:{}", addr.ip(), addr.port()),
        }
    }
}

/// Complete, validated runtime configuration for a `kairem-node` agent.
///
/// `fmt::Debug` redacts `node_token`, private key DER bytes, and certificate DER bytes (`I-02`).
#[derive(Clone)]
pub struct NodeConfig {
    gateway: GatewayEndpointConfig,
    node_token: Zeroizing<String>,
    client_cert_chain: Vec<CertificateDer<'static>>,
    client_key_kind: PrivateKeyKind,
    client_key_der: Zeroizing<Vec<u8>>,
    gateway_ca_roots: Vec<CertificateDer<'static>>,
    backends: Vec<LocalBackendConfig>,
    models: Vec<LocalModelSpec>,
    reconnect_base_ms: u64,
    reconnect_max_ms: u64,
    heartbeat_timeout_ms: u64,
    max_concurrent_streams: usize,
    bridge_timeouts: LocalBridgeTimeouts,
}

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("gateway", &self.gateway)
            .field("node_token", &"[REDACTED]")
            .field("client_cert_count", &self.client_cert_chain.len())
            .field("client_key_kind", &self.client_key_kind)
            .field("client_key_der", &"[REDACTED]")
            .field("gateway_ca_root_count", &self.gateway_ca_roots.len())
            .field("backends", &self.backends)
            .field("models", &self.models)
            .field("reconnect_base_ms", &self.reconnect_base_ms)
            .field("reconnect_max_ms", &self.reconnect_max_ms)
            .field("heartbeat_timeout_ms", &self.heartbeat_timeout_ms)
            .field("max_concurrent_streams", &self.max_concurrent_streams)
            .field("bridge_timeouts", &self.bridge_timeouts)
            .finish()
    }
}

impl NodeConfig {
    /// Validates and constructs a [`NodeConfig`] using default timing and concurrency limits.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        gateway: GatewayEndpointConfig,
        node_token: Zeroizing<String>,
        client_cert_chain: Vec<CertificateDer<'static>>,
        client_key_kind: PrivateKeyKind,
        client_key_der: Zeroizing<Vec<u8>>,
        gateway_ca_roots: Vec<CertificateDer<'static>>,
        backends: Vec<LocalBackendConfig>,
        models: Vec<LocalModelSpec>,
    ) -> Result<Self, ConfigError> {
        let cfg = Self {
            gateway,
            node_token,
            client_cert_chain,
            client_key_kind,
            client_key_der,
            gateway_ca_roots,
            backends,
            models,
            reconnect_base_ms: DEFAULT_RECONNECT_BASE_MS,
            reconnect_max_ms: DEFAULT_RECONNECT_MAX_MS,
            heartbeat_timeout_ms: DEFAULT_HEARTBEAT_TIMEOUT_MS,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            bridge_timeouts: LocalBridgeTimeouts::default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Overrides the reconnect exponential backoff bounds (`0 < base_ms <= max_ms <= 4500`).
    pub fn with_reconnect_bounds(mut self, base_ms: u64, max_ms: u64) -> Result<Self, ConfigError> {
        validate_reconnect_bounds(base_ms, max_ms)?;
        self.reconnect_base_ms = base_ms;
        self.reconnect_max_ms = max_ms;
        Ok(self)
    }

    /// Overrides the heartbeat inactivity timeout in milliseconds (`> 0`).
    pub fn with_heartbeat_timeout_ms(mut self, timeout_ms: u64) -> Result<Self, ConfigError> {
        if timeout_ms == 0 {
            return Err(ConfigError::InvalidHeartbeatTimeout);
        }
        self.heartbeat_timeout_ms = timeout_ms;
        Ok(self)
    }

    /// Overrides the maximum concurrent streams limit (`1..=64`).
    pub fn with_max_concurrent_streams(mut self, max_streams: usize) -> Result<Self, ConfigError> {
        if max_streams == 0 || max_streams > MAX_CONCURRENT_STREAMS_LIMIT {
            return Err(ConfigError::InvalidMaxConcurrentStreams);
        }
        self.max_concurrent_streams = max_streams;
        Ok(self)
    }

    /// Overrides the local loopback inference bridge timeouts (all fields must be `> 0`).
    pub fn with_bridge_timeouts(
        mut self,
        timeouts: LocalBridgeTimeouts,
    ) -> Result<Self, ConfigError> {
        timeouts.validate()?;
        self.bridge_timeouts = timeouts;
        Ok(self)
    }

    /// Loads configuration from PEM buffers and an environment lookup function.
    ///
    /// Environment variables:
    /// - `KAIREM_GATEWAY_URL` (required `wss://` URL)
    /// - `KAIREM_GATEWAY_TLS_SNI` (optional TLS SNI override)
    /// - `KAIREM_NODE_TOKEN` (required bearer token)
    /// - `KAIREM_OLLAMA_URL` (optional loopback Ollama URL)
    /// - `KAIREM_OPENAI_URL` (optional loopback OpenAI-compatible URL)
    /// - `KAIREM_NODE_MODELS_JSON` (required JSON array of `LocalModelSpec`)
    /// - `KAIREM_RECONNECT_BASE_MS` (optional `u64`, default `100`)
    /// - `KAIREM_RECONNECT_MAX_MS` (optional `u64`, default `2000`)
    /// - `KAIREM_HEARTBEAT_TIMEOUT_MS` (optional `u64`, default `45000`)
    /// - `KAIREM_MAX_CONCURRENT_STREAMS` (optional `usize`, default `32`)
    pub fn from_pem_and_env(
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        gateway_ca_pem: &[u8],
        env_fn: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let gateway_url =
            env_fn("KAIREM_GATEWAY_URL").ok_or(ConfigError::MissingEnvVar("KAIREM_GATEWAY_URL"))?;
        let tls_sni = env_fn("KAIREM_GATEWAY_TLS_SNI").filter(|s| !s.is_empty());
        let gateway = GatewayEndpointConfig::parse(&gateway_url, tls_sni)?;

        let node_token = Zeroizing::new(
            env_fn("KAIREM_NODE_TOKEN").ok_or(ConfigError::MissingEnvVar("KAIREM_NODE_TOKEN"))?,
        );

        let client_cert_chain = parse_cert_chain_pem(client_cert_pem)?;
        let (client_key_kind, client_key_der) = parse_private_key_pem(client_key_pem)?;
        let gateway_ca_roots = parse_cert_chain_pem(gateway_ca_pem).map_err(|err| match err {
            ConfigError::MissingClientCertificate => ConfigError::MissingGatewayCaRoots,
            _ => ConfigError::InvalidGatewayCaRoots,
        })?;

        let mut backends = Vec::new();
        if let Some(url) = env_fn("KAIREM_OLLAMA_URL").filter(|s| !s.is_empty()) {
            backends.push(LocalBackendConfig::parse(LocalBackendKind::Ollama, &url)?);
        }
        if let Some(url) = env_fn("KAIREM_OPENAI_URL").filter(|s| !s.is_empty()) {
            backends.push(LocalBackendConfig::parse(
                LocalBackendKind::OpenAiCompatible,
                &url,
            )?);
        }

        let models_json = env_fn("KAIREM_NODE_MODELS_JSON")
            .ok_or(ConfigError::MissingEnvVar("KAIREM_NODE_MODELS_JSON"))?;
        let models: Vec<LocalModelSpec> = serde_json::from_str(&models_json)
            .map_err(|_| ConfigError::InvalidEnvVar("KAIREM_NODE_MODELS_JSON"))?;

        let reconnect_base_ms = parse_optional_u64(
            env_fn("KAIREM_RECONNECT_BASE_MS"),
            DEFAULT_RECONNECT_BASE_MS,
            "KAIREM_RECONNECT_BASE_MS",
        )?;
        let reconnect_max_ms = parse_optional_u64(
            env_fn("KAIREM_RECONNECT_MAX_MS"),
            DEFAULT_RECONNECT_MAX_MS,
            "KAIREM_RECONNECT_MAX_MS",
        )?;
        let heartbeat_timeout_ms = parse_optional_u64(
            env_fn("KAIREM_HEARTBEAT_TIMEOUT_MS"),
            DEFAULT_HEARTBEAT_TIMEOUT_MS,
            "KAIREM_HEARTBEAT_TIMEOUT_MS",
        )?;
        let max_concurrent_streams = parse_optional_usize(
            env_fn("KAIREM_MAX_CONCURRENT_STREAMS"),
            DEFAULT_MAX_CONCURRENT_STREAMS,
            "KAIREM_MAX_CONCURRENT_STREAMS",
        )?;

        Self::new(
            gateway,
            node_token,
            client_cert_chain,
            client_key_kind,
            client_key_der,
            gateway_ca_roots,
            backends,
            models,
        )?
        .with_reconnect_bounds(reconnect_base_ms, reconnect_max_ms)?
        .with_heartbeat_timeout_ms(heartbeat_timeout_ms)?
        .with_max_concurrent_streams(max_concurrent_streams)
    }

    /// Loads configuration from process environment variables and PEM file paths
    /// (`KAIREM_NODE_CERT_PATH`, `KAIREM_NODE_KEY_PATH`, `KAIREM_GATEWAY_CA_PATH`).
    pub fn from_env() -> Result<Self, ConfigError> {
        let cert_path = std::env::var("KAIREM_NODE_CERT_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingEnvVar("KAIREM_NODE_CERT_PATH"))?;
        let key_path = std::env::var("KAIREM_NODE_KEY_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingEnvVar("KAIREM_NODE_KEY_PATH"))?;
        let ca_path = std::env::var("KAIREM_GATEWAY_CA_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingEnvVar("KAIREM_GATEWAY_CA_PATH"))?;

        let cert_pem = std::fs::read(cert_path)
            .map_err(|_| ConfigError::Io("failed to read client certificate PEM"))?;
        let key_pem = Zeroizing::new(
            std::fs::read(key_path)
                .map_err(|_| ConfigError::Io("failed to read client private key PEM"))?,
        );
        let ca_pem = std::fs::read(ca_path)
            .map_err(|_| ConfigError::Io("failed to read gateway CA root PEM"))?;

        Self::from_pem_and_env(&cert_pem, &key_pem, &ca_pem, |name| {
            std::env::var(name).ok()
        })
    }

    /// Validates all fields and cross-field invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_node_token(&self.node_token)?;
        if self.client_cert_chain.is_empty() {
            return Err(ConfigError::MissingClientCertificate);
        }
        if self
            .client_cert_chain
            .iter()
            .any(|cert| cert.as_ref().is_empty())
        {
            return Err(ConfigError::InvalidClientCertificate);
        }
        if self.client_key_der.is_empty() {
            return Err(ConfigError::InvalidPrivateKey);
        }
        if self.gateway_ca_roots.is_empty() {
            return Err(ConfigError::MissingGatewayCaRoots);
        }
        if self
            .gateway_ca_roots
            .iter()
            .any(|cert| cert.as_ref().is_empty())
        {
            return Err(ConfigError::InvalidGatewayCaRoots);
        }
        if self.backends.is_empty() {
            return Err(ConfigError::EmptyBackends);
        }

        let mut backend_kinds = HashSet::with_capacity(self.backends.len());
        for backend in &self.backends {
            if !backend_kinds.insert(backend.backend) {
                return Err(ConfigError::DuplicateBackend);
            }
        }

        if self.models.is_empty() {
            return Err(ConfigError::EmptyModels);
        }
        if self.models.len() > MAX_REGISTERED_MODELS {
            return Err(ConfigError::TooManyModels);
        }

        let mut seen_models = HashSet::with_capacity(self.models.len());
        for model in &self.models {
            model
                .validate()
                .map_err(|_| ConfigError::InvalidModelSpec)?;
            if !seen_models.insert(model.model_id.as_str()) {
                return Err(ConfigError::DuplicateModelId);
            }
            if !backend_kinds.contains(&model.backend) {
                return Err(ConfigError::MissingBackendForModel);
            }
        }

        validate_reconnect_bounds(self.reconnect_base_ms, self.reconnect_max_ms)?;
        if self.heartbeat_timeout_ms == 0 {
            return Err(ConfigError::InvalidHeartbeatTimeout);
        }
        if self.max_concurrent_streams == 0
            || self.max_concurrent_streams > MAX_CONCURRENT_STREAMS_LIMIT
        {
            return Err(ConfigError::InvalidMaxConcurrentStreams);
        }
        self.bridge_timeouts.validate()?;
        Ok(())
    }

    #[must_use]
    pub fn gateway(&self) -> &GatewayEndpointConfig {
        &self.gateway
    }

    #[must_use]
    pub fn node_token(&self) -> &str {
        &self.node_token
    }

    #[must_use]
    pub fn client_cert_chain(&self) -> &[CertificateDer<'static>] {
        &self.client_cert_chain
    }

    #[must_use]
    pub fn gateway_ca_roots(&self) -> &[CertificateDer<'static>] {
        &self.gateway_ca_roots
    }

    /// Reconstructs an owned `PrivateKeyDer<'static>` for `rustls::ClientConfig`.
    pub fn build_private_key_der(&self) -> Result<PrivateKeyDer<'static>, ConfigError> {
        if self.client_key_der.is_empty() {
            return Err(ConfigError::InvalidPrivateKey);
        }
        let cloned = self.client_key_der.as_slice().to_vec();
        Ok(match self.client_key_kind {
            PrivateKeyKind::Pkcs8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cloned)),
            PrivateKeyKind::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(cloned)),
            PrivateKeyKind::Pkcs1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(cloned)),
        })
    }

    #[must_use]
    pub fn backends(&self) -> &[LocalBackendConfig] {
        &self.backends
    }

    #[must_use]
    pub fn backend_for(&self, kind: LocalBackendKind) -> Option<&LocalBackendConfig> {
        self.backends.iter().find(|b| b.backend == kind)
    }

    #[must_use]
    pub fn models(&self) -> &[LocalModelSpec] {
        &self.models
    }

    #[must_use]
    pub fn find_model(&self, model_id: &str) -> Option<&LocalModelSpec> {
        self.models.iter().find(|m| m.model_id == model_id)
    }

    #[must_use]
    pub const fn reconnect_base_ms(&self) -> u64 {
        self.reconnect_base_ms
    }

    #[must_use]
    pub const fn reconnect_max_ms(&self) -> u64 {
        self.reconnect_max_ms
    }

    #[must_use]
    pub const fn heartbeat_timeout_ms(&self) -> u64 {
        self.heartbeat_timeout_ms
    }

    #[must_use]
    pub const fn max_concurrent_streams(&self) -> usize {
        self.max_concurrent_streams
    }

    #[must_use]
    pub const fn bridge_timeouts(&self) -> LocalBridgeTimeouts {
        self.bridge_timeouts
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn validate_node_token(token: &str) -> Result<(), ConfigError> {
    if token.is_empty()
        || token.len() > MAX_NODE_TOKEN_LEN
        || !token.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(ConfigError::InvalidNodeToken);
    }
    Ok(())
}

fn validate_reconnect_bounds(base_ms: u64, max_ms: u64) -> Result<(), ConfigError> {
    if base_ms == 0 || max_ms < base_ms || max_ms > MAX_RECONNECT_DELAY_MS {
        return Err(ConfigError::InvalidReconnectBounds);
    }
    Ok(())
}

fn parse_optional_u64(
    raw: Option<String>,
    default: u64,
    var_name: &'static str,
) -> Result<u64, ConfigError> {
    match raw.filter(|s| !s.is_empty()) {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidEnvVar(var_name)),
        None => Ok(default),
    }
}

fn parse_optional_usize(
    raw: Option<String>,
    default: usize,
    var_name: &'static str,
) -> Result<usize, ConfigError> {
    match raw.filter(|s| !s.is_empty()) {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| ConfigError::InvalidEnvVar(var_name)),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use kairem_ir::tunnel::{LocalBackendKind, LocalModelSpec};
    use rcgen::{CertificateParams, KeyPair};
    use rustls_pki_types::CertificateDer;
    use zeroize::Zeroizing;

    use super::{
        ConfigError, GatewayEndpointConfig, LocalBackendConfig, LocalBridgeTimeouts,
        MAX_RECONNECT_DELAY_MS, NodeConfig, PrivateKeyKind, compute_reconnect_delay_ms,
        is_loopback_host, parse_cert_chain_pem, parse_private_key_pem,
    };

    fn sample_model(id: &str, backend: LocalBackendKind) -> LocalModelSpec {
        LocalModelSpec {
            model_id: id.to_owned(),
            backend,
            max_context_tokens: 8192,
            supports_tools: true,
            supports_vision: false,
            supports_structured_json: true,
        }
    }

    fn der_to_pem(label: &str, der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let n = match chunk.len() {
                3 => ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32),
                2 => ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8),
                1 => (chunk[0] as u32) << 16,
                _ => 0,
            };
            b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[(n & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).expect("ascii b64"));
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn sample_pem_material() -> (String, String) {
        let key = KeyPair::generate().expect("generate key");
        let params = CertificateParams::new(vec![String::from("node.local")]).expect("params");
        let cert = params.self_signed(&key).expect("self-sign");
        (
            der_to_pem("CERTIFICATE", cert.der().as_ref()),
            der_to_pem("PRIVATE KEY", &key.serialize_der()),
        )
    }

    fn sample_valid_config() -> NodeConfig {
        let (cert_pem, key_pem) = sample_pem_material();
        let certs = parse_cert_chain_pem(cert_pem.as_bytes()).expect("cert pem");
        let (kind, key_der) = parse_private_key_pem(key_pem.as_bytes()).expect("key pem");
        let gateway =
            GatewayEndpointConfig::parse("wss://gateway.kairem.example:8443/v1/node/tunnel", None)
                .expect("gateway");
        let ollama = LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434/")
            .expect("ollama");
        NodeConfig::new(
            gateway,
            Zeroizing::new(String::from("secret-node-token-do-not-leak")),
            certs.clone(),
            kind,
            key_der,
            certs,
            vec![ollama],
            vec![sample_model("llama3.1:8b", LocalBackendKind::Ollama)],
        )
        .expect("valid config")
    }

    #[test]
    fn gateway_endpoint_enforces_wss_and_rejects_credentials() {
        let ok = GatewayEndpointConfig::parse("wss://gateway.example.com/tunnel", None)
            .expect("default wss port");
        assert_eq!(ok.host(), "gateway.example.com");
        assert_eq!(ok.port(), 443);
        assert_eq!(ok.tls_sni(), None);

        let ipv6 = GatewayEndpointConfig::parse(
            "wss://[::1]:9443/tunnel",
            Some(String::from("localhost")),
        )
        .expect("ipv6 with sni");
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 9443);
        assert_eq!(ipv6.tls_sni(), Some("localhost"));

        for bad in [
            "ws://gateway.example.com/tunnel",
            "http://gateway.example.com/tunnel",
            "https://gateway.example.com/tunnel",
            "wss://user:pass@gateway.example.com/tunnel",
            "wss://user@gateway.example.com/tunnel",
            "wss://gateway.example.com/tunnel#frag",
            "wss:///tunnel",
            "not-a-url",
        ] {
            assert_eq!(
                GatewayEndpointConfig::parse(bad, None),
                Err(ConfigError::InvalidGatewayUrl),
                "expected InvalidGatewayUrl for {bad}"
            );
        }

        assert_eq!(
            GatewayEndpointConfig::parse("wss://127.0.0.1:8443/tunnel", Some(String::new())),
            Err(ConfigError::InvalidTlsSni)
        );
    }

    #[test]
    fn loopback_host_validation_is_exhaustive() {
        for allowed in ["localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"] {
            assert!(is_loopback_host(allowed), "expected loopback for {allowed}");
        }

        for rejected in [
            "",
            " ",
            "0.0.0.0",
            "127.0.0.2",
            "127.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "example.com",
            "localhost.example.com",
            "foo.localhost",
            "localhost.",
            "::ffff:127.0.0.1",
            "::",
            "fe80::1",
        ] {
            assert!(
                !is_loopback_host(rejected),
                "expected non-loopback rejection for {rejected}"
            );
        }
    }

    #[test]
    fn local_backend_config_rejects_non_loopback_and_normalizes_path() {
        let v4 =
            LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://localhost:11434/ollama///")
                .expect("localhost v4");
        assert_eq!(
            v4.socket_addr(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 11434))
        );
        assert_eq!(v4.base_path(), "/ollama");
        assert_eq!(v4.host_header_value(), "127.0.0.1:11434");

        let v6 =
            LocalBackendConfig::parse(LocalBackendKind::OpenAiCompatible, "http://[::1]:8000/")
                .expect("ipv6 loopback");
        assert_eq!(
            v6.socket_addr(),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 8000))
        );
        assert_eq!(v6.base_path(), "");
        assert_eq!(v6.host_header_value(), "[::1]:8000");

        for non_loopback in [
            "http://0.0.0.0:11434",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5:11434",
            "http://192.168.1.10:8000",
            "http://api.openai.com",
        ] {
            assert_eq!(
                LocalBackendConfig::parse(LocalBackendKind::Ollama, non_loopback),
                Err(ConfigError::NonLoopbackBackend),
                "expected NonLoopbackBackend for {non_loopback}"
            );
        }

        for bad_url in [
            "https://127.0.0.1:11434",
            "https://localhost:11434",
            "ws://127.0.0.1:11434",
            "http:///127.0.0.1:11434",
            "http://user:pass@127.0.0.1:11434",
            "http://127.0.0.1:11434/api?foo=bar",
            "http://127.0.0.1:11434/api#frag",
        ] {
            assert_eq!(
                LocalBackendConfig::parse(LocalBackendKind::Ollama, bad_url),
                Err(ConfigError::InvalidBackendUrl),
                "expected InvalidBackendUrl for {bad_url}"
            );
        }
    }

    #[test]
    fn node_config_rejects_duplicate_backends_models_and_missing_backend() {
        let base = sample_valid_config();
        let dup_backend = NodeConfig::new(
            base.gateway().clone(),
            Zeroizing::new(String::from("valid-token")),
            base.client_cert_chain().to_vec(),
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(vec![1, 2, 3]),
            base.gateway_ca_roots().to_vec(),
            vec![
                LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11434")
                    .expect("b1"),
                LocalBackendConfig::parse(LocalBackendKind::Ollama, "http://127.0.0.1:11435")
                    .expect("b2"),
            ],
            vec![sample_model("llama3.1:8b", LocalBackendKind::Ollama)],
        );
        assert_eq!(dup_backend.unwrap_err(), ConfigError::DuplicateBackend);

        let dup_model = NodeConfig::new(
            base.gateway().clone(),
            Zeroizing::new(String::from("valid-token")),
            base.client_cert_chain().to_vec(),
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(vec![1, 2, 3]),
            base.gateway_ca_roots().to_vec(),
            base.backends().to_vec(),
            vec![
                sample_model("llama3.1:8b", LocalBackendKind::Ollama),
                sample_model("llama3.1:8b", LocalBackendKind::Ollama),
            ],
        );
        assert_eq!(dup_model.unwrap_err(), ConfigError::DuplicateModelId);

        let missing_backend = NodeConfig::new(
            base.gateway().clone(),
            Zeroizing::new(String::from("valid-token")),
            base.client_cert_chain().to_vec(),
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(vec![1, 2, 3]),
            base.gateway_ca_roots().to_vec(),
            base.backends().to_vec(),
            vec![sample_model(
                "qwen2.5:72b",
                LocalBackendKind::OpenAiCompatible,
            )],
        );
        assert_eq!(
            missing_backend.unwrap_err(),
            ConfigError::MissingBackendForModel
        );

        let bad_token = NodeConfig::new(
            base.gateway().clone(),
            Zeroizing::new(String::from("token with spaces")),
            base.client_cert_chain().to_vec(),
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(vec![1, 2, 3]),
            base.gateway_ca_roots().to_vec(),
            base.backends().to_vec(),
            base.models().to_vec(),
        );
        assert_eq!(bad_token.unwrap_err(), ConfigError::InvalidNodeToken);

        let empty_certs = NodeConfig::new(
            base.gateway().clone(),
            Zeroizing::new(String::from("valid-token")),
            Vec::<CertificateDer<'static>>::new(),
            PrivateKeyKind::Pkcs8,
            Zeroizing::new(vec![1, 2, 3]),
            base.gateway_ca_roots().to_vec(),
            base.backends().to_vec(),
            base.models().to_vec(),
        );
        assert_eq!(
            empty_certs.unwrap_err(),
            ConfigError::MissingClientCertificate
        );
    }

    #[test]
    fn debug_output_redacts_token_and_key_material() {
        let cfg = sample_valid_config();
        let debug = format!("{cfg:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("secret-node-token-do-not-leak"));
        assert!(!debug.contains(&format!("{:?}", cfg.client_key_der.as_slice())));
    }

    #[test]
    fn pem_parsing_and_from_pem_and_env_roundtrip() {
        let (cert_pem, key_pem) = sample_pem_material();
        let models_json = serde_json::to_string(&vec![
            sample_model("llama3.1:8b", LocalBackendKind::Ollama),
            sample_model("qwen2.5-coder", LocalBackendKind::OpenAiCompatible),
        ])
        .expect("serialize models");

        let mut env = HashMap::new();
        env.insert(
            "KAIREM_GATEWAY_URL",
            String::from("wss://127.0.0.1:8443/tunnel"),
        );
        env.insert("KAIREM_GATEWAY_TLS_SNI", String::from("localhost"));
        env.insert("KAIREM_NODE_TOKEN", String::from("tok-abc-123"));
        env.insert("KAIREM_OLLAMA_URL", String::from("http://127.0.0.1:11434"));
        env.insert("KAIREM_OPENAI_URL", String::from("http://[::1]:8000/vllm/"));
        env.insert("KAIREM_NODE_MODELS_JSON", models_json);
        env.insert("KAIREM_RECONNECT_BASE_MS", String::from("50"));
        env.insert("KAIREM_RECONNECT_MAX_MS", String::from("1500"));
        env.insert("KAIREM_HEARTBEAT_TIMEOUT_MS", String::from("30000"));
        env.insert("KAIREM_MAX_CONCURRENT_STREAMS", String::from("16"));

        let cfg = NodeConfig::from_pem_and_env(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            cert_pem.as_bytes(),
            |k| env.get(k).cloned(),
        )
        .expect("from_pem_and_env");

        assert_eq!(cfg.gateway().port(), 8443);
        assert_eq!(cfg.gateway().tls_sni(), Some("localhost"));
        assert_eq!(cfg.models().len(), 2);
        assert_eq!(cfg.backends().len(), 2);
        assert_eq!(cfg.reconnect_base_ms(), 50);
        assert_eq!(cfg.reconnect_max_ms(), 1_500);
        assert_eq!(cfg.heartbeat_timeout_ms(), 30_000);
        assert_eq!(cfg.max_concurrent_streams(), 16);
        assert!(cfg.build_private_key_der().is_ok());

        assert_eq!(
            parse_cert_chain_pem(b"not a pem"),
            Err(ConfigError::MissingClientCertificate)
        );
        assert_eq!(
            parse_private_key_pem(b"not a key"),
            Err(ConfigError::InvalidPrivateKey)
        );
    }

    #[test]
    fn reconnect_delay_is_bounded_and_monotonic() {
        let base = 100;
        let max = 2_000;
        let mut prev = 0;
        for attempt in [0, 1, 2, 3, 4, 5, 10, 63, 64, u32::MAX] {
            let delay = compute_reconnect_delay_ms(attempt, base, max);
            assert!(delay >= base && delay <= max);
            assert!(delay >= prev);
            prev = delay;
        }
        assert_eq!(compute_reconnect_delay_ms(0, 100, 2_000), 100);
        assert_eq!(compute_reconnect_delay_ms(1, 100, 2_000), 200);
        assert_eq!(compute_reconnect_delay_ms(2, 100, 2_000), 400);
        assert_eq!(compute_reconnect_delay_ms(5, 100, 2_000), 2_000);
        assert_eq!(
            compute_reconnect_delay_ms(0, MAX_RECONNECT_DELAY_MS, MAX_RECONNECT_DELAY_MS),
            MAX_RECONNECT_DELAY_MS
        );
    }

    #[test]
    fn multibyte_utf8_url_prefixes_return_clean_errors_without_panicking() {
        for bad in [
            "😀😀",
            "🚀://127.0.0.1:11434",
            "🔥🔥🔥",
            "😀",
            "ééééééé",
            "wss:/😀",
            "http:/😀",
            "wss://",
            "http://",
        ] {
            assert_eq!(
                GatewayEndpointConfig::parse(bad, None),
                Err(ConfigError::InvalidGatewayUrl),
                "expected InvalidGatewayUrl without panic for {bad:?}"
            );
            assert_eq!(
                LocalBackendConfig::parse(LocalBackendKind::Ollama, bad),
                Err(ConfigError::InvalidBackendUrl),
                "expected InvalidBackendUrl without panic for {bad:?}"
            );
        }
    }

    #[test]
    fn local_bridge_timeouts_defaults_and_zero_value_rejection() {
        let defaults = LocalBridgeTimeouts::default();
        assert_eq!(defaults.connect_ms, 5_000);
        assert_eq!(defaults.response_headers_ms, 30_000);
        assert_eq!(defaults.chunk_idle_ms, 60_000);
        assert_eq!(defaults.total_stream_ms, 240_000);
        assert_eq!(defaults.validate(), Ok(()));

        let base = sample_valid_config();
        assert_eq!(base.bridge_timeouts(), defaults);

        let custom = LocalBridgeTimeouts {
            connect_ms: 1_000,
            response_headers_ms: 2_000,
            chunk_idle_ms: 3_000,
            total_stream_ms: 4_000,
        };
        let updated = base
            .clone()
            .with_bridge_timeouts(custom)
            .expect("custom positive timeouts");
        assert_eq!(updated.bridge_timeouts(), custom);

        for invalid in [
            LocalBridgeTimeouts {
                connect_ms: 0,
                ..defaults
            },
            LocalBridgeTimeouts {
                response_headers_ms: 0,
                ..defaults
            },
            LocalBridgeTimeouts {
                chunk_idle_ms: 0,
                ..defaults
            },
            LocalBridgeTimeouts {
                total_stream_ms: 0,
                ..defaults
            },
        ] {
            assert_eq!(invalid.validate(), Err(ConfigError::InvalidBridgeTimeouts));
            assert_eq!(
                base.clone().with_bridge_timeouts(invalid).unwrap_err(),
                ConfigError::InvalidBridgeTimeouts
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::compute_reconnect_delay_ms;

    #[kani::proof]
    fn prove_reconnect_delay_bounded_and_monotonic() {
        let attempt_a: u32 = kani::any();
        let attempt_b: u32 = kani::any();
        let base_ms: u64 = kani::any();
        let max_ms: u64 = kani::any();

        kani::assume(base_ms > 0);
        kani::assume(max_ms >= base_ms);
        kani::assume(attempt_a <= attempt_b);

        let delay_a = compute_reconnect_delay_ms(attempt_a, base_ms, max_ms);
        let delay_b = compute_reconnect_delay_ms(attempt_b, base_ms, max_ms);

        assert!(delay_a >= base_ms);
        assert!(delay_a <= max_ms);
        assert!(delay_b >= base_ms);
        assert!(delay_b <= max_ms);
        assert!(delay_a <= delay_b);
    }
}
